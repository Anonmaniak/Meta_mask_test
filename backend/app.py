"""
Zyphra Ethereum Wallet-Linked Real-Time Chat Platform — FastAPI Backend.

Architecture:
- Unified Relational Storage: Neon PostgreSQL (with thread-safe SQLite fallback for local/unit tests)
- Wallet Authentication: Standardized EIP-4361 Sign-In with Ethereum (SIWE) via MetaMask
- High-Security End-to-End Encryption:
  - 1-to-1 & Multi-Device Private Chat: Olm v2 Double Ratchet (Vodozemac)
  - Encrypted Group Chat: IETF RFC 9420 Messaging Layer Security (MLS TreeKEM)
- Open Public Chat: Readable real-time public room with configurable guest policy & moderation
- Server-side Ethereum RPC on-chain payment verification (RPC_URL / RPC_URL_FALLBACK)
"""

import os
import re
import sys
import time
import threading
import subprocess
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from contextlib import asynccontextmanager

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass


def _is_test_env() -> bool:
    """Same rule as eth_rpc.is_test_environment() (defined here too because this runs before
    any project module is imported): pytest, unittest, or TESTING=1."""
    return os.getenv("TESTING") == "1" or "unittest" in sys.modules or "pytest" in sys.modules


def _ensure_backend_dependencies() -> None:
    """Checks and automatically installs requirements.txt if any required packages are missing."""
    if _is_test_env():
        return

    req_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "requirements.txt")
    if not os.path.exists(req_file):
        return

    required_modules = [
        "fastapi",
        "uvicorn",
        "dotenv",
        "web3",
        "eth_account",
        "cryptography",
        "pydantic",
        "starlette",
    ]
    missing = []
    for mod in required_modules:
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)

    if missing:
        import subprocess

        print("=" * 65)
        print("  ZYPHRA CHAT PLATFORM — AUTOMATED DEPENDENCY SETUP")
        print("=" * 65)
        print(f"[AUTO-SETUP] Missing packages detected: {', '.join(missing)}")
        print(f"[AUTO-SETUP] Installing dependencies from requirements.txt via pip...")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", req_file])
            print("[AUTO-SETUP] All dependencies successfully installed.")
            print("=" * 65)
        except Exception as err:
            print(f"[WARN] Dependency auto-install encountered an error: {err}")
            print(f"Please run manually: {sys.executable} -m pip install -r {req_file}")


_ensure_backend_dependencies()

try:
    from dotenv import load_dotenv
    if not _is_test_env():
        _backend_env = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        load_dotenv(_backend_env, override=True)
except Exception:
    pass

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

import chat_db
import origin_policy
import platform_db
import eth_rpc
from eth_rpc import get_w3  # re-exported for convenience

# =============================================================
# ENVIRONMENT VARIABLES & CORS CONFIGURATION
# =============================================================
_raw_origins = os.getenv("FRONTEND_URL", origin_policy.DEFAULT_FRONTEND_URL)
FRONTEND_URL = _raw_origins.split(",")[0].strip().rstrip("/")
# Browser origins allowed to call the API and open live sockets (origin_policy.py): exactly the
# FRONTEND_URL origins in production; plus localhost / 127.0.0.1 / [::1] at any port in development.
origin_policy.configure()

SELF_URL = (os.getenv("KEEP_ALIVE_URL") or os.getenv("RENDER_EXTERNAL_URL") or "").strip().rstrip("/")
KEEP_ALIVE_INTERVAL = max(60, int(os.getenv("KEEP_ALIVE_INTERVAL_SECS", "600") or "600"))
# Neon PostgreSQL auto-suspends after 5 minutes (300 s) of inactivity on Free/default plans;
# ping every 4 minutes (240 s) to keep the compute warm ahead of the sleep boundary.
NEON_KEEP_ALIVE_INTERVAL = max(30, int(os.getenv("NEON_KEEP_ALIVE_INTERVAL_SECS", "240") or "240"))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_bool_env(name: str) -> Optional[bool]:
    raw = os.getenv(name, "").strip().lower()
    if raw in ("1", "true", "yes"):
        return True
    if raw in ("0", "false", "no"):
        return False
    return None


def _is_render_or_prod() -> bool:
    return origin_policy.is_production_env()  # RENDER=1/true/yes or ENVIRONMENT=production


def _keep_alive_enabled() -> bool:
    """Enable periodic self-pings automatically on Render/production, or when explicitly toggled."""
    explicit = _parse_bool_env("KEEP_ALIVE_ENABLED")
    if explicit is not None:
        return explicit
    if os.getenv("KEEP_ALIVE_URL", "").strip():
        return True
    return _is_render_or_prod()


def _neon_keep_alive_enabled() -> bool:
    """Enable periodic Neon PostgreSQL pings automatically on Render/production, or when explicitly toggled."""
    explicit = _parse_bool_env("NEON_KEEP_ALIVE_ENABLED")
    if explicit is not None:
        return explicit
    global_flag = _parse_bool_env("KEEP_ALIVE_ENABLED")
    if global_flag is not None:
        return global_flag
    return _is_render_or_prod()


def _ping_self_once(ping_url: str, timeout: float = 15.0) -> bool:
    """Send one lightweight GET request to keep the Render instance awake."""
    import logging

    req = urllib.request.Request(
        ping_url,
        method="GET",
        headers={"User-Agent": "zyphra-render-keepalive/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
            return 200 <= getattr(resp, "status", 200) < 400
    except Exception as exc:
        logging.getLogger("app").warning("Keep-alive ping to %s failed: %s", ping_url, exc)
        return False


def _ping_neon_once() -> bool:
    """Run SELECT 1 against the Neon PostgreSQL pool to prevent auto-suspend."""
    import logging

    ok = chat_db.ping_pg_health()
    if not ok:
        purged = chat_db.purge_idle_connections()
        logging.getLogger("app").warning(
            "Neon keep-alive ping failed; purged %d idle connection(s)", purged
        )
    return ok


def _keep_alive_loop(
    stop_event: threading.Event,
    ping_url: Optional[str] = None,
    interval: Optional[float] = None,
) -> None:
    """Periodically ping this service's external URL until stop_event is set."""
    target = (ping_url or (f"{SELF_URL}/api/ping" if SELF_URL else "")).strip()
    if not target:
        return
    wait_secs = float(KEEP_ALIVE_INTERVAL if interval is None else interval)
    while not stop_event.wait(wait_secs):
        _ping_self_once(target)


def _neon_keep_alive_loop(
    stop_event: threading.Event,
    interval: Optional[float] = None,
) -> None:
    """Periodically ping Neon PostgreSQL until stop_event is set."""
    wait_secs = float(NEON_KEEP_ALIVE_INTERVAL if interval is None else interval)
    while not stop_event.wait(wait_secs):
        _ping_neon_once()


# =============================================================
# FASTAPI APPLICATION & LIFESPAN
# =============================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    is_testing = _is_test_env()
    keep_alive_stop = threading.Event()
    ka_threads: list[threading.Thread] = []
    # Let sync route handlers (threadpool) hand real-time events to this loop.
    from e2ee_routes import capture_main_loop
    capture_main_loop()
    if not is_testing:
        try:
            from run_migrations import run_all_migrations
            run_all_migrations()
        except chat_db.DatabaseUnavailableError:
            raise  # production: refuse to start rather than run on a throwaway local database
        except Exception as exc:
            print(f"[WARN] Database migration/startup note: {exc}")
            try:
                chat_db.init_chat_db()
                platform_db.ensure_platform_tables()
            except chat_db.DatabaseUnavailableError:
                raise
            except Exception:
                pass

        try:
            # Learn which chain RPC_URL really serves before taking traffic: that (not a flag) decides
            # whether this server is Mainnet or Sepolia. If it cannot answer, Mainnet is assumed (fail closed).
            eth_rpc.detected_rpc_chain_id(wait=True)
        except Exception as exc:
            print(f"[WARN] Could not detect the RPC_URL network ({type(exc).__name__}); assuming Ethereum Mainnet.")

        try:
            from startup_checks import log_security_report
            log_security_report()
        except Exception as exc:  # never block startup on the self-check
            print(f"[WARN] Security self-check could not run: {exc}")

        if SELF_URL and _keep_alive_enabled():
            ping_target = f"{SELF_URL}/api/ping"
            t_render = threading.Thread(
                target=_keep_alive_loop,
                args=(keep_alive_stop, ping_target),
                name="render-keep-alive",
                daemon=True,
            )
            t_render.start()
            ka_threads.append(t_render)
            print(f"[KEEP-ALIVE] Render self-ping active -> {ping_target} every {KEEP_ALIVE_INTERVAL}s "
                  "(keeps a Render Free instance awake 24/7: about 720-744 of the workspace's 750 free "
                  "instance hours a month; KEEP_ALIVE_ENABLED=false lets it sleep)")

        if (
            chat_db._pg_pool is not None
            and not chat_db._use_sqlite_fallback
            and _neon_keep_alive_enabled()
        ):
            t_neon = threading.Thread(
                target=_neon_keep_alive_loop,
                args=(keep_alive_stop,),
                name="neon-keep-alive",
                daemon=True,
            )
            t_neon.start()
            ka_threads.append(t_neon)
            print(f"[KEEP-ALIVE] Neon PostgreSQL ping active every {NEON_KEEP_ALIVE_INTERVAL}s "
                  "(the database never scales to zero: about 186 CU-hours a month at 0.25 CU; the Neon Free "
                  "plan includes 100 per project. On Neon Free set NEON_KEEP_ALIVE_ENABLED=false)")

        rpc_status = eth_rpc.get_cached_rpc_health_status(block_if_empty=True)  # one probe, seeds the cache
        fb = rpc_status["fallback"]
        print(
            f"[OK] Zyphra Chat Platform ready | "
            f"Payment network={rpc_status['network']} (chain {rpc_status['chain_id']}) | "
            f"RPC_URL={rpc_status['primary']['connected']} | "
            f"RPC_URL_FALLBACK={fb['connected'] if fb.get('enabled') else 'not used'}"
        )
    else:
        try:
            chat_db.init_chat_db()
            platform_db.ensure_platform_tables()
        except Exception:
            pass

    yield
    keep_alive_stop.set()
    for t in ka_threads:
        t.join(timeout=1.0)
    if not is_testing:
        print("[STOP] Zyphra Chat Platform shutting down")


# The interactive API docs (/docs, /redoc, /openapi.json) list every endpoint, including admin ones.
# They are OFF unless ENABLE_API_DOCS=1 is set (e.g. on a developer's machine). Never set it on Render.
_API_DOCS_ENABLED = os.getenv("ENABLE_API_DOCS", "").strip().lower() in ("1", "true", "yes")

app = FastAPI(
    title="Zyphra Ethereum Wallet-Linked Chat Platform API",
    version="3.0.0",
    description=(
        "Real-time Ethereum wallet-linked chat platform with SIWE authentication, "
        "Olm v2 + MLS RFC 9420 E2EE, Open Public Chat, Verified On-Chain Payments, and RBAC Admin."
    ),
    lifespan=lifespan,
    docs_url="/docs" if _API_DOCS_ENABLED else None,
    redoc_url="/redoc" if _API_DOCS_ENABLED else None,
    openapi_url="/openapi.json" if _API_DOCS_ENABLED else None,
)

# High-Security E2EE Router & Authenticated WebSocket (Olm v2 + MLS RFC 9420)
from e2ee_routes import router as high_sec_e2ee_router, ws_router as high_sec_ws_router
app.include_router(high_sec_e2ee_router)
app.include_router(high_sec_ws_router)

# Unified Chat Platform Router & Open Public Chat WebSocket
from platform_routes import router as platform_router, public_ws_router
app.include_router(platform_router)
app.include_router(public_ws_router)


# =============================================================
# SECURITY HEADERS & METADATA-MINIMIZED DIAGNOSTICS MIDDLEWARE
# =============================================================

_SENSITIVE_LOG_PATTERNS = re.compile(
    r"(private_key|seed_phrase|mnemonic|pickle_key|zys_[A-Za-z0-9_\-]+|0x[a-fA-F0-9]{64,})",
    re.IGNORECASE,
)


def _scrub_sensitive_text(text: Any) -> str:
    raw = str(text or "")
    return _SENSITIVE_LOG_PATTERNS.sub("[REDACTED]", raw)


_CSP_BASE = (
    "default-src 'self'; "
    "script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data: blob: https:; "
    "connect-src 'self' https: wss:{local}; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
)
# Local http/ws connections are only allowed in development.
_CSP_PRODUCTION = _CSP_BASE.format(local="")
_CSP_DEVELOPMENT = _CSP_BASE.format(local=" http://localhost:* ws://localhost:* http://127.0.0.1:* ws://127.0.0.1:*")


def _apply_security_headers(request: Request, response: Any) -> None:
    response.headers.setdefault(
        "Content-Security-Policy",
        _CSP_PRODUCTION if origin_policy.current().production else _CSP_DEVELOPMENT,
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains; preload",
        )


def _is_pool_busy_error(exc: BaseException) -> bool:
    try:
        import psycopg2.pool
        return isinstance(exc, psycopg2.pool.PoolError)
    except Exception:
        return False


def _is_db_connection_error(exc: BaseException) -> bool:
    """True for dropped / unreachable database connections (e.g. Neon idle disconnect)."""
    return chat_db.is_connection_error(exc)


@app.middleware("http")
async def detailed_request_logger(request: Request, call_next):
    start_time = time.perf_counter()
    method = request.method
    path = request.url.path
    # (Request-body size limits: RequestBodyLimitMiddleware below, before any of this runs.)

    try:
        response = await call_next(request)
        _apply_security_headers(request, response)
        duration_ms = (time.perf_counter() - start_time) * 1000.0
        status_code = response.status_code
        ts = datetime.now(timezone.utc).strftime("%H:%M")
        # Metadata minimization: omit client IP/port and raw query strings from logs
        print(f"[{ts}Z] {method:<6} {path:<40} -> HTTP {status_code} ({duration_ms:5.1f}ms)")
        return response
    except Exception as exc:
        duration_ms = (time.perf_counter() - start_time) * 1000.0
        ts = datetime.now(timezone.utc).strftime("%H:%M")
        import logging
        if _is_db_connection_error(exc):
            # Database connection dropped (Neon idle timeout / compute wake-up).
            # Flush the pool so the next call opens fresh connections, and answer
            # 503 + Retry-After so the frontend retries automatically instead of
            # showing "Failed to fetch". A busy pool (PoolError) is not a dropped
            # connection: leave the healthy connections alone.
            pool_busy = _is_pool_busy_error(exc)
            purged = 0 if pool_busy else chat_db.purge_idle_connections()
            logging.getLogger("app").warning(
                "Database connection %s on %s %s (%s); purged %d idle connection(s)",
                "busy" if pool_busy else "dropped",
                method, path, type(exc).__name__, purged,
            )
            detail_msg = (
                "Server is busy right now. Please try again in a moment."
                if pool_busy
                else "Database connection was refreshed. Please retry."
            )
            err_resp = JSONResponse(
                status_code=503,
                headers={"Retry-After": "1"},
                content={
                    "error": "Service Temporarily Unavailable",
                    "detail": detail_msg,
                    "retryable": True,
                    "path": path,
                    "timestamp": _now_iso(),
                },
            )
        else:
            logging.getLogger("app").error("Unhandled exception processing %s %s: %s", method, path, exc, exc_info=True)
            err_resp = JSONResponse(
                status_code=500,
                content={
                    "error": "Internal Server Error",
                    "detail": "An unexpected internal server error occurred.",
                    "path": path,
                    "timestamp": _now_iso(),
                },
            )
        _apply_security_headers(request, err_resp)
        return err_resp


# =============================================================
# REQUEST-BODY SIZE LIMITS (every HTTP request, before parsing, auth or database work)
# =============================================================
# Sizes come from what the app really sends (measured with its own Olm/MLS code):
#   * 8 MiB  - the two file uploads: one encrypted file per request, at most 5 MiB, sent as base64
#              (~6.67 MiB with its JSON). Anything bigger would break the 5 MiB file cap anyway.
#   * 4 MiB  - encrypted sends: a DM carries one ciphertext per device of both people (largest
#              realistic message ~17 KB per device), a group commit repeats the Welcome per added
#              device (~102 KB to add a 3-device member to a 100-device group).
#   * 1 MiB  - everything else (fields capped by the request models; largest ~16 KB).
# Bytes are counted as they arrive, so a chunked request (no Content-Length) is limited too.
MAX_BODY_BYTES_DEFAULT = 1 * 1024 * 1024
MAX_BODY_BYTES_ENCRYPTED_SEND = 4 * 1024 * 1024
MAX_BODY_BYTES_FILE_UPLOAD = 8 * 1024 * 1024
_FILE_UPLOAD_PATHS = {"/api/e2ee/attachments", "/api/platform/public-chat/attachments"}
_ENCRYPTED_SEND_RE = re.compile(r"^/api/e2ee/(dm/messages|groups/[^/]+/(messages|commits))$")


def max_body_bytes_for(path: str) -> int:
    p = path.rstrip("/") or "/"
    if p in _FILE_UPLOAD_PATHS:
        return MAX_BODY_BYTES_FILE_UPLOAD
    if _ENCRYPTED_SEND_RE.match(p):
        return MAX_BODY_BYTES_ENCRYPTED_SEND
    return MAX_BODY_BYTES_DEFAULT


class RequestBodyLimitMiddleware:
    """Rejects a request body above max_body_bytes_for(path) with 413 before the app reads it.

    A declared Content-Length is checked before anything is read. Without one (chunked), the body is
    read up to the limit here; the app only runs once the whole body is known to fit."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = max_body_bytes_for(scope.get("path", ""))
        headers = {k.lower(): v for k, v in scope.get("headers") or []}
        declared = headers.get(b"content-length")
        if declared is not None:
            text = declared.decode("latin-1").strip()
            if not text.isdigit():
                await self._reject(scope, send, 400, "Bad Request", "Invalid Content-Length header.", limit)
                return
            if int(text) > limit:
                await self._reject(scope, send, 413, "Payload Too Large", self._too_large(limit), limit)
                return
            await self.app(scope, receive, send)  # the server never delivers more than Content-Length
            return

        chunks: List[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":  # client went away
                return
            body = message.get("body", b"")
            size += len(body)
            if size > limit:
                await self._reject(scope, send, 413, "Payload Too Large", self._too_large(limit), limit)
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break
        replay = {"type": "http.request", "body": b"".join(chunks), "more_body": False}
        replayed = False

        async def receive_buffered() -> Dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return replay
            return await receive()

        await self.app(scope, receive_buffered, send)

    @staticmethod
    def _too_large(limit: int) -> str:
        return f"Request body is larger than this endpoint accepts ({limit // (1024 * 1024)} MiB)."

    @staticmethod
    async def _reject(scope: Dict[str, Any], send: Any, code: int, error: str, detail: str, limit: int) -> None:
        request = Request(scope)
        resp = JSONResponse(
            status_code=code,
            content={
                "error": error,
                "status_code": code,
                "detail": detail,
                "max_bytes": limit,
                "path": request.url.path,
                "timestamp": _now_iso(),
            },
            headers={"Connection": "close"},  # the unread body is not drained: end this connection
        )
        _apply_security_headers(request, resp)
        ts = datetime.now(timezone.utc).strftime("%H:%M")
        print(f"[{ts}Z] {request.method:<6} {request.url.path:<40} -> HTTP {code} (body limit {limit} bytes)")

        async def no_body() -> Dict[str, Any]:
            return {"type": "http.disconnect"}

        await resp(scope, no_body, send)


app.add_middleware(RequestBodyLimitMiddleware)

# State-changing requests (POST/PUT/PATCH/DELETE) that a browser sends from a site outside the origin
# allowlist are refused before any route runs (see origin_policy.CrossSiteRequestGuard). Registered after
# the body limit so it runs first, and before CORS so CORS still wraps every answer.
app.add_middleware(origin_policy.CrossSiteRequestGuard)


class PolicyCORSMiddleware(CORSMiddleware):
    """CORS with the allowlist of origin_policy.py (exact scheme + host + port; no localhost in
    production). No allow_origins list and no regex: every decision goes through the policy."""

    def is_allowed_origin(self, origin: str) -> bool:
        return origin_policy.current().allows(origin)


# Register CORSMiddleware after the body limit so it wraps it and applies CORS headers to 413/500 responses too.
app.add_middleware(
    PolicyCORSMiddleware,
    allow_origins=(),
    allow_origin_regex=None,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Admin-Token", "X-Wallet-Address", "X-Session-Id"],
)

# WebSocket handshakes from origins outside the policy are closed here, before any WebSocket route
# accepts, authenticates, counts or registers them (CORS does not apply to WebSockets).
app.add_middleware(origin_policy.WebSocketOriginGuard)


@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException):
    safe_detail = exc.detail if isinstance(exc.detail, dict) else _scrub_sensitive_text(exc.detail)
    resp = JSONResponse(
        status_code=exc.status_code,
        content={
            "error": "Not Found" if exc.status_code == 404 else f"HTTP {exc.status_code}",
            "status_code": exc.status_code,
            "detail": safe_detail,
            "path": request.url.path,
            "timestamp": _now_iso(),
        },
    )
    _apply_security_headers(request, resp)
    return resp


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    err_msgs = []
    sanitized_errors = []
    for err in exc.errors():
        loc = " -> ".join(str(l) for l in err.get("loc", []))
        msg = _scrub_sensitive_text(f"{loc}: {err.get('msg')} ({err.get('type')})")
        err_msgs.append(msg)
        # Never echo raw `input` payloads back into logs or error bodies
        sanitized_errors.append({
            "loc": err.get("loc", []),
            "msg": _scrub_sensitive_text(err.get("msg")),
            "type": err.get("type"),
        })
    resp = JSONResponse(
        status_code=422,
        content={
            "error": "Validation Error",
            "status_code": 422,
            "detail": sanitized_errors,
            "summary": err_msgs,
            "path": request.url.path,
            "timestamp": _now_iso(),
        },
    )
    _apply_security_headers(request, resp)
    return resp


# =============================================================
# HEALTH & PLATFORM METADATA ROUTES
# =============================================================

def _cached_rpc_health() -> dict:
    """Last known RPC status, with no RPC call: /api/health is polled by every open tab and the
    keep-alive pings, so it only reports. Probing happens at startup and on the admin dashboard."""
    return eth_rpc.peek_rpc_health_status()


def _realtime_health() -> dict:
    """Live connections and the user limit this server sized itself to (see capacity.py).
    Check this after every plan change: `max_online_users` should have grown."""
    try:
        import capacity
        from e2ee_routes import realtime_hub

        cap = capacity.get_capacity()
        return {
            "connections": realtime_hub.connection_counts(),
            "max_online_users": cap["max_online_users"] if cap.get("enforced") else None,
            "capacity_source": cap["source"],
            "detected_cpu_cores": cap.get("detected_cpu_cores"),
            "detected_memory_mb": cap.get("detected_memory_mb"),
        }
    except Exception as exc:  # health must never fail because of a reporting problem
        return {"error": str(exc)[:120]}


@app.get("/api/ping")
@app.get("/ping")
def ping_check():
    """Ultra-lightweight liveness endpoint for periodic Render self-pings (no DB/RPC calls)."""
    return {
        "status": "ok",
        "pong": True,
        "service": "zyphra-chat-platform",
        "timestamp": _now_iso(),
    }


@app.get("/api/health")
@app.get("/health")
def health_check(deep: bool = False):
    """Liveness probe. `?deep=1` also touches the database, which wakes a suspended
    Neon compute and refreshes pooled connections (the frontend does this once on load)."""
    is_pg = bool(chat_db._pg_pool is not None and not chat_db._use_sqlite_fallback)
    payload = {
        "status": "healthy",
        "timestamp": _now_iso(),
        "service": "zyphra-chat-platform",
        "storage": "postgresql" if is_pg else "sqlite_fallback",
        "networks": _cached_rpc_health(),
        "realtime": _realtime_health(),
    }
    if deep:
        payload["database"] = "ok" if chat_db.ping_pg_health() else "unavailable"
    if not is_pg and chat_db.is_production():
        # Never report healthy in production while on the local fallback (it should be impossible now).
        payload["status"] = "unhealthy"
        return JSONResponse(status_code=503, content=payload)
    return payload


# =============================================================
# UNIFIED ENTRYPOINT (`python app.py` / `python App.py`)
# =============================================================

def main():
    """Unified single-command backend entrypoint.

    Automatically:
    1. Checks and installs any missing dependencies from requirements.txt
    2. Runs all database migrations on Neon PostgreSQL (or SQLite fallback) & seeds default settings
    3. Starts the FastAPI + WebSockets server via Uvicorn on port 10000
    """
    _ensure_backend_dependencies()

    backend_dir = os.path.dirname(os.path.abspath(__file__))
    if backend_dir not in sys.path:
        sys.path.insert(0, backend_dir)

    print("=" * 65)
    print("  ZYPHRA CHAT PLATFORM — UNIFIED BACKEND SERVER")
    print("=" * 65)
    print("[1/2] Checking & applying database migrations (Neon PostgreSQL)...")
    try:
        from run_migrations import run_all_migrations
        run_all_migrations()
    except Exception as exc:
        print(f"[WARN] Migration execution note: {exc}")

    port = int(os.getenv("PORT", "10000"))
    print(f"[2/2] Starting FastAPI & WebSockets server on http://127.0.0.1:{port} (0.0.0.0)...")
    print(f"      Health Check: http://localhost:{port}/api/health")
    print("      Press Ctrl+C to stop the server.")
    print("=" * 65)

    import uvicorn
    reload_flag = os.getenv("ENV", "development").lower() == "development"
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=reload_flag, access_log=False)


if __name__ == "__main__":
    main()