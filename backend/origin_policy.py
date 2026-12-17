"""
Which browser origins may use the API (CORS) and open the live-update WebSockets.

One allowlist for both:

* **Production** (Render sets `RENDER`, or `ENVIRONMENT=production`): only the origins listed in
  `FRONTEND_URL` (comma-separated, e.g. `https://zyphra.in,https://www.zyphra.in`). No localhost.
  A WebSocket without an `Origin` header is refused (every browser sends one).
* **Development** (anything else, including tests): the `FRONTEND_URL` origins plus local development
  pages on `localhost`, `127.0.0.1` or `[::1]` at any port (Vite picks a new port when one is busy).
  A WebSocket without an `Origin` header is accepted (command-line clients and test tools send none).

Origins are compared exactly on (scheme, host, port), after the standard normalisation browsers apply
(lower-case scheme and host, default port 80/443). There is no substring, prefix or suffix matching:
`https://zyphra.in.evil.com` and `https://evilzyphra.in` are different origins. `null`, malformed
values and anything with a path, query, user name or unusual characters are refused.

Why the WebSocket check matters: a browser sends the site's login cookie with a WebSocket handshake
started by ANY website, and CORS does not apply to WebSockets. Without this check another site could
open a live-update socket as a signed-in member. Refused sockets are closed during the handshake
(the browser sees HTTP 403), before the app accepts, authenticates, counts or registers them.
"""

import ipaddress
import logging
import os
import re
import threading
import time
from typing import FrozenSet, List, Optional, Tuple

logger = logging.getLogger("zyphra.origin_policy")

Origin = Tuple[str, str, int]  # (scheme, host, port)

_DEFAULT_PORTS = {"http": 80, "https": 443}
LOCAL_DEV_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_FRONTEND_URL = "https://zyphra.in"

# One DNS label: letters, digits, hyphens inside, 1-63 characters. A host is one or more labels.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")

# Close code for a refused handshake. Sent before the socket is accepted, so a browser only sees the
# handshake fail (HTTP 403); test clients see this code.
WS_CLOSE_ORIGIN_REFUSED = 1008  # "policy violation"


def is_production_env() -> bool:
    """Production = on Render (`RENDER` is 1/true/yes) or `ENVIRONMENT=production`.
    The same rule app.py has always used for production behaviour (keep-alive pings etc.)."""
    render = os.getenv("RENDER", "").strip().lower() in ("1", "true", "yes")
    return render or os.getenv("ENVIRONMENT", "").strip().lower() == "production"


def parse_origin(value: Optional[str], *, allow_trailing_slash: bool = False) -> Optional[Origin]:
    """`scheme://host[:port]` -> (scheme, host, port), or None if it is not a valid web origin.

    `allow_trailing_slash` is for configuration values (`https://zyphra.in/`); an Origin header
    never carries a path, so a header with one is refused."""
    if not isinstance(value, str):
        return None
    raw = value
    if allow_trailing_slash:
        raw = raw.strip()
        if raw.endswith("/"):
            raw = raw[:-1]
    if not raw or len(raw) > 255 or raw.lower() == "null":
        return None
    # Printable ASCII only, no spaces: browsers send internationalised names as xn-- punycode.
    if any(not (0x21 <= ord(c) <= 0x7E) for c in raw):
        return None
    scheme, sep, rest = raw.partition("://")
    scheme = scheme.lower()
    if not sep or scheme not in _DEFAULT_PORTS or not rest:
        return None
    # Nothing after the authority: no path, query, fragment, and no user name or password.
    if any(ch in rest for ch in "/?#@\\"):
        return None

    if rest.startswith("["):  # IPv6 literal: [addr] or [addr]:port
        end = rest.find("]")
        if end < 0:
            return None
        host_part, after = rest[1:end], rest[end + 1:]
        try:
            host = ipaddress.IPv6Address(host_part).compressed
        except ValueError:
            return None
        if after and not after.startswith(":"):
            return None
        port_part = after[1:] if after else None
    else:
        host_part, colon, port_part = rest.partition(":")
        if not colon:
            port_part = None
        host = host_part.lower()
        if not _HOST_RE.match(host):
            return None

    if port_part is None:
        port = _DEFAULT_PORTS[scheme]
    else:
        if not _PORT_RE.match(port_part):  # also refuses an empty port ("https://a.com:")
            return None
        port = int(port_part)
        if not 1 <= port <= 65535:
            return None
    return scheme, host, port


def format_origin(origin: Origin) -> str:
    scheme, host, port = origin
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" if port == _DEFAULT_PORTS[scheme] else f"{scheme}://{shown}:{port}"


class OriginPolicy:
    """The allowlist built from `FRONTEND_URL` and the production flag."""

    def __init__(self, frontend_urls: str, production: bool):
        self.production = bool(production)
        allowed = set()
        invalid: List[str] = []
        for item in (frontend_urls or "").split(","):
            item = item.strip()
            if not item:
                continue
            parsed = parse_origin(item, allow_trailing_slash=True)
            if parsed is None:
                invalid.append(item)
            else:
                allowed.add(parsed)
        self.allowed: FrozenSet[Origin] = frozenset(allowed)
        self.invalid_entries: Tuple[str, ...] = tuple(invalid)

    def allows(self, origin_header: Optional[str]) -> bool:
        """HTTP CORS: may a page on this origin call the API with the member's cookie?"""
        parsed = parse_origin(origin_header)
        if parsed is None:
            return False
        if parsed in self.allowed:
            return True
        return not self.production and parsed[1] in LOCAL_DEV_HOSTS

    def allows_websocket(self, origin_header: Optional[str], header_count: int = 1) -> bool:
        """WebSocket handshake. `origin_header` None = no Origin header at all."""
        if header_count > 1:  # two Origin headers: never sent by a browser
            return False
        if origin_header is None:
            return not self.production
        return self.allows(origin_header)

    def describe(self) -> str:
        names = ", ".join(sorted(format_origin(o) for o in self.allowed)) or "(none)"
        extra = "" if self.production else " + local development (localhost, 127.0.0.1, [::1])"
        return f"{'production' if self.production else 'development'}: {names}{extra}"


_lock = threading.Lock()
_policy: Optional[OriginPolicy] = None


def configure(frontend_urls: Optional[str] = None, production: Optional[bool] = None) -> OriginPolicy:
    """(Re)builds the policy. With no arguments: from `FRONTEND_URL` and the production flag.
    The app calls this once at start-up; tests call it to switch between policies."""
    global _policy
    urls = os.getenv("FRONTEND_URL", DEFAULT_FRONTEND_URL) if frontend_urls is None else frontend_urls
    prod = is_production_env() if production is None else production
    policy = OriginPolicy(urls, prod)
    with _lock:
        _policy = policy
    for bad in policy.invalid_entries:
        # The value is configuration, not a secret; it is cut short in case it is something unexpected.
        logger.warning("[CONFIG] FRONTEND_URL entry ignored, not a valid origin: %r", bad[:80])
    logger.info("Allowed browser origins (%s)", policy.describe())
    if policy.production and not policy.allowed:
        logger.error("[CONFIG] FRONTEND_URL has no valid origin: every browser request and live socket "
                     "will be refused. Set it to the site address, e.g. https://zyphra.in")
    return policy


def current() -> OriginPolicy:
    pol = _policy
    return pol if pol is not None else configure()


# ---------------------------------------------------------------------------------------------------
# WebSocket handshake guard (ASGI middleware): runs before any WebSocket route.
# ---------------------------------------------------------------------------------------------------

_LOG_WINDOW_SECS = 60.0
_LOG_MAX_PER_WINDOW = 20
_log_state = {"window_start": 0.0, "logged": 0, "suppressed": 0}


def _log_refusal(path: str, origin: Optional[str], kind: str = "WebSocket") -> None:
    """Logs a refused handshake or request: the path and the origin only (never cookies, tokens or other
    headers). At most 20 lines a minute, so a hostile page cannot flood the log."""
    now = time.monotonic()
    st = _log_state
    if now - st["window_start"] > _LOG_WINDOW_SECS:
        if st["suppressed"]:
            logger.warning("Origin refusals: %d more in the last minute (not logged)", st["suppressed"])
        st.update(window_start=now, logged=0, suppressed=0)
    if st["logged"] >= _LOG_MAX_PER_WINDOW:
        st["suppressed"] += 1
        return
    st["logged"] += 1
    shown = "(none)" if origin is None else repr("".join(c if 0x20 <= ord(c) < 0x7F else "?" for c in origin[:100]))
    logger.warning("%s refused: origin %s not allowed on %s", kind, shown, path[:64])


class CrossSiteRequestGuard:
    """Refuses state-changing HTTP requests (POST, PUT, PATCH, DELETE) that a browser sent from a page on
    an origin the policy does not allow, before the route runs.

    Why: sign-in also sets a session cookie, and a browser attaches it to requests another website makes
    (an HTML form or a plain fetch). CORS only stops that website from READING the answer; a request
    that needs no preflight (a POST with no JSON body, e.g. "leave group" or "sign out this device") would
    still be carried out. Every browser sends an `Origin` header with such requests, so checking it here
    blocks them. The allowlist is the same one CORS and the WebSocket guard use.

    Requests with no `Origin` and no `Sec-Fetch-Site: cross-site` come from programs (curl, health checks,
    server-to-server), which cannot ride a member's browser cookie, and pass. `Origin: null` (sandboxed
    frames, some redirects) is refused. GET, HEAD and OPTIONS (CORS preflight) are never touched."""

    UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and str(scope.get("method") or "").upper() in self.UNSAFE_METHODS:
            headers = scope.get("headers") or []
            origins = [v for k, v in headers if k.lower() == b"origin"]
            fetch_site = next((v for k, v in headers if k.lower() == b"sec-fetch-site"), b"").decode("latin-1")
            if origins:
                origin = origins[0].decode("latin-1")
                allowed = len(origins) == 1 and current().allows(origin)
            else:
                origin = None
                allowed = fetch_site.strip().lower() != "cross-site"
            if not allowed:
                _log_refusal(str(scope.get("path") or ""), origin, kind="Cross-site request")
                await _send_json(send, 403, {
                    "error": "Forbidden",
                    "status_code": 403,
                    "detail": "Cross-site request refused: this page is not allowed to change data on this server.",
                    "path": str(scope.get("path") or "")[:200],
                })
                return
        await self.app(scope, receive, send)


async def _send_json(send, status_code: int, payload: dict) -> None:
    import json

    body = json.dumps(payload).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": status_code,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-content-type-options", b"nosniff"),
            (b"cache-control", b"no-store"),
        ],
    })
    await send({"type": "http.response.body", "body": body})


class WebSocketOriginGuard:
    """Closes WebSocket handshakes from origins the policy does not allow, before the route runs:
    nothing is accepted, authenticated, counted against connection limits, or registered for presence.
    HTTP requests pass straight through (CORS handles those)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "websocket":
            values = [v for k, v in scope.get("headers") or [] if k.lower() == b"origin"]
            origin = values[0].decode("latin-1") if values else None
            if not current().allows_websocket(origin, header_count=len(values)):
                _log_refusal(str(scope.get("path") or ""), origin)
                message = await receive()  # the client's websocket.connect
                if message.get("type") == "websocket.connect":
                    await send({"type": "websocket.close", "code": WS_CLOSE_ORIGIN_REFUSED, "reason": ""})
                return
        await self.app(scope, receive, send)