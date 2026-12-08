"""
Phase 2H: which browser origins may open the live sockets and call the API with a member's cookie.

WebSocket (all three: /ws/e2ee, /ws/public-chat, /ws/member-presence)
  * the configured frontend origin(s) connect; every other origin is closed during the handshake,
    before the route runs: no accept, no session lookup, no connection slot, no presence record;
  * lookalike domains, `null`, malformed values, missing Origin (production) and localhost
    (production) are refused; localhost works in development;
  * on a real uvicorn server a refused handshake is an HTTP 403, and nothing secret is echoed or logged.

HTTP CORS
  * the frontend origin gets credentialed CORS; other origins and (in production) localhost get none;
  * localhost keeps working in development; the production security policy header has no localhost.

The policy is switched with origin_policy.configure(...) on the real app; one test also starts the
app in a separate process with RENDER=true, to check the production wiring end to end.
"""

import json
import logging
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import auth_cache
import e2ee_db
import e2ee_routes
import origin_policy
import platform_db
import platform_routes
from app import app
from e2ee_routes import SESSION_COOKIE_NAME, realtime_hub

HERE = os.path.dirname(os.path.abspath(__file__))
E2EE, PUBLIC, PRESENCE = "/ws/e2ee", "/ws/public-chat", "/ws/member-presence"
ALL_SOCKETS = (E2EE, PUBLIC, PRESENCE)
SITE = "https://zyphra.in"
WWW = "https://www.zyphra.in"
REFUSED = origin_policy.WS_CLOSE_ORIGIN_REFUSED

LOOKALIKES = (
    "https://zyphra.in.evil.com",   # the real name as a prefix
    "https://evilzyphra.in",        # the real name as a suffix
    "https://evil.com/zyphra.in",   # the real name in a path
    "https://zyphra.in:8443",       # another port
    "http://zyphra.in",             # another scheme
    "https://api.zyphra.in",        # a sub-domain that is not listed
    "https://zyphra.in.",           # trailing dot
    "https://xn--zyphr-ksa.in",     # punycode lookalike
)
MALFORMED = (
    "https://zyphra.in/",           # a path (browsers never send one)
    "zyphra.in",                    # no scheme
    "https://",                     # no host
    "https://zyphra.in:",           # empty port
    "https://zyphra.in:abc",        # bad port
    "https://zyphra.in:99999",      # port out of range
    "https://user@zyphra.in",       # user name
    "https://zyphra.in?x=1",        # query
    "https://zyphra.in#x",          # fragment
    "wss://zyphra.in",              # not a page scheme
    "https://zyphra.in, https://evil.com",  # two values in one header
    "https://zyph ra.in",           # space
    "",                             # empty
)
LOCALHOSTS = ("http://localhost:5173", "http://127.0.0.1:5173", "http://[::1]:5173", "http://localhost:10000",
              "https://localhost")


def _hub_entries(user_id: str) -> int:
    """Presence records for this member (member-presence sockets + public-chat member sockets)."""
    ident = f"user:{user_id}"
    return (sum(1 for v in list(realtime_hub._member_presence_sockets.values()) if v == ident)
            + sum(1 for v in list(realtime_hub._public_member_wallets.values()) if v == ident))


class _OriginBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        origin_policy.configure()  # back to the environment's policy for later test modules

    def setUp(self):
        self._price_before = platform_db.get_platform_settings().get("membership_monthly_fee_eth") or "0"
        platform_db.update_platform_settings({"membership_monthly_fee_eth": "0"}, "test")  # all members count as paid
        auth_cache.invalidate_all()
        e2ee_routes._rate_buckets.clear()
        self.client.cookies.clear()
        self.production()  # most tests: production with one site

    def tearDown(self):
        platform_db.update_platform_settings({"membership_monthly_fee_eth": self._price_before}, "test")
        origin_policy.configure()
        auth_cache.invalidate_all()
        self.client.cookies.clear()

    # ------------------------------------------------------------------ policies
    @staticmethod
    def production(urls=SITE):
        return origin_policy.configure(frontend_urls=urls, production=True)

    @staticmethod
    def development(urls=SITE):
        return origin_policy.configure(frontend_urls=urls, production=False)

    # ------------------------------------------------------------------ helpers
    def _member(self):
        wallet = "0x" + secrets.token_hex(20)
        user, _ = e2ee_db.get_or_create_user_for_wallet(wallet)
        exp = (e2ee_db.now_utc() + timedelta(hours=1)).isoformat()
        token, _ = e2ee_db.create_auth_session(user["user_id"], wallet, exp)
        return {"id": user["user_id"], "wallet": wallet, "token": token}

    @staticmethod
    def _headers(origin=None, member=None, cookie=False):
        h = {}
        if origin is not None:
            h["origin"] = origin
        if member is not None:
            if cookie:
                h["cookie"] = f"{SESSION_COOKIE_NAME}={member['token']}"
            else:
                h["authorization"] = f"Bearer {member['token']}"
        return h

    def _recv(self, ws, timeout=10.0):
        box = {}

        def run():
            try:
                box["frame"] = ws.receive_json()
            except BaseException as exc:
                box["error"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            self.fail(f"no frame and no close within {timeout} s")
        if "error" in box:
            raise box["error"]
        return box["frame"]

    _WELCOME = {E2EE: "authenticated", PUBLIC: "public_connected", PRESENCE: "member_presence_ack"}

    def _open_ok(self, path, origin, member):
        """Connects as `member` from `origin` and checks the socket is welcomed (the full legitimate path)."""
        with self.client.websocket_connect(path, headers=self._headers(origin, member)) as ws:
            frame = self._recv(ws)
            self.assertEqual(frame.get("type"), self._WELCOME[path], f"{path} from {origin}: {frame}")
        return True

    def _refused(self, path, origin=None, member=None, cookie=False) -> int:
        """Opens a socket that must be refused during the handshake; returns the close code."""
        headers = self._headers(origin, member, cookie)
        with self.assertRaises(WebSocketDisconnect) as cm:
            with self.client.websocket_connect(path, headers=headers) as ws:
                ws.send_json({"type": "auth", "token": member["token"] if member else "x"})
                self.fail(f"{path} from {origin!r} was accepted: {self._recv(ws)}")
        return cm.exception.code

    def _state(self):
        return (dict(realtime_hub.connection_counts()), dict(platform_routes._ws_sockets_per_user),
                platform_routes._ws_pending_auth, sum(len(v) for v in realtime_hub._connections.values()))


# ====================================================================================================
# WebSocket origin policy
# ====================================================================================================
class WebSocketOriginTests(_OriginBase):
    # 1 + 2: the configured origin connects on every socket
    def test_01_configured_origin_connects_on_all_three_sockets(self):
        m = self._member()
        for path in ALL_SOCKETS:
            with self.subTest(path=path):
                self._open_ok(path, SITE, m)
        # the browser sends the cookie, not a header: that works too
        with self.client.websocket_connect(E2EE, headers=self._headers(SITE, m, cookie=True)) as ws:
            self.assertEqual(self._recv(ws)["type"], "authenticated")

    # 3
    def test_03_unapproved_external_origin_is_refused(self):
        m = self._member()
        for path in ALL_SOCKETS:
            for origin in ("https://evil.example", "https://attacker.io:443", "http://10.0.0.5:8080"):
                with self.subTest(path=path, origin=origin):
                    self.assertEqual(self._refused(path, origin, m), REFUSED)

    # 4
    def test_04_lookalike_domains_are_refused(self):
        m = self._member()
        for path in ALL_SOCKETS:
            for origin in LOOKALIKES:
                with self.subTest(path=path, origin=origin):
                    self.assertEqual(self._refused(path, origin, m), REFUSED)

    # 5
    def test_05_null_origin_is_refused(self):
        m = self._member()
        for path in ALL_SOCKETS:
            for origin in ("null", "NULL", " null"):
                with self.subTest(path=path, origin=origin):
                    self.assertEqual(self._refused(path, origin, m), REFUSED)
        self.development()  # also in development
        for path in ALL_SOCKETS:
            with self.subTest(path=path, dev=True):
                self.assertEqual(self._refused(path, "null", m), REFUSED)

    # 6
    def test_06_malformed_origins_are_refused(self):
        m = self._member()
        for path in ALL_SOCKETS:
            for origin in MALFORMED:
                with self.subTest(path=path, origin=origin):
                    self.assertEqual(self._refused(path, origin, m), REFUSED)

    # 7
    def test_07_missing_origin_is_refused_in_production(self):
        m = self._member()
        for path in ALL_SOCKETS:
            with self.subTest(path=path):
                self.assertEqual(self._refused(path, None, m), REFUSED)
        # development keeps command-line and test clients (no Origin) working
        self.development()
        for path in ALL_SOCKETS:
            with self.subTest(path=path, dev=True):
                self._open_ok(path, None, m)

    # 8
    def test_08_localhost_is_refused_in_production(self):
        m = self._member()
        for path in ALL_SOCKETS:
            for origin in LOCALHOSTS:
                with self.subTest(path=path, origin=origin):
                    self.assertEqual(self._refused(path, origin, m), REFUSED)

    # 9
    def test_09_localhost_is_accepted_in_development(self):
        self.development()
        m = self._member()
        for path in ALL_SOCKETS:
            for origin in ("http://localhost:5173", "http://localhost:5174", "http://127.0.0.1:4173",
                           "http://[::1]:5173"):
                with self.subTest(path=path, origin=origin):
                    self._open_ok(path, origin, m)
        # development still refuses real outside sites
        self.assertEqual(self._refused(E2EE, "https://evil.example", m), REFUSED)

    # 10
    def test_10_several_configured_origins_are_supported(self):
        self.production(f" {SITE} , {WWW}/ ,https://zyphra-app.vercel.app")  # spaces and a trailing slash
        m = self._member()
        for path in ALL_SOCKETS:
            for origin in (SITE, WWW, "https://zyphra-app.vercel.app", "https://ZYPHRA.in", "https://zyphra.in:443"):
                with self.subTest(path=path, origin=origin):
                    self._open_ok(path, origin, m)
            with self.subTest(path=path, origin="unlisted vercel preview"):
                self.assertEqual(self._refused(path, "https://zyphra-app-git-x.vercel.app", m), REFUSED)

    # 11
    def test_11_refused_origin_uses_no_connection_slot(self):
        m = self._member()
        before = self._state()
        # more refused attempts than the per-member limit (10), each with a VALID session cookie
        for _ in range(platform_routes._WS_MAX_SOCKETS_PER_USER + 5):
            for path in ALL_SOCKETS:
                self._refused(path, "https://evil.example", m, cookie=True)
        self.assertEqual(self._state(), before)
        self.assertEqual(platform_routes._ws_sockets_per_user.get(("public", m["id"]), 0), 0)
        self.assertEqual(platform_routes._ws_sockets_per_user.get(("presence", m["id"]), 0), 0)
        # the member's real tabs still get in
        for path in ALL_SOCKETS:
            self._open_ok(path, SITE, m)

    # 12
    def test_12_refused_origin_creates_no_presence(self):
        m = self._member()
        for path in ALL_SOCKETS:
            self._refused(path, "https://evil.example", m, cookie=True)
            self._refused(path, "https://evil.example", m)
        self.assertEqual(_hub_entries(m["id"]), 0)
        self.assertFalse(realtime_hub.is_user_online(m["id"]))
        self.assertNotIn(m["id"], realtime_hub._connections)

    # 13
    def test_13_refused_origin_never_reaches_session_authentication(self):
        m = self._member()
        with patch.object(e2ee_db, "get_session_by_token", wraps=e2ee_db.get_session_by_token) as lookup, \
                patch.object(platform_routes, "_check_live_member", wraps=platform_routes._check_live_member) as live, \
                patch.object(platform_routes, "_authenticate_live_socket",
                             wraps=platform_routes._authenticate_live_socket) as auth:
            for path in ALL_SOCKETS:
                for origin in ("https://evil.example", "null", None, "http://localhost:5173"):
                    self._refused(path, origin, m, cookie=True)
            self.assertEqual(lookup.call_count, 0)
            self.assertEqual(live.call_count, 0)
            self.assertEqual(auth.call_count, 0)
            # control: an allowed origin does reach authentication
            self._open_ok(PRESENCE, SITE, m)
            self.assertGreater(live.call_count, 0)

    def test_14_same_policy_on_every_socket(self):
        """Every case gives the same answer on all three sockets."""
        m = self._member()
        cases = [SITE, None, "null", "https://evil.example", "http://localhost:5173", LOOKALIKES[0], MALFORMED[0]]
        for origin in cases:
            answers = set()
            for path in ALL_SOCKETS:
                try:
                    self._open_ok(path, origin, m)
                    answers.add("open")
                except WebSocketDisconnect as exc:
                    answers.add(exc.code)
            with self.subTest(origin=origin):
                self.assertEqual(len(answers), 1, f"{origin!r}: {answers}")

    def test_15_refusal_and_log_carry_no_secret(self):
        m = self._member()
        origin_policy._log_state.update(window_start=time.monotonic(), logged=0, suppressed=0)
        with self.assertLogs("zyphra.origin_policy", level="WARNING") as logs:
            self._refused(E2EE, "https://evil.example", m, cookie=True)
            self._refused(PUBLIC, "https://evil.example", m)
        text = "\n".join(logs.output)
        self.assertIn("evil.example", text)
        self.assertNotIn(m["token"], text)
        self.assertNotIn(SESSION_COOKIE_NAME, text)
        self.assertNotIn("Bearer", text)

    def test_16_legitimate_socket_limits_and_close_codes_unchanged(self):
        """From the allowed origin, the existing rules still apply: bad session 4401, 10 tabs per member."""
        bad = {"token": "not-a-session"}
        with self.client.websocket_connect(PRESENCE, headers={"origin": SITE}) as ws:
            ws.send_json({"type": "member_online", "token": bad["token"]})
            with self.assertRaises(WebSocketDisconnect) as cm:
                self._recv(ws)
            self.assertEqual(cm.exception.code, 4401)
        m = self._member()
        opened = []
        try:
            for _ in range(platform_routes._WS_MAX_SOCKETS_PER_USER):
                cm_ = self.client.websocket_connect(PRESENCE, headers=self._headers(SITE, m))
                ws = cm_.__enter__()
                opened.append(cm_)
                self.assertEqual(self._recv(ws)["type"], "member_presence_ack")
            with self.client.websocket_connect(PRESENCE, headers=self._headers(SITE, m)) as ws:
                with self.assertRaises(WebSocketDisconnect) as cm:
                    self._recv(ws)
                self.assertEqual(cm.exception.code, 4503)
        finally:
            for cm_ in opened:
                cm_.__exit__(None, None, None)


# ====================================================================================================
# HTTP CORS
# ====================================================================================================
class HttpCorsTests(_OriginBase):
    def _get(self, origin, path="/api/health", **kw):
        return self.client.get(path, headers={"Origin": origin, **kw.pop("headers", {})}, **kw)

    def _preflight(self, origin, path="/api/e2ee/me"):
        return self.client.options(path, headers={
            "Origin": origin, "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization,content-type"})

    def test_01_production_frontend_origin_is_accepted(self):
        self.production(f"{SITE},{WWW}")
        for origin in (SITE, WWW):
            with self.subTest(origin=origin):
                r = self._get(origin)
                self.assertEqual(r.headers.get("access-control-allow-origin"), origin)
                self.assertEqual(r.headers.get("access-control-allow-credentials"), "true")
                p = self._preflight(origin)
                self.assertEqual(p.status_code, 200)
                self.assertEqual(p.headers.get("access-control-allow-origin"), origin)

    def test_02_unapproved_origin_gets_no_cors(self):
        for origin in ("https://evil.example", "null") + LOOKALIKES + MALFORMED[:3]:
            with self.subTest(origin=origin):
                self.assertIsNone(self._get(origin).headers.get("access-control-allow-origin"))
                p = self._preflight(origin)
                self.assertEqual(p.status_code, 400)
                self.assertIsNone(p.headers.get("access-control-allow-origin"))

    def test_03_localhost_gets_no_cors_in_production(self):
        for origin in LOCALHOSTS + ("http://localhost:5199",):
            with self.subTest(origin=origin):
                self.assertIsNone(self._get(origin).headers.get("access-control-allow-origin"))
                self.assertIsNone(self._preflight(origin).headers.get("access-control-allow-origin"))
        csp = self.client.get("/api/health").headers.get("content-security-policy", "")
        self.assertNotIn("localhost", csp)
        self.assertNotIn("127.0.0.1", csp)

    def test_04_localhost_still_works_in_development(self):
        self.development()
        for origin in ("http://localhost:5173", "http://localhost:5199", "http://127.0.0.1:5173", "http://[::1]:5173"):
            with self.subTest(origin=origin):
                self.assertEqual(self._get(origin).headers.get("access-control-allow-origin"), origin)
                p = self._preflight(origin)
                self.assertEqual(p.status_code, 200)
                self.assertEqual(p.headers.get("access-control-allow-origin"), origin)
        self.assertIn("ws://localhost:*", self.client.get("/api/health").headers.get("content-security-policy", ""))
        self.assertIsNone(self._get("https://evil.example").headers.get("access-control-allow-origin"))

    def test_05_credentialed_requests_keep_working(self):
        m = self._member()
        # cookie, as the browser sends it
        self.client.cookies.set(SESSION_COOKIE_NAME, m["token"])
        r = self._get(SITE, "/api/e2ee/me")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.headers.get("access-control-allow-origin"), SITE)
        self.assertEqual(r.headers.get("access-control-allow-credentials"), "true")
        self.client.cookies.clear()
        # bearer header
        r = self._get(SITE, "/api/e2ee/me", headers={"Authorization": f"Bearer {m['token']}"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.headers.get("access-control-allow-origin"), SITE)
        # sign-in challenge (a POST with a JSON body) from the site
        r = self.client.post("/api/e2ee/auth/challenge", json={"wallet_address": m["wallet"]},
                             headers={"Origin": SITE})
        self.assertLess(r.status_code, 500, r.text)
        self.assertEqual(r.headers.get("access-control-allow-origin"), SITE)
        # the same cookie from another site still reaches the API (CORS is the browser's job), but the
        # browser gets no CORS grant, so the page cannot read the answer
        self.client.cookies.set(SESSION_COOKIE_NAME, m["token"])
        r = self._get("https://evil.example", "/api/e2ee/me")
        self.assertIsNone(r.headers.get("access-control-allow-origin"))


# ====================================================================================================
# Policy parsing and the production wiring
# ====================================================================================================
class OriginParsingTests(unittest.TestCase):
    def test_normalisation(self):
        p = origin_policy.parse_origin
        self.assertEqual(p("https://zyphra.in"), ("https", "zyphra.in", 443))
        self.assertEqual(p("HTTPS://ZyPhRa.IN:443"), ("https", "zyphra.in", 443))
        self.assertEqual(p("http://localhost:5173"), ("http", "localhost", 5173))
        self.assertEqual(p("http://[::1]:5173"), ("http", "::1", 5173))
        self.assertEqual(p("https://zyphra.in/", allow_trailing_slash=True), ("https", "zyphra.in", 443))
        for bad in MALFORMED + ("null", None, 42, "https://zyphra.in." , "http://[::1", "http://[zz]:1"):
            with self.subTest(bad=bad):
                self.assertIsNone(p(bad))

    def test_production_detection_uses_the_existing_rule(self):
        cases = [({"RENDER": "true"}, True), ({"RENDER": "1"}, True), ({"ENVIRONMENT": "production"}, True),
                 ({"ENVIRONMENT": "Production "}, True), ({}, False), ({"RENDER": "false"}, False),
                 ({"ENVIRONMENT": "staging"}, False)]
        for env, expected in cases:
            with self.subTest(env=env), patch.dict(os.environ, env, clear=False):
                for k in ("RENDER", "ENVIRONMENT"):
                    if k not in env:
                        os.environ.pop(k, None)
                self.assertEqual(origin_policy.is_production_env(), expected)
        import app as app_module
        with patch.dict(os.environ, {"RENDER": "true"}):
            self.assertTrue(app_module._is_render_or_prod())

    def test_invalid_frontend_url_entries_are_ignored_and_reported(self):
        with self.assertLogs("zyphra.origin_policy", level="WARNING") as logs:
            pol = origin_policy.configure(frontend_urls="https://zyphra.in, zyphra.in, *", production=True)
        try:
            self.assertEqual(pol.allowed, frozenset({("https", "zyphra.in", 443)}))
            self.assertTrue(any("ignored" in line for line in logs.output))
            self.assertFalse(pol.allows("https://anything.example"))  # "*" never means everyone
        finally:
            origin_policy.configure()


class ProductionStartupTests(unittest.TestCase):
    """The app started the way Render starts it (RENDER=true): no test override of the policy."""

    def test_render_start_uses_frontend_url_only(self):
        code = r"""
import json, os, sys
sys.path.insert(0, %r)
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
import app, origin_policy
c = TestClient(app.app)   # no start-up (no database needed for these checks)
out = {"production": origin_policy.current().production}
def acao(o):
    return c.get("/api/health", headers={"Origin": o}).headers.get("access-control-allow-origin")
out["site"] = acao("https://zyphra.in"); out["www"] = acao("https://www.zyphra.in")
out["localhost"] = acao("http://localhost:5173"); out["evil"] = acao("https://evil.example")
out["csp_has_localhost"] = "localhost" in c.get("/api/health").headers.get("content-security-policy", "")
def ws(o):
    try:
        with c.websocket_connect("/ws/member-presence", headers={"origin": o} if o else {}) as s:
            return "accepted"
    except WebSocketDisconnect as e:
        return e.code
out["ws_localhost"] = ws("http://localhost:5173"); out["ws_none"] = ws(None); out["ws_evil"] = ws("https://evil.example")
print("RESULT " + json.dumps(out))
""" % HERE
        env = {k: v for k, v in os.environ.items() if k not in ("TESTING", "ENVIRONMENT", "ALLOW_SQLITE_FALLBACK")}
        env.update({"RENDER": "true", "FRONTEND_URL": "https://zyphra.in,https://www.zyphra.in",
                    "NEON_DATABASE_URL": "", "DATABASE_URL": "", "POSTGRES_URL": ""})
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                               timeout=120, cwd=tmp)
        line = next((ln for ln in r.stdout.splitlines() if ln.startswith("RESULT ")), None)
        self.assertIsNotNone(line, r.stdout[-2000:] + r.stderr[-2000:])
        out = json.loads(line[7:])
        self.assertTrue(out["production"])
        self.assertEqual(out["site"], "https://zyphra.in")
        self.assertEqual(out["www"], "https://www.zyphra.in")
        self.assertIsNone(out["localhost"])
        self.assertIsNone(out["evil"])
        self.assertFalse(out["csp_has_localhost"])
        self.assertEqual(out["ws_localhost"], REFUSED)
        self.assertEqual(out["ws_none"], REFUSED)
        self.assertEqual(out["ws_evil"], REFUSED)


# ====================================================================================================
# A real server: what a browser actually sees
# ====================================================================================================
class RealServerOriginTests(_OriginBase):
    @classmethod
    def setUpClass(cls):
        import uvicorn

        super().setUpClass()
        cls.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, lifespan="off", log_level="critical"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        deadline = time.monotonic() + 10
        while not cls.server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        cls.port = cls.server.servers[0].sockets[0].getsockname()[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(10)
        super().tearDownClass()

    def _connect(self, path, origin, member, extra_headers=()):
        from websockets.sync.client import connect

        headers = [("Cookie", f"{SESSION_COOKIE_NAME}={member['token']}"), *extra_headers]
        return connect(f"ws://127.0.0.1:{self.port}{path}", origin=origin, additional_headers=headers,
                       open_timeout=10, close_timeout=2)

    def test_refused_handshake_is_http_403_without_secrets(self):
        from websockets.exceptions import InvalidStatus

        m = self._member()
        before = self._state()
        for path in ALL_SOCKETS:
            for origin in ("https://evil.example", "http://localhost:5173", "null"):
                with self.subTest(path=path, origin=origin):
                    with self.assertRaises(InvalidStatus) as cm:
                        self._connect(path, origin, m)
                    resp = cm.exception.response
                    self.assertEqual(resp.status_code, 403)
                    body = (resp.body or b"").decode("latin-1")
                    self.assertNotIn(m["token"], body)
                    self.assertNotIn(m["token"], json.dumps(dict(resp.headers)))
        self.assertEqual(self._state(), before)

    def test_two_origin_headers_are_refused(self):
        """Malformed request a browser never sends: the allowed origin plus a second Origin header."""
        from websockets.exceptions import InvalidStatus

        m = self._member()
        for path in ALL_SOCKETS:
            with self.subTest(path=path):
                with self.assertRaises(InvalidStatus) as cm:
                    self._connect(path, SITE, m, extra_headers=[("Origin", "https://evil.example")])
                # the server's WebSocket layer already rejects the duplicate header (400); either way refused
                self.assertIn(cm.exception.response.status_code, (400, 403))

    def test_allowed_origin_connects_on_a_real_server(self):
        m = self._member()
        for path in ALL_SOCKETS:
            with self.subTest(path=path):
                conn = self._connect(path, SITE, m)
                try:
                    if path == E2EE:
                        frame = json.loads(conn.recv(timeout=10))
                    else:
                        conn.send(json.dumps({"type": "auth", "token": m["token"]}))
                        frame = json.loads(conn.recv(timeout=10))
                    self.assertEqual(frame["type"], self._WELCOME[path])
                finally:
                    conn.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.CRITICAL)
    unittest.main()
