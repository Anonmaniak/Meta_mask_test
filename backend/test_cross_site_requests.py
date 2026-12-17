"""
Cross-site requests and simultaneous users.

1. A web page on another site must not be able to change a member's data by making their browser send
   a request with the session cookie (CSRF). origin_policy.CrossSiteRequestGuard refuses POST / PUT /
   PATCH / DELETE whose Origin is not on the allowlist, before any route runs.
2. The live hub's online counts are read from worker threads while sockets join and leave; that must
   never crash a request.
3. The rate limiter is shared by all worker threads; parallel requests must never get past the limit
   or crash it.
"""
import base64
import os
import secrets
import sys
import threading
import time
import unittest

os.environ["TESTING"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from eth_account import Account
from fastapi import HTTPException

import e2ee_db
import e2ee_routes
import origin_policy
import platform_db
from test_e2ee_security import generate_signed_test_device
from test_user_isolation import _Fixtures

SITE = "https://zyphra.in"
EVIL = "https://evil.example"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class CrossSiteRequestTests(_Fixtures):
    __test__ = True

    def setUp(self):
        super().setUp()
        e2ee_routes._rate_buckets.clear()
        platform_db.auth_cache.invalidate_all()
        origin_policy.configure(frontend_urls=f"{SITE},https://www.zyphra.in", production=True)

    def tearDown(self):
        origin_policy.configure()
        super().tearDown() if hasattr(super(), "tearDown") else None

    # -- helpers ------------------------------------------------------------------------------------
    def _member(self, keep_cookie: bool = False):
        data = self._siwe_login(Account.create())
        if not keep_cookie:
            self.client.cookies.clear()
        uid = data["user"]["user_id"]
        h = {"Authorization": f"Bearer {data['session_token']}"}
        dev = f"dev_x_{secrets.token_hex(5)}"
        bundle, _ = generate_signed_test_device(uid, dev)
        self.assertEqual(self.client.post("/api/e2ee/devices/register", json=bundle, headers=h).status_code, 200)
        return {"uid": uid, "h": h, "dev": dev}

    def _group_with_invited_victim(self):
        owner = self._member()
        victim = self._member(keep_cookie=True)  # the victim's browser holds the session cookie
        gid = self._create_group(owner["h"], owner["dev"], visibility="invite_only").json()["group"]["group_id"]
        epoch = e2ee_db.get_mls_group(gid)["current_epoch"]
        r = self.client.post(f"/api/e2ee/groups/{gid}/commits", headers=owner["h"], json={
            "committer_device_id": owner["dev"], "expected_epoch": epoch, "commit_type": "add",
            "mls_commit_b64": _b64(secrets.token_bytes(96)),
            "added_members": [{"user_id": victim["uid"], "device_id": victim["dev"], "role": "member"}],
            "welcomes": [{"target_user_id": victim["uid"], "target_device_id": victim["dev"],
                          "mls_welcome_b64": _b64(secrets.token_bytes(120))}]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(self.client.cookies.get(e2ee_routes.SESSION_COOKIE_NAME))
        return owner, victim, gid

    def _refused(self, r):
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("Cross-site request refused", r.text)

    # -- the attack is refused ------------------------------------------------------------------------
    def test_foreign_site_cannot_act_with_the_members_cookie(self):
        _owner, victim, gid = self._group_with_invited_victim()
        evil = {"Origin": EVIL, **FORM}

        self._refused(self.client.post(f"/api/e2ee/groups/{gid}/invitation/accept", headers=evil, content=b"x=1"))
        self.assertFalse(e2ee_db.is_active_group_member(gid, victim["uid"]))

        self._refused(self.client.post(f"/api/e2ee/devices/{victim['dev']}/revoke", headers=evil, content=b"x=1"))
        self.assertEqual(e2ee_db.get_device(victim["dev"])["status"], "active")

        self._refused(self.client.post("/api/e2ee/auth/logout", headers=evil, content=b"x=1"))
        self.assertEqual(self.client.get("/api/e2ee/me").status_code, 200)  # still signed in

        # JSON bodies and the other unsafe methods are refused the same way
        self._refused(self.client.post("/api/platform/profile/history", headers={"Origin": EVIL}, json={}))
        self._refused(self.client.patch("/api/platform/profile", headers={"Origin": EVIL}, json={"bio": "x"}))
        self._refused(self.client.put("/api/e2ee/history/key", headers={"Origin": EVIL}, json={}))
        self._refused(self.client.delete("/api/platform/blocks/usr_whatever", headers={"Origin": EVIL}))

    def test_suspicious_origins_are_refused(self):
        _owner, victim, gid = self._group_with_invited_victim()
        url = f"/api/e2ee/groups/{gid}/invitation/accept"
        self._refused(self.client.post(url, headers={"Origin": "null", **FORM}, content=b""))
        self._refused(self.client.post(url, headers={"Origin": "http://zyphra.in", **FORM}, content=b""))  # not https
        self._refused(self.client.post(url, headers={"Origin": "https://zyphra.in.evil.example", **FORM}, content=b""))
        self._refused(self.client.post(url, headers={"Origin": "http://localhost:5173", **FORM}, content=b""))  # prod
        self._refused(self.client.post(url, headers={"Sec-Fetch-Site": "cross-site", **FORM}, content=b""))  # no Origin
        # two Origin headers: never sent by a browser
        self._refused(self.client.post(url, headers=[("origin", SITE), ("origin", EVIL)], content=b""))
        self.assertFalse(e2ee_db.is_active_group_member(gid, victim["uid"]))

    # -- the real app keeps working -------------------------------------------------------------------
    def test_the_real_site_still_works(self):
        _owner, victim, gid = self._group_with_invited_victim()
        r = self.client.post(f"/api/e2ee/groups/{gid}/invitation/accept",
                             headers={"Origin": SITE, "Sec-Fetch-Site": "cross-site", **victim["h"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.headers.get("access-control-allow-origin"), SITE)
        self.assertTrue(e2ee_db.is_active_group_member(gid, victim["uid"]))
        r = self.client.post(f"/api/platform/groups/{gid}/leave", headers={"Origin": "https://www.zyphra.in", **victim["h"]})
        self.assertEqual(r.status_code, 200, r.text)

    def test_programs_without_origin_and_safe_methods_are_unaffected(self):
        m = self._member()
        # curl / server-to-server: no Origin, no Sec-Fetch-Site
        self.assertEqual(self.client.post("/api/e2ee/auth/logout", headers=m["h"]).status_code, 200)
        # GET from another site is not blocked here (CORS keeps the answer from that site)
        self.assertEqual(self.client.get("/api/health", headers={"Origin": EVIL}).status_code, 200)
        # CORS preflight still answered normally
        pre = self.client.options("/api/e2ee/auth/logout", headers={
            "Origin": SITE, "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization"})
        self.assertEqual(pre.status_code, 200)
        self.assertEqual(pre.headers.get("access-control-allow-origin"), SITE)

    def test_local_development_origins_work_in_development(self):
        origin_policy.configure(frontend_urls="http://localhost:5173", production=False)
        m = self._member()
        for o in ("http://localhost:5173", "http://127.0.0.1:5174"):
            data = self._siwe_login(Account.create())
            self.client.cookies.clear()
            r = self.client.post("/api/e2ee/auth/logout", headers={
                "Origin": o, "Authorization": f"Bearer {data['session_token']}"})
            self.assertEqual(r.status_code, 200, r.text)
        self._refused(self.client.post("/api/e2ee/auth/logout", headers={"Origin": EVIL, **m["h"]}))


class SimultaneousUsersTests(unittest.TestCase):
    def test_online_counts_never_crash_while_people_join_and_leave(self):
        import chat_db

        chat_db.init_chat_db()
        platform_db.ensure_platform_tables()
        hub = e2ee_routes.E2EERealtimeHub()

        class FakeSocket:
            pass

        for i in range(300):
            ws = FakeSocket()
            hub._public_connections.add(ws)
            hub._member_presence_sockets[ws] = f"user:u{i}"
            hub._connections.setdefault(f"u{i}", set()).add(FakeSocket())
        stop = time.monotonic() + 2.0
        errors = []

        def churn():  # the event loop: sockets connecting and leaving
            i = 0
            while time.monotonic() < stop:
                ws = FakeSocket()
                hub._public_connections.add(ws)
                hub._member_presence_sockets[ws] = f"user:x{i}"
                hub._connections.setdefault(f"x{i}", set()).add(ws)
                hub._public_connections.discard(ws)
                hub._member_presence_sockets.pop(ws, None)
                hub._connections.pop(f"x{i}", None)
                i += 1

        def read():  # REST handlers in worker threads
            while time.monotonic() < stop:
                try:
                    stats = hub._compute_online_stats(True, True)
                    hub.is_user_online("u1")
                    assert stats["active_live"] >= 300
                except Exception as exc:  # noqa: BLE001
                    errors.append(repr(exc))

        threads = [threading.Thread(target=churn)] + [threading.Thread(target=read) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [], errors[:3])

    def test_rate_limit_holds_under_parallel_requests(self):
        e2ee_routes._rate_buckets.clear()
        # many other members' buckets, so the clean-up path runs while requests race
        for i in range(5100):
            e2ee_routes._rate_buckets[f"filler{i}"] = [time.monotonic()]
        allowed, refused, crashed = [], [], []
        barrier = threading.Barrier(40)

        def hit(n):
            barrier.wait()
            for _ in range(5):
                try:
                    e2ee_routes._check_rate_limit("parallel_test", "member_1", max_hits=25, window_sec=60.0)
                    allowed.append(n)
                except HTTPException as he:
                    (refused if he.status_code == 429 else crashed).append(he.status_code)
                except Exception as exc:  # noqa: BLE001
                    crashed.append(repr(exc))

        threads = [threading.Thread(target=hit, args=(n,)) for n in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        e2ee_routes._rate_buckets.clear()
        self.assertEqual(crashed, [])
        self.assertEqual(len(allowed), 25)  # exactly the limit, never more
        self.assertEqual(len(refused), 200 - 25)


if __name__ == "__main__":
    unittest.main()
