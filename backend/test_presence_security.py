"""
Presence sockets (/ws/member-presence and the presence part of /ws/public-chat) after Phase 2C:

* only a signed-in, paid, non-suspended member can publish presence, and it is always their OWN
  (identity from the session, never from a wallet or user id in a frame);
* unauthenticated, invalid, expired, revoked, unpaid and suspended sessions are rejected and never
  receive member counts;
* presence disappears when the socket closes, when it goes silent, and when the session stops being
  valid while connected;
* limits: sockets per member, sockets still signing in, and unauthenticated sockets never use capacity.
"""

import os
import secrets
import sys
import time
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import auth_cache
import capacity
import e2ee_db
import platform_db
import platform_routes
from app import app
from e2ee_routes import realtime_hub

PRESENCE = "/ws/member-presence"
PUBLIC = "/ws/public-chat"


class _PresenceBase(unittest.TestCase):
    """Shared set-up and helpers (no tests of its own)."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def setUp(self):
        self._settings_before = platform_db.get_platform_settings()
        platform_db.update_platform_settings({"platform_entry_fee_usd": 0}, "test")  # everyone counts as paid
        auth_cache.invalidate_all()
        self.client.cookies.clear()

    def tearDown(self):
        platform_db.update_platform_settings(
            {"platform_entry_fee_usd": self._settings_before.get("platform_entry_fee_usd", 0)}, "test")
        auth_cache.invalidate_all()

    # ------------------------------------------------------------------ helpers
    def _member(self, hours: float = 1.0):
        wallet = "0x" + secrets.token_hex(20)
        user, _ = e2ee_db.get_or_create_user_for_wallet(wallet)
        exp = (e2ee_db.now_utc() + timedelta(hours=hours)).isoformat()
        token, _ = e2ee_db.create_auth_session(user["user_id"], wallet, exp)
        return {"id": user["user_id"], "wallet": wallet, "token": token}

    def _recv(self, ws, timeout: float = 10.0):
        """self._recv(ws), but a server that neither answers nor closes fails the test instead of
        hanging it (the test client's own receive has no timeout)."""
        import threading

        box = {}

        def run():
            try:
                box["frame"] = ws.receive_json()
            except BaseException as exc:  # WebSocketDisconnect etc. is re-raised below
                box["error"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            self.fail(f"no frame and no close within {timeout} s")
        if "error" in box:
            raise box["error"]
        return box["frame"]

    def _closed_with(self, ws, first_frame=None) -> int:
        """Sends `first_frame` (if any) and returns the close code; fails if the server sent data instead."""
        with self.assertRaises(WebSocketDisconnect) as cm:
            if first_frame is not None:
                ws.send_json(first_frame)
            frame = self._recv(ws)
            self.fail(f"expected the socket to be closed, got {frame}")
        return cm.exception.code

    def _presence(self, member, **extra):
        return {"type": "member_online", "token": member["token"], "wallet_address": member["wallet"], **extra}

    @staticmethod
    def _online(member) -> bool:
        return realtime_hub.is_user_online(member["id"])

    def _wait_until(self, cond, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if cond():
                return True
            time.sleep(0.02)
        return cond()

    def _pong(self, ws):
        for _ in range(8):
            frame = self._recv(ws)
            if frame.get("type") == "pong":
                return frame
        raise AssertionError("no pong")

    @staticmethod
    def _username(member) -> str:
        return (e2ee_db.get_user_by_id(member["id"]) or {}).get("username") or ""


class PresenceSecurityTests(_PresenceBase):
    # ------------------------------------------------------------------ authentication
    def test_member_presence_without_a_session_is_rejected(self):
        victim = self._member()
        before = realtime_hub.connection_counts()["member_presence"]
        for frame in (
            {"type": "member_online", "wallet_address": victim["wallet"]},  # the old way: just claim a wallet
            {"type": "member_online", "user_id": victim["id"]},
            {"type": "hello"},
        ):
            with self.client.websocket_connect(PRESENCE) as ws:
                self.assertEqual(self._closed_with(ws, frame), 4401)
        self.assertFalse(self._online(victim))
        self.assertEqual(realtime_hub.connection_counts()["member_presence"], before)

    def test_invalid_expired_and_revoked_sessions_are_rejected(self):
        expired = self._member(hours=-1)
        revoked = self._member()
        e2ee_db.revoke_session_token(revoked["token"])
        auth_cache.invalidate_all()
        for url, frame_type in ((PRESENCE, "member_online"), (PUBLIC, "auth")):
            for token in ("not-a-real-token", "", expired["token"], revoked["token"]):
                with self.client.websocket_connect(url) as ws:
                    self.assertEqual(self._closed_with(ws, {"type": frame_type, "token": token}), 4401, (url, token[:6]))
        self.assertFalse(self._online(expired))
        self.assertFalse(self._online(revoked))

    def test_unpaid_and_suspended_members_are_rejected(self):
        unpaid = self._member()
        platform_db.update_platform_settings(
            {"platform_entry_fee_usd": 10, "use_live_eth_price": False, "eth_usd_price": 2500.0}, "test")
        auth_cache.invalidate_all()
        for url, frame_type in ((PRESENCE, "member_online"), (PUBLIC, "auth")):
            with self.client.websocket_connect(url) as ws:
                self.assertEqual(self._closed_with(ws, {"type": frame_type, "token": unpaid["token"]}), 4402)
        platform_db.update_platform_settings({"platform_entry_fee_usd": 0}, "test")
        auth_cache.invalidate_all()

        suspended = self._member()
        real_get_user = e2ee_db.get_user_by_id
        until = (e2ee_db.now_utc() + timedelta(days=1)).isoformat()

        def suspended_user(uid):
            user = real_get_user(uid)
            if user and uid == suspended["id"]:
                user = {**user, "account_status": "suspended", "suspended_until": until}
            return user

        with patch.object(e2ee_db, "get_user_by_id", side_effect=suspended_user):
            for url, frame_type in ((PRESENCE, "member_online"), (PUBLIC, "auth")):
                with self.client.websocket_connect(url) as ws:
                    self.assertEqual(self._closed_with(ws, {"type": frame_type, "token": suspended["token"]}), 4403)
        self.assertFalse(self._online(unpaid))
        self.assertFalse(self._online(suspended))

    def test_a_stale_cookie_does_not_block_a_valid_token_in_the_first_frame(self):
        alice = self._member()
        self.client.cookies.set(platform_routes.SESSION_COOKIE_NAME, "stale-cookie-token")
        try:
            with self.client.websocket_connect(PRESENCE) as ws:
                ws.send_json(self._presence(alice))
                self.assertEqual(self._recv(ws)["type"], "member_presence_ack")
                self.assertTrue(self._online(alice))
        finally:
            self.client.cookies.clear()

    # ------------------------------------------------------------------ impersonation
    def test_member_presence_is_always_the_signed_in_member(self):
        alice, bob = self._member(), self._member()
        with self.client.websocket_connect(PRESENCE) as ws:
            ws.send_json({"type": "member_online", "token": alice["token"], "wallet_address": bob["wallet"]})
            self.assertEqual(self._recv(ws)["type"], "member_presence_ack")
            self.assertTrue(self._online(alice))
            self.assertFalse(self._online(bob))
            # later frames naming someone else change nothing (and do no database lookups)
            with patch.object(e2ee_db, "get_user_by_wallet", side_effect=AssertionError("no lookup")) as lookup:
                for _ in range(20):
                    ws.send_json({"type": "member_online", "wallet_address": bob["wallet"], "user_id": bob["id"]})
                ws.send_json({"type": "ping"})
                self.assertEqual(self._recv(ws)["type"], "pong")
                self.assertEqual(lookup.call_count, 0)
            self.assertTrue(self._online(alice))
            self.assertFalse(self._online(bob))

    def test_public_chat_presence_status_cannot_name_someone_else(self):
        alice, bob = self._member(), self._member()
        with self.client.websocket_connect(PUBLIC) as ws:
            ws.send_json({"type": "auth", "token": alice["token"]})
            self.assertEqual(self._recv(ws)["type"], "public_connected")
            ws.send_json({"type": "presence_status", "wallet_address": bob["wallet"]})
            ws.send_json({"type": "ping"})
            self._pong(ws)
            self.assertFalse(self._online(bob))
            self.assertTrue(self._online(alice))  # the claim only switched Alice's own presence on

            ws.send_json({"type": "presence_status", "wallet_address": None})  # Alice switches herself off
            ws.send_json({"type": "ping"})
            pong = self._pong(ws)
            self.assertNotIn("active_live", pong["online"])  # a "watching" socket gets no member counts
            self.assertFalse(self._online(alice))

    # ------------------------------------------------------------------ legitimate use
    def test_signed_in_member_presence_works(self):
        alice, bob = self._member(), self._member()
        with self.client.websocket_connect(PRESENCE) as ws:
            ws.send_json(self._presence(alice))
            ack = self._recv(ws)
            self.assertEqual(ack["type"], "member_presence_ack")
            self.assertGreaterEqual(ack["online"]["active_live"], 1)
            ws.send_json({"type": "ping"})
            self.assertEqual(self._recv(ws)["type"], "pong")
            self.assertTrue(self._online(alice))
            # Bob (paid member) sees Alice online in member search
            r = self.client.get("/api/platform/users/search", params={"q": self._username(alice)},
                                headers={"Authorization": f"Bearer {bob['token']}"})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertTrue(any(u["user_id"] == alice["id"] and u["online"] for u in r.json()["users"]))
            # ...unless Alice hides her online status
            r = self.client.patch("/api/platform/profile", json={"show_online_presence": False},
                                  headers={"Authorization": f"Bearer {alice['token']}"})
            self.assertEqual(r.status_code, 200, r.text)
            r = self.client.get("/api/platform/users/search", params={"q": self._username(alice)},
                                headers={"Authorization": f"Bearer {bob['token']}"})
            self.assertFalse(any(u["user_id"] == alice["id"] and u["online"] for u in r.json()["users"]))

    def test_handshake_bearer_header_also_authenticates(self):
        alice = self._member()
        with self.client.websocket_connect(PRESENCE, headers={"Authorization": f"Bearer {alice['token']}"}) as ws:
            ws.send_json({"type": "member_online"})  # the app's usual first frame, no token needed here
            self.assertEqual(self._recv(ws)["type"], "member_presence_ack")
            self.assertTrue(self._online(alice))

    def test_unauthenticated_users_cannot_read_member_presence(self):
        r = self.client.get("/api/platform/users/search", params={"q": "a"})
        self.assertEqual(r.status_code, 401)
        with self.client.websocket_connect(PRESENCE) as ws:  # closed before any count is sent
            self.assertEqual(self._closed_with(ws, {"type": "member_online"}), 4401)

    # ------------------------------------------------------------------ cleanup
    def test_disconnect_removes_presence_and_frees_the_slot(self):
        alice = self._member()
        before = realtime_hub.connection_counts()
        with self.client.websocket_connect(PRESENCE) as ws, self.client.websocket_connect(PUBLIC) as pub:
            ws.send_json(self._presence(alice))
            self._recv(ws)
            pub.send_json({"type": "auth", "token": alice["token"]})
            self._recv(pub)
            self.assertTrue(self._online(alice))
            self.assertEqual(platform_routes._ws_sockets_per_user.get(("presence", alice["id"])), 1)
        self.assertTrue(self._wait_until(lambda: not self._online(alice)))
        self.assertTrue(self._wait_until(lambda: realtime_hub.connection_counts() == before))
        self.assertTrue(self._wait_until(lambda: ("presence", alice["id"]) not in platform_routes._ws_sockets_per_user
                                         and ("public", alice["id"]) not in platform_routes._ws_sockets_per_user))

    def test_session_that_ends_while_connected_closes_the_socket(self):
        cases = (
            ("revoked", lambda m: e2ee_db.revoke_session_token(m["token"]), 4401),
            ("membership lapsed", lambda m: platform_db.update_platform_settings(
                {"platform_entry_fee_usd": 10, "use_live_eth_price": False, "eth_usd_price": 2500.0}, "test"), 4402),
        )
        for label, end_it, code in cases:
            for url, frame in ((PRESENCE, "member_online"), (PUBLIC, "auth")):
                platform_db.update_platform_settings({"platform_entry_fee_usd": 0}, "test")
                m = self._member()
                with patch.object(platform_routes, "_WS_RECHECK_SECS", 0.0):
                    with self.client.websocket_connect(url) as ws:
                        ws.send_json({"type": frame, "token": m["token"]})
                        self._recv(ws)
                        self.assertTrue(self._online(m), (label, url))
                        end_it(m)
                        auth_cache.invalidate_all()
                        with self.assertRaises(WebSocketDisconnect) as cm:
                            ws.send_json({"type": "ping"})
                            self._pong(ws)  # a pong would mean the socket is still open
                        self.assertEqual(cm.exception.code, code, (label, url))
                self.assertTrue(self._wait_until(lambda: not self._online(m)), (label, url))

    def test_expired_session_closes_the_socket(self):
        m = self._member(hours=1)
        later = e2ee_db.now_utc() + timedelta(hours=2)
        with patch.object(platform_routes, "_WS_RECHECK_SECS", 0.0):
            with self.client.websocket_connect(PRESENCE) as ws:
                ws.send_json(self._presence(m))
                self._recv(ws)
                with patch.object(e2ee_db, "now_utc", return_value=later):
                    auth_cache.invalidate_all()
                    with self.assertRaises(WebSocketDisconnect) as cm:
                        ws.send_json({"type": "ping"})
                        self._recv(ws)
                self.assertEqual(cm.exception.code, 4401)
        self.assertTrue(self._wait_until(lambda: not self._online(m)))

    def test_silent_socket_is_closed_and_cleaned_up(self):
        m = self._member()
        with patch.object(platform_routes, "_WS_IDLE_TIMEOUT_SECS", 0.3):
            with self.client.websocket_connect(PRESENCE) as ws:
                ws.send_json(self._presence(m))
                self._recv(ws)
                self.assertTrue(self._online(m))
                with self.assertRaises(WebSocketDisconnect) as cm:
                    self._recv(ws)  # we send nothing: the server gives up after the idle timeout
                self.assertEqual(cm.exception.code, 4408)
        self.assertTrue(self._wait_until(lambda: not self._online(m)))

    # ------------------------------------------------------------------ limits
    # How app builds from before Phase 2C react to a close code on the members-room socket: they stop on
    # 4401/4402, wait 20-60 s on 4503, and reconnect within about a second on anything else (their
    # backoff restarts each time because the socket opens before it is refused). Measured with the old
    # build in a browser: an 11th tab was refused 15 times in 20 s while the limit used 4429.
    OLD_BUILD_STOPS = (4401, 4402)
    OLD_BUILD_WAITS = (4503,)

    def test_per_member_limit_does_not_make_old_app_builds_reconnect_in_a_loop(self):
        alice = self._member()
        with patch.object(platform_routes, "_WS_MAX_SOCKETS_PER_USER", 1):
            for url, first in ((PUBLIC, lambda: {"type": "auth", "token": alice["token"]}),
                               (PRESENCE, lambda: self._presence(alice))):
                with self.client.websocket_connect(url) as keep:
                    keep.send_json(first())
                    self._recv(keep)
                    with self.client.websocket_connect(url) as extra:
                        with self.assertRaises(WebSocketDisconnect) as cm:
                            extra.send_json(first())
                            self._recv(extra)
                        code, reason = cm.exception.code, cm.exception.reason
                    self.assertIn(code, self.OLD_BUILD_STOPS + self.OLD_BUILD_WAITS, url)
                    self.assertIn(code, self.OLD_BUILD_WAITS, "over the limit is temporary: wait, do not stop")
                    self.assertEqual(reason, "too_many_connections")

    def test_current_app_handles_the_limit_code_as_before(self):
        """The current app retries slowly on 4503 exactly as on 4429 (one branch for both), so moving the
        limit to 4503 changes nothing for it."""
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "frontend", "src", "services",
                                "platformApi.ts"), encoding="utf-8").read()
        self.assertEqual(src.count("ev.code === 4503 || ev.code === 4429"), 2)

    def test_sockets_per_member_are_limited(self):
        alice, bob = self._member(), self._member()
        with patch.object(platform_routes, "_WS_MAX_SOCKETS_PER_USER", 2):
            with self.client.websocket_connect(PRESENCE) as a1, self.client.websocket_connect(PRESENCE) as a2:
                for ws in (a1, a2):
                    ws.send_json(self._presence(alice))
                    self.assertEqual(self._recv(ws)["type"], "member_presence_ack")
                with self.client.websocket_connect(PRESENCE) as a3:
                    self.assertEqual(self._closed_with(a3, self._presence(alice)), 4503)  # see the old-build test
                with self.client.websocket_connect(PRESENCE) as b1:  # someone else is not affected
                    b1.send_json(self._presence(bob))
                    self.assertEqual(self._recv(b1)["type"], "member_presence_ack")
            self.assertTrue(self._wait_until(lambda: ("presence", alice["id"]) not in platform_routes._ws_sockets_per_user))
            with self.client.websocket_connect(PRESENCE) as again:  # slots are given back on close
                again.send_json(self._presence(alice))
                self.assertEqual(self._recv(again)["type"], "member_presence_ack")

    def test_sockets_waiting_to_sign_in_are_limited_and_time_out(self):
        alice = self._member()
        with patch.object(platform_routes, "_WS_MAX_PENDING_AUTH", 1), \
                patch.object(platform_routes, "_WS_AUTH_TIMEOUT_SECS", 0.5):
            with self.client.websocket_connect(PRESENCE) as waiting:  # says nothing: holds the only slot
                self.assertTrue(self._wait_until(lambda: platform_routes._ws_pending_auth == 1))
                with self.client.websocket_connect(PRESENCE) as other:
                    self.assertEqual(self._closed_with(other, self._presence(alice)), 4503)
                self.assertEqual(self._closed_with(waiting), 4401)  # it never signed in: closed after the timeout
            self.assertTrue(self._wait_until(lambda: platform_routes._ws_pending_auth == 0))
            with self.client.websocket_connect(PRESENCE) as ws:  # the slot is free again
                ws.send_json(self._presence(alice))
                self.assertEqual(self._recv(ws)["type"], "member_presence_ack")

    def test_unauthenticated_sockets_never_use_capacity(self):
        alice = self._member()
        with patch.object(capacity, "max_online_users", return_value=1):
            for _ in range(5):
                with self.client.websocket_connect(PRESENCE) as ws:
                    self.assertEqual(self._closed_with(ws, {"type": "member_online", "wallet_address": alice["wallet"]}), 4401)
            with self.client.websocket_connect(PRESENCE) as ws:  # the one real seat is still free
                ws.send_json(self._presence(alice))
                self.assertEqual(self._recv(ws)["type"], "member_presence_ack")


def _hub_entries(user_id: str) -> int:
    """Presence records the hub holds for this member (member-presence sockets + public-chat member sockets)."""
    ident = f"user:{user_id}"
    return (sum(1 for v in list(realtime_hub._member_presence_sockets.values()) if v == ident)
            + sum(1 for v in list(realtime_hub._public_member_wallets.values()) if v == ident))


class PresenceMultiSocketTests(_PresenceBase):
    """Several tabs/devices per member (deterministic, through the test client)."""

    def _open(self, stack, member, url=PRESENCE, token=None):
        ws = stack.enter_context(self.client.websocket_connect(url))
        tok = token or member["token"]
        if url == PRESENCE:
            ws.send_json({"type": "member_online", "token": tok})
            self.assertEqual(self._recv(ws)["type"], "member_presence_ack")
        else:
            ws.send_json({"type": "auth", "token": tok})
            self.assertEqual(self._recv(ws)["type"], "public_connected")
        return ws

    def test_member_stays_online_until_the_last_tab_closes(self):
        from contextlib import ExitStack

        alice = self._member()
        before = realtime_hub.get_online_stats(include_active_live=True)["active_live"]
        stacks = [ExitStack() for _ in range(4)]
        for stack in stacks:
            self.addCleanup(stack.close)
        self._open(stacks[0], alice)
        self._open(stacks[1], alice)
        self._open(stacks[2], alice, url=PUBLIC)
        self._open(stacks[3], alice)
        self.assertEqual(_hub_entries(alice["id"]), 4)
        self.assertEqual(realtime_hub.get_online_stats(include_active_live=True)["active_live"], before + 1)  # one person
        for i, stack in enumerate(stacks):
            stack.close()  # close the tabs one by one
            left = len(stacks) - i - 1
            self.assertTrue(self._wait_until(lambda: _hub_entries(alice["id"]) == left))
            self.assertEqual(self._online(alice), left > 0, f"{left} tab(s) still open")
        self.assertEqual(realtime_hub.get_online_stats(include_active_live=True)["active_live"], before)
        self.assertNotIn(("presence", alice["id"]), platform_routes._ws_sockets_per_user)
        self.assertNotIn(("public", alice["id"]), platform_routes._ws_sockets_per_user)

    def test_switching_one_public_tab_off_keeps_the_member_online_through_other_tabs(self):
        from contextlib import ExitStack

        alice = self._member()
        with ExitStack() as stack:
            pub = self._open(stack, alice, url=PUBLIC)
            self._open(stack, alice)  # a presence socket in another tab
            pub.send_json({"type": "presence_status", "wallet_address": None})
            pub.send_json({"type": "ping"})
            self._pong(pub)
            self.assertTrue(self._online(alice))
        self.assertTrue(self._wait_until(lambda: not self._online(alice)))

    def _assert_all_sockets_close(self, sockets, code):
        for ws in sockets:
            with self.assertRaises(WebSocketDisconnect) as cm:
                ws.send_json({"type": "ping"})
                self._pong(ws)  # a pong would mean the socket is still open
            self.assertEqual(cm.exception.code, code)

    def test_ending_access_closes_every_socket_of_the_member(self):
        from contextlib import ExitStack

        def revoke(m):
            e2ee_db.revoke_session_token(m["token"])

        def suspend(m):  # an admin suspension (it also revokes the member's sessions)
            platform_db.admin_moderate_user_account(m["id"], "suspend", "test", "system", duration_hours=24)

        def lapse(m):
            platform_db.update_platform_settings(
                {"platform_entry_fee_usd": 10, "use_live_eth_price": False, "eth_usd_price": 2500.0}, "test")

        later = e2ee_db.now_utc() + timedelta(hours=2)
        for label, end_access, code in (("revoked", revoke, 4401), ("suspended", suspend, 4401),
                                        ("membership ended", lapse, 4402), ("expired", None, 4401)):
            platform_db.update_platform_settings({"platform_entry_fee_usd": 0}, "test")
            auth_cache.invalidate_all()
            m = self._member()
            with patch.object(platform_routes, "_WS_RECHECK_SECS", 0.0), ExitStack() as stack:
                socks = [self._open(stack, m), self._open(stack, m), self._open(stack, m),
                         self._open(stack, m, url=PUBLIC), self._open(stack, m, url=PUBLIC)]
                self.assertEqual(_hub_entries(m["id"]), 5, label)
                if end_access:
                    end_access(m)
                    auth_cache.invalidate_all()
                    self._assert_all_sockets_close(socks, code)
                else:
                    with patch.object(e2ee_db, "now_utc", return_value=later):
                        auth_cache.invalidate_all()
                        self._assert_all_sockets_close(socks, code)
            self.assertTrue(self._wait_until(lambda: _hub_entries(m["id"]) == 0), label)
            self.assertFalse(self._online(m), label)
            self.assertNotIn(("presence", m["id"]), platform_routes._ws_sockets_per_user, label)
            self.assertNotIn(("public", m["id"]), platform_routes._ws_sockets_per_user, label)

    def test_revoking_one_device_keeps_the_member_online_on_the_other(self):
        from contextlib import ExitStack

        phone = self._member()
        laptop_token, _ = e2ee_db.create_auth_session(
            phone["id"], phone["wallet"], (e2ee_db.now_utc() + timedelta(hours=1)).isoformat())
        with patch.object(platform_routes, "_WS_RECHECK_SECS", 0.0), ExitStack() as stack:
            phone_socks = [self._open(stack, phone), self._open(stack, phone, url=PUBLIC)]
            laptop = self._open(stack, phone, token=laptop_token)
            e2ee_db.revoke_session_token(phone["token"])  # signs out the phone only
            auth_cache.invalidate_all()
            self._assert_all_sockets_close(phone_socks, 4401)
            self.assertTrue(self._wait_until(lambda: _hub_entries(phone["id"]) == 1))
            laptop.send_json({"type": "ping"})
            self.assertEqual(self._recv(laptop)["type"], "pong")
            self.assertTrue(self._online(phone))  # still online through the laptop
        self.assertTrue(self._wait_until(lambda: not self._online(phone)))


class PresenceRealServerTests(_PresenceBase):
    """The same sockets on a real uvicorn server (one event loop, as in production) with real clients:
    truly simultaneous connections and abrupt network drops, which the test client cannot produce."""

    @classmethod
    def setUpClass(cls):
        import threading

        import uvicorn

        super().setUpClass()  # app start-up (database) once, through the normal path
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

    def _url(self, path):
        return f"ws://127.0.0.1:{self.port}{path}"

    def _connect(self, path, frame):
        """Opens a real socket and sends `frame`. Returns (connection, first frame type) or (None, close code)."""
        import json

        from websockets.exceptions import ConnectionClosed

        conn = self._raw(path)
        try:
            conn.send(json.dumps(frame))
            return conn, json.loads(conn.recv(timeout=10))["type"]
        except ConnectionClosed as exc:
            return None, exc.rcvd.code if exc.rcvd else None

    def _raw(self, path):
        """A real client socket, closed (if still open) when the test ends."""
        from websockets.sync.client import connect

        conn = connect(self._url(path), open_timeout=10, close_timeout=2).__enter__()
        self.addCleanup(self._quiet_close, conn)
        return conn

    @staticmethod
    def _quiet_close(conn):
        try:
            conn.close()
        except Exception:
            pass

    @staticmethod
    def _drop(conn):
        """Cuts the network connection without a WebSocket close frame (a crashed tab, lost Wi-Fi)."""
        import socket as _socket

        try:
            conn.socket.shutdown(_socket.SHUT_RDWR)
        except OSError:
            pass
        conn.socket.close()

    def _baseline(self):
        return (dict(realtime_hub.connection_counts()), dict(platform_routes._ws_sockets_per_user),
                platform_routes._ws_pending_auth)

    def _assert_back_to(self, baseline, member):
        self.assertTrue(self._wait_until(lambda: self._baseline() == baseline, timeout=8),
                        f"{self._baseline()} != {baseline}")
        self.assertEqual(_hub_entries(member["id"]), 0)
        self.assertFalse(realtime_hub.is_user_online(member["id"]))

    # ------------------------------------------------------------------ 1. the limit under a burst
    def test_simultaneous_connections_never_exceed_the_per_member_limit(self):
        import threading

        for path, frame_type, ok in ((PRESENCE, "member_online", "member_presence_ack"),
                                     (PUBLIC, "auth", "public_connected")):
            alice = self._member()
            base = self._baseline()
            n = 3 * platform_routes._WS_MAX_SOCKETS_PER_USER
            barrier = threading.Barrier(n)
            results = [None] * n

            def attempt(i):
                barrier.wait()
                results[i] = self._connect(path, {"type": frame_type, "token": alice["token"]})

            threads = [threading.Thread(target=attempt, args=(i,)) for i in range(n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30)
            outcomes = [r[1] for r in results]
            channel = "presence" if path == PRESENCE else "public"
            self.assertEqual(outcomes.count(ok), platform_routes._WS_MAX_SOCKETS_PER_USER, outcomes)
            self.assertEqual(outcomes.count(4503), n - platform_routes._WS_MAX_SOCKETS_PER_USER, outcomes)
            self.assertEqual(platform_routes._ws_sockets_per_user[(channel, alice["id"])],
                             platform_routes._WS_MAX_SOCKETS_PER_USER)
            self.assertEqual(_hub_entries(alice["id"]), platform_routes._WS_MAX_SOCKETS_PER_USER)
            for conn, _ in results:
                if conn:
                    conn.close()
            self._assert_back_to(base, alice)

    # ------------------------------------------------------------------ 4. no leaks
    def test_abrupt_network_drops_leave_no_slots_or_presence(self):
        alice = self._member()
        base = self._baseline()
        conns = [self._connect(PRESENCE, {"type": "member_online", "token": alice["token"]})[0] for _ in range(4)]
        conns += [self._connect(PUBLIC, {"type": "auth", "token": alice["token"]})[0] for _ in range(2)]
        self.assertTrue(all(conns))
        self.assertTrue(realtime_hub.is_user_online(alice["id"]))
        for c in conns:
            self._drop(c)
        self._assert_back_to(base, alice)

    def test_dropping_while_signing_in_leaves_nothing_behind(self):
        alice = self._member()
        base = self._baseline()
        # (a) gone before saying anything
        c = self._raw(PRESENCE)
        self.assertTrue(self._wait_until(lambda: platform_routes._ws_pending_auth == base[2] + 1))
        self._drop(c)
        self._assert_back_to(base, alice)
        # (b) gone while the server is still checking the session (slow database)
        real_check = platform_routes._check_live_member

        def slow_check(token):
            time.sleep(0.4)
            return real_check(token)

        import json

        with patch.object(platform_routes, "_check_live_member", side_effect=slow_check):
            for path, frame_type in ((PRESENCE, "member_online"), (PUBLIC, "auth")):
                c = self._raw(path)
                c.send(json.dumps({"type": frame_type, "token": alice["token"]}))
                self._drop(c)
                time.sleep(0.6)
        self._assert_back_to(base, alice)

    def test_failed_sign_ins_and_errors_leave_nothing_behind(self):
        import json

        from websockets.exceptions import ConnectionClosed

        alice = self._member()
        base = self._baseline()
        for frame in ({"type": "member_online", "token": "bogus"}, {"type": "member_online"}, "not json at all"):
            c = self._raw(PRESENCE)
            c.send(frame if isinstance(frame, str) else json.dumps(frame))
            with self.assertRaises(ConnectionClosed):
                c.recv(timeout=10)
        # the database failing during the sign-in check
        with patch.object(platform_routes, "_check_live_member", side_effect=RuntimeError("db down")):
            c = self._raw(PRESENCE)
            c.send(json.dumps({"type": "member_online", "token": alice["token"]}))
            with self.assertRaises(ConnectionClosed):
                c.recv(timeout=10)
        # ...or during a later re-check, and garbage after signing in
        with patch.object(platform_routes, "_WS_RECHECK_SECS", 0.0):
            for bad in ("db", "garbage"):
                c, first = self._connect(PRESENCE, {"type": "member_online", "token": alice["token"]})
                self.assertEqual(first, "member_presence_ack")
                if bad == "db":
                    with patch.object(platform_routes, "_check_live_member", side_effect=RuntimeError("db down")):
                        c.send(json.dumps({"type": "ping"}))
                        with self.assertRaises(ConnectionClosed):
                            c.recv(timeout=10)
                else:
                    c.send("not json")
                    with self.assertRaises(ConnectionClosed):
                        c.recv(timeout=10)
        self._assert_back_to(base, alice)


if __name__ == "__main__":
    unittest.main()
