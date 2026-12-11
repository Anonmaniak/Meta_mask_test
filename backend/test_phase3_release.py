"""
Phase 3 (final release) regression tests.

1. Signing out ends the browser's LIVE sockets too, not only its REST access:
   - device sign-out, logout and an admin suspension close that login's open /ws/e2ee,
     /ws/public-chat and /ws/member-presence sockets at once (4401); the signed-out browser receives
     no further events, the member's other browser keeps receiving them;
   - an open /ws/e2ee socket also re-checks its login periodically (expiry, admin action);
   - a revoked browser cannot come back without a fresh wallet sign-in (old login 401, revoked device id 403).
2. Groups that an older database still marks as paid are free for every member with platform access,
   without weakening invite-only rules or the platform membership itself.
3. Payment network separation: a production server takes Ethereum Mainnet payments only (Sepolia
   only on a staging server that sets ALLOW_TESTNET_PAYMENTS), and an RPC endpoint that serves the
   wrong network is never used to verify a payment.
4. Migrations: the runner applies each file atomically; fresh and existing databases; deferred
   017 / 018 are never applied automatically; 018 frees legacy paid groups and keeps everything else.

SQLite always; PostgreSQL too when ZYPHRA_TEST_POSTGRES_URL points at a LOCAL server.
"""

import glob
import logging
import os
import secrets
import sys
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from unittest.mock import patch

os.environ["TESTING"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from starlette.websockets import WebSocketDisconnect
from web3 import Web3

import auth_cache
import capacity
import chat_db
import e2ee_db
import e2ee_routes
import eth_rpc
import platform_db
import startup_checks
from test_e2ee_security import generate_signed_test_device
from test_payload_limits import PG_URL, PostgresSchemaMixin, _AppCase, _b64

HERE = os.path.dirname(os.path.abspath(__file__))
DEST = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"


def _sql(sql, args=(), fetch=False):
    if chat_db._use_sqlite_fallback:
        with chat_db._sqlite_lock:
            cur = chat_db._sqlite_conn.execute(sql.replace("%s", "?"), args)
            rows = cur.fetchall() if fetch else None
            chat_db._sqlite_conn.commit()
            return rows
    conn = chat_db._pg_pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, args)
            rows = cur.fetchall() if fetch else None
        conn.commit()
        return rows
    finally:
        chat_db._pg_pool.putconn(conn)


class _Base(_AppCase):
    def _recv(self, ws, timeout=4.0):
        """('frame', data) | ('closed', code) | ('timeout', None) without hanging the test."""
        box = {}

        def run():
            try:
                box["frame"] = ws.receive_json()
            except BaseException as exc:  # WebSocketDisconnect etc.
                box["error"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            return ("timeout", None)
        if "error" in box:
            return ("closed", getattr(box["error"], "code", repr(box["error"])))
        return ("frame", box["frame"])

    def _next_of_type(self, ws, wanted, timeout=4.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            kind, data = self._recv(ws, max(0.1, deadline - time.monotonic()))
            if kind != "frame":
                return kind, data
            if data.get("type") == wanted:
                return kind, data
        return ("timeout", None)

    def _second_login(self, member, register_device=True):
        """Another browser of the same member: its own login (and its own device)."""
        wallet = e2ee_db.get_user_by_id(member["id"])["primary_wallet"]
        exp = (e2ee_db.now_utc() + timedelta(hours=1)).isoformat()
        token, _ = e2ee_db.create_auth_session(member["id"], wallet, exp)
        out = {"id": member["id"], "token": token, "h": {"Authorization": f"Bearer {token}"}}
        if register_device:
            dev = "dev_" + secrets.token_hex(8)
            payload, _ = generate_signed_test_device(member["id"], dev)
            r = self.client.post("/api/e2ee/devices/register", json=payload, headers=out["h"])
            self.assertEqual(r.status_code, 200, r.text)
            out["dev"] = dev
            out["devs"] = [dev]
        return out

    def _dm_to(self, member):
        """A DM encrypted for every active device of `member`."""
        s = self._user()
        cts = {d["device_id"]: {"message_type": 1, "ciphertext_b64": _b64()}
               for d in e2ee_db.list_user_devices(member["id"], include_revoked=False)}
        r = self._post("/api/e2ee/dm/messages", s, self._dm_body(s, member, cts=cts))
        self.assertEqual(r.status_code, 200, r.text)
        return r


# ====================================================================================================
# 1. Signing out closes live sockets
# ====================================================================================================
class LiveSocketSignOutTests(_Base):
    def test_device_sign_out_closes_that_browsers_live_socket_at_once(self):
        m = self._user()                 # browser 1 (keeps working)
        b2 = self._second_login(m)       # browser 2 (signed out from browser 1)
        with self.client.websocket_connect("/ws/e2ee", headers=m["h"]) as ws1, \
                self.client.websocket_connect("/ws/e2ee", headers=b2["h"]) as ws2:
            self.assertEqual(self._recv(ws1)[1]["type"], "authenticated")
            self.assertEqual(self._recv(ws2)[1]["type"], "authenticated")
            r = self.client.post(f"/api/e2ee/devices/{b2['dev']}/revoke", headers=m["h"])
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["sessions_ended"], 1)
            # browser 2's socket is closed with 4401 (the app then stops reconnecting) ...
            self.assertEqual(self._next_of_type(ws2, "__never__"), ("closed", 4401))
            # ... while browser 1 still gets the member's events
            self._dm_to(m)
            kind, frame = self._next_of_type(ws1, "dm_ciphertext")
            self.assertEqual(kind, "frame")
        self.assertEqual(self.client.get("/api/e2ee/me", headers=b2["h"]).status_code, 401)

    def test_signed_out_browser_receives_no_more_events(self):
        m = self._user()
        b2 = self._second_login(m)
        with self.client.websocket_connect("/ws/e2ee", headers=b2["h"]) as ws2:
            self._recv(ws2)
            self.client.post(f"/api/e2ee/devices/{b2['dev']}/revoke", headers=m["h"])
            self._dm_to(m)
            frames = []
            while True:
                kind, data = self._recv(ws2, 2.0)
                if kind != "frame":
                    break
                frames.append(data.get("type"))
            self.assertNotIn("dm_ciphertext", frames)
            self.assertEqual(kind, "closed")

    def test_device_sign_out_closes_members_room_and_presence_sockets(self):
        m = self._user()
        b2 = self._second_login(m)
        with self.client.websocket_connect("/ws/public-chat", headers=b2["h"]) as pub, \
                self.client.websocket_connect("/ws/member-presence", headers=b2["h"]) as pres:
            self.assertEqual(self._recv(pub)[1]["type"], "public_connected")
            self.assertEqual(self._recv(pres)[1]["type"], "member_presence_ack")
            self.client.post(f"/api/e2ee/devices/{b2['dev']}/revoke", headers=m["h"])
            self.assertEqual(self._next_of_type(pub, "__never__"), ("closed", 4401))
            self.assertEqual(self._next_of_type(pres, "__never__"), ("closed", 4401))

    def test_logout_closes_own_sockets_only(self):
        m = self._user()
        b2 = self._second_login(m)
        with self.client.websocket_connect("/ws/e2ee", headers=m["h"]) as ws1, \
                self.client.websocket_connect("/ws/e2ee", headers=b2["h"]) as ws2:
            self._recv(ws1), self._recv(ws2)
            self.assertEqual(self.client.post("/api/e2ee/auth/logout", headers=b2["h"]).status_code, 200)
            self.assertEqual(self._next_of_type(ws2, "__never__"), ("closed", 4401))
            self._dm_to(m)
            self.assertEqual(self._next_of_type(ws1, "dm_ciphertext")[0], "frame")

    def test_admin_suspension_closes_live_sockets(self):
        m = self._user()
        moderator = self._user()
        platform_db.set_admin_role(moderator["id"], "superadmin", actor_user_id="system")
        auth_cache.invalidate_all()
        with self.client.websocket_connect("/ws/e2ee", headers=m["h"]) as ws:
            self._recv(ws)
            r = self.client.post(f"/api/platform/admin/users/{m['id']}/moderate", headers=moderator["h"],
                                 json={"action_type": "suspend", "reason": "phase 3 test", "duration_hours": 1})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(self._next_of_type(ws, "__never__"), ("closed", 4401))

    def test_open_socket_rechecks_its_login_periodically(self):
        """A login that ends without a sign-out request (expiry, a direct admin action) closes too."""
        m = self._user()
        b2 = self._second_login(m, register_device=False)
        with patch.object(e2ee_routes, "_E2EE_WS_RECHECK_SECS", 0.3):
            with self.client.websocket_connect("/ws/e2ee", headers=b2["h"]) as ws:
                self._recv(ws)
                # end the login directly in the database: no request, no immediate close
                e2ee_db.revoke_session_token(b2["token"])
                auth_cache.invalidate_all()
                self.assertEqual(self._next_of_type(ws, "__never__", timeout=5.0), ("closed", 4401))

    def test_revoked_browser_cannot_return_without_a_fresh_wallet_sign_in(self):
        m = self._user()
        b2 = self._second_login(m)
        self.client.post(f"/api/e2ee/devices/{b2['dev']}/revoke", headers=m["h"])
        # its old login is dead: nothing works, including registering a new device
        self.assertEqual(self.client.get("/api/e2ee/me", headers=b2["h"]).status_code, 401)
        payload, _ = generate_signed_test_device(m["id"], "dev_" + secrets.token_hex(8))
        self.assertEqual(self.client.post("/api/e2ee/devices/register", json=payload, headers=b2["h"]).status_code, 401)
        with self.client.websocket_connect("/ws/e2ee", headers=b2["h"]) as ws:
            ws.send_json({"type": "auth", "token": b2["token"]})
            self.assertEqual(self._recv(ws), ("closed", 4401))
        # even after a fresh sign-in the revoked device identity stays dead (a new device is needed)
        fresh = self._second_login(m, register_device=False)
        again, _ = generate_signed_test_device(m["id"], b2["dev"])
        self.assertEqual(self.client.post("/api/e2ee/devices/register", json=again, headers=fresh["h"]).status_code, 403)

    def test_closed_sockets_are_no_longer_tracked(self):
        m = self._user()
        b2 = self._second_login(m)
        with self.client.websocket_connect("/ws/e2ee", headers=b2["h"]) as ws:
            self._recv(ws)
            self.client.post(f"/api/e2ee/devices/{b2['dev']}/revoke", headers=m["h"])
            self._next_of_type(ws, "__never__")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and any(v[0] == m["id"] for v in e2ee_routes.realtime_hub._socket_sessions.values()):
            time.sleep(0.05)
        self.assertFalse(any(v[0] == m["id"] for v in e2ee_routes.realtime_hub._socket_sessions.values()))


# ====================================================================================================
# 2. Legacy paid groups are free
# ====================================================================================================
class LegacyPaidGroupTests(_Base):
    def _mark_paid(self, gid):
        _sql("UPDATE group_access_policies SET is_paid = %s, entry_fee_eth = '5', entry_fee_wei = %s, "
             "entry_fee_usd = '99', entry_fee_yearly_usd = '999' WHERE group_id = %s",
             (True if not chat_db._use_sqlite_fallback else 1, str(5 * 10**18), gid))
        auth_cache.invalidate_all()

    def test_member_without_any_group_payment_uses_a_legacy_paid_group(self):
        owner, member = self._user(), self._user()
        gid = self._group(owner)
        self._mark_paid(gid)
        self.assertEqual(_sql("SELECT COUNT(*) FROM group_access_policies WHERE group_id = %s AND is_paid = %s",
                              (gid, True if not chat_db._use_sqlite_fallback else 1), fetch=True)[0][0], 1)
        self.assertIsNone(platform_db.get_subscription(member["id"], "group", gid))
        ok, reason = platform_db.verify_user_meets_group_policy(gid, member["id"])
        self.assertTrue(ok, reason)
        # join (public group), get added, send and read
        r = self._add(owner, gid, member)
        self.assertEqual(r.status_code, 200, r.text)
        r = self._post(f"/api/e2ee/groups/{gid}/messages", member, self._gmsg_body(member, gid))
        self.assertEqual(r.status_code, 200, r.text)
        r = self.client.get(f"/api/e2ee/groups/{gid}/messages", headers=member["h"])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json().get("messages"))

    def test_invite_only_rules_are_not_bypassed(self):
        owner, outsider = self._user(), self._user()
        r = self._post("/api/e2ee/groups", owner, {
            "name": "Private legacy", "mls_group_id_b64": _b64(32), "creator_device_id": owner["dev"],
            "ciphersuite": e2ee_routes.MLS_CIPHERSUITE_ID, "visibility": "invite_only"})
        self.assertEqual(r.status_code, 200, r.text)
        gid = r.json()["group"]["group_id"]
        self._mark_paid(gid)
        self.assertEqual(self._post(f"/api/platform/groups/{gid}/join-request", outsider).status_code, 403)
        self.assertIn(self.client.get(f"/api/e2ee/groups/{gid}/messages", headers=outsider["h"]).status_code, (403, 404))

    def test_platform_membership_is_still_required(self):
        owner, member, unpaid = self._user(), self._user(), self._user()
        gid = self._group(owner, member)
        self._mark_paid(gid)
        platform_db.update_platform_settings({platform_db.MEMBERSHIP_PRICE_KEY: "0.004"}, "test")
        platform_db.clear_payment_change_state("test")
        for u in (owner, member):
            platform_db.grant_access(u["id"], "platform", "platform", "test", days=30)
        auth_cache.invalidate_all()
        r = self._post(f"/api/e2ee/groups/{gid}/messages", member, self._gmsg_body(member, gid))
        self.assertEqual(r.status_code, 200, r.text)
        r = self._post(f"/api/platform/groups/{gid}/join-request", unpaid)
        self.assertEqual(r.status_code, 402, r.text)


# ====================================================================================================
# 3. Payment network separation
# ====================================================================================================
def _env(**values):
    clean = {k: v for k, v in values.items() if v is not None}
    p = patch.dict(os.environ, clean)
    return p


def _rpc_serves(chain):
    """RPC_URL answers eth_chainId with `chain` (None: it could not be reached)."""
    return patch("eth_rpc.detected_rpc_chain_id", return_value=chain)


class PaymentNetworkTests(_Base):
    def setUp(self):
        super().setUp()
        for k in ("RENDER", "ENVIRONMENT", "ALLOW_TESTNET_PAYMENTS"):
            self.addCleanup(lambda k=k, v=os.environ.get(k): os.environ.__setitem__(k, v) if v is not None else os.environ.pop(k, None))
            os.environ.pop(k, None)
        platform_db.update_platform_settings({"authorized_payment_destination": DEST,
                                              platform_db.MEMBERSHIP_PRICE_KEY: "0.004"}, "test")
        platform_db.clear_payment_change_state("test")
        self.addCleanup(lambda: platform_db.update_platform_settings({platform_db.MEMBERSHIP_PRICE_KEY: "0"}, "test"))
        auth_cache.invalidate_all()

    def _store_legacy_chain(self, cid):
        """An "Active network" row left in the database by an older release. It is ignored now."""
        _sql("DELETE FROM platform_settings WHERE setting_key = 'default_balance_chain_id'")
        _sql("INSERT INTO platform_settings (setting_key, setting_value_json, updated_by, updated_at) "
             "VALUES ('default_balance_chain_id', %s, 'old_release', '2026-01-01T00:00:00+00:00')", (str(cid),))
        self.addCleanup(_sql, "DELETE FROM platform_settings WHERE setting_key = 'default_balance_chain_id'")
        auth_cache.invalidate_all()

    def _tx(self, wallet, cid):
        return {"status": "verified", "wallet_address": wallet, "recipient_address": DEST,
                "amount_atomic": str(Web3.to_wei("0.004", "ether")), "amount_formatted": "0.004", "currency": "ETH",
                "network": "ethereum", "chain_id": cid, "block_number": 19500100, "verification_source": "ethereum_rpc"}

    def _pay(self, member, cid, ref=None):
        wallet = e2ee_db.get_user_by_id(member["id"])["primary_wallet"]
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=self._tx(wallet, cid)):
            return self.client.post("/api/platform/payments/verify", headers=member["h"], json={
                "transaction_reference": ref or ("0x" + secrets.token_hex(32)), "chain_id": cid})

    def test_network_comes_from_the_chain_rpc_url_serves(self):
        S, M = 11155111, 1
        # (chain RPC_URL serves, environment, network the server must use)
        cases = (
            (M, {}, M), (S, {}, S),                                   # development follows RPC_URL
            (M, {"RENDER": "true"}, M), (M, {"ENVIRONMENT": "production"}, M),
            (S, {"RENDER": "true"}, M),                               # Sepolia RPC on production, no flag: refused
            (M, {"RENDER": "true", "ALLOW_TESTNET_PAYMENTS": "true"}, M),  # the reported bug: flag + Mainnet RPC
            (S, {"RENDER": "true", "ALLOW_TESTNET_PAYMENTS": "true"}, S),  # real staging: both keys agree
            (S, {"ENVIRONMENT": "production", "ALLOW_TESTNET_PAYMENTS": "1"}, S),
            (None, {}, M), (None, {"RENDER": "true", "ALLOW_TESTNET_PAYMENTS": "true"}, M),  # unknown: fail closed
            (17000, {}, M), (17000, {"RENDER": "true", "ALLOW_TESTNET_PAYMENTS": "true"}, M),  # other chain
        )
        for served, env, want in cases:
            with _env(**env), _rpc_serves(served):
                self.assertEqual(eth_rpc.expected_chain_id(), want, (served, env))
                self.assertEqual(platform_db.get_active_chain_id(), want, (served, env))
                self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [want], (served, env))
                self.assertEqual(platform_db.get_platform_pricing()["allowed_payment_chain_ids"], [want], (served, env))

    def test_admin_cannot_set_the_network_on_any_server(self):
        for env in ({}, {"RENDER": "true"}, {"RENDER": "true", "ALLOW_TESTNET_PAYMENTS": "true"}):
            with _env(**env):
                for cid in (1, 11155111):
                    with self.assertRaises(ValueError) as cm:
                        platform_db.update_platform_settings({"default_balance_chain_id": cid}, "test")
                    self.assertIn("server environment", str(cm.exception))

    def test_production_uses_mainnet_even_if_an_old_release_stored_sepolia(self):
        self._store_legacy_chain(11155111)  # what an old fresh database (or an admin click) left behind
        with _env(ENVIRONMENT="production"):
            auth_cache.invalidate_all()
            self.assertEqual(platform_db.get_active_chain_id(), 1)
            self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [1])
            self.assertNotIn("default_balance_chain_id", platform_db.get_platform_settings())
            self.assertTrue(any("Ethereum Mainnet (chain 1)" in n for n in startup_checks.payment_config_notes()))

    def test_staging_uses_sepolia_even_if_an_old_release_stored_mainnet(self):
        self._store_legacy_chain(1)
        with _env(RENDER="true", ALLOW_TESTNET_PAYMENTS="true"), _rpc_serves(11155111):
            auth_cache.invalidate_all()
            self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [11155111])
            self.assertTrue(any("Sepolia" in n for n in startup_checks.payment_config_notes()))

    def test_production_never_credits_a_sepolia_payment(self):
        self._store_legacy_chain(11155111)
        m = self._user()
        with _env(RENDER="true"):
            auth_cache.invalidate_all()
            r = self._pay(m, 11155111)
            self.assertEqual(r.status_code, 400, r.text)
            self.assertFalse(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))
            r = self._pay(m, 1)  # the same member paying on Mainnet is credited
            self.assertEqual(r.status_code, 200, r.text)
            self.assertTrue(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))

    def test_staging_server_takes_sepolia_only(self):
        with _env(RENDER="true", ALLOW_TESTNET_PAYMENTS="true"), _rpc_serves(11155111):
            auth_cache.invalidate_all()
            self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [11155111])
            m = self._user()
            self.assertEqual(self._pay(m, 1).status_code, 400)  # Mainnet refused on staging
            self.assertFalse(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))
            self.assertEqual(self._pay(m, 11155111).status_code, 200)
            self.assertTrue(any("ALLOW_TESTNET_PAYMENTS" in w for w in startup_checks.collect_warnings()))

    def test_testnet_flag_with_a_mainnet_rpc_never_lets_sepolia_in(self):
        """The reported bug: production with ALLOW_TESTNET_PAYMENTS=true but RPC_URL on Mainnet. A member who
        paid with Sepolia test ETH (e.g. from a local test against the same database) must stay locked out,
        and a new Sepolia payment must be refused."""
        m = self._user()
        with _env(RENDER="true", ALLOW_TESTNET_PAYMENTS="true"), _rpc_serves(11155111):
            auth_cache.invalidate_all()
            self.assertEqual(self._pay(m, 11155111).status_code, 200)  # paid with test ETH on a Sepolia server
            self.assertTrue(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))
        with _env(RENDER="true", ALLOW_TESTNET_PAYMENTS="true"), _rpc_serves(1):
            auth_cache.invalidate_all()
            self.assertFalse(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))
            r = self.client.get("/api/platform/membership/status", headers=m["h"])
            if r.status_code == 200:
                self.assertFalse(r.json().get("has_paid", r.json().get("paid", False)), r.text)
            self.assertEqual(self._pay(m, 11155111).status_code, 400)  # a Sepolia tx is refused outright
            self.assertFalse(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))
            text = " ".join(startup_checks.collect_warnings())
            self.assertIn("flag is IGNORED", text)
            self.assertTrue(any("Ethereum Mainnet (chain 1)" in n for n in startup_checks.payment_config_notes()))
            self.assertEqual(self._pay(m, 1).status_code, 200)  # real Mainnet ETH works
            self.assertTrue(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))

    def test_sepolia_rpc_on_production_without_the_flag_is_refused(self):
        m = self._user()
        with _env(RENDER="true"), _rpc_serves(11155111):
            auth_cache.invalidate_all()
            self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [1])
            self.assertEqual(self._pay(m, 11155111).status_code, 400)
            self.assertFalse(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))
            self.assertIn("test payments are REFUSED", " ".join(startup_checks.collect_warnings()))

    def test_obsolete_rpc_variables_are_flagged(self):
        with _env(RPC_URL_MAINNET="https://rpc.example/KEY1", RPC_URL_SEPOLIA="https://rpc.example/KEY2"):
            text = " ".join(startup_checks.collect_warnings())
        self.assertIn("RPC_URL_MAINNET is set but is IGNORED", text)
        self.assertIn("RPC_URL_SEPOLIA is set but is IGNORED", text)
        self.assertNotIn("KEY1", text)
        self.assertNotIn("KEY2", text)

    def test_yearly_price_comes_from_the_server_not_the_browser(self):
        """The request carries no amount: the server requires 12 x the monthly price for a year."""
        mainnet = _env(RENDER="true")
        mainnet.start()
        self.addCleanup(mainnet.stop)
        auth_cache.invalidate_all()
        m = self._user()
        wallet = e2ee_db.get_user_by_id(m["id"])["primary_wallet"]
        monthly_paid = self._tx(wallet, 1)
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=monthly_paid):
            r = self.client.post("/api/platform/payments/verify", headers=m["h"], json={
                "transaction_reference": "0x" + secrets.token_hex(32), "chain_id": 1, "billing_period": "yearly",
                "amount_wei": "1", "amount": "0.000001"})  # extra fields are refused or ignored, never trusted
        self.assertIn(r.status_code, (400, 402, 422), r.text)
        self.assertFalse(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))
        self.assertEqual(platform_db.get_platform_pricing()["plans"]["yearly"]["wei"],
                         str(12 * Web3.to_wei("0.004", "ether")))


# ====================================================================================================
# 4. Migrations
# ====================================================================================================
class MigrationLayoutTests(unittest.TestCase):
    def test_auto_applied_migrations_are_001_to_016_in_order(self):
        # 017 and 018 are reserved for the deferred migrations (migrations/deferred); 019 is automatic.
        names = [os.path.basename(f) for f in sorted(glob.glob(os.path.join(HERE, "migrations", "*.sql")))]
        self.assertEqual([n[:3] for n in names], [f"{i:03d}" for i in range(1, 17)] + ["019"])
        self.assertIn("016_eth_membership_price_and_session_devices.sql", names)
        self.assertIn("019_subscriptions_per_network.sql", names)

    def test_deferred_migrations_are_not_in_the_automatic_folder(self):
        deferred = sorted(os.path.basename(f) for f in glob.glob(os.path.join(HERE, "migrations", "deferred", "*.sql")))
        self.assertEqual(deferred, ["017_drop_legacy_levels.sql", "018_clear_legacy_group_prices.sql"])
        auto = {os.path.basename(f) for f in glob.glob(os.path.join(HERE, "migrations", "*.sql"))}
        self.assertFalse(auto & set(deferred))
        for f in glob.glob(os.path.join(HERE, "migrations", "*.sql")):
            with open(f, encoding="utf-8") as fh:
                text = fh.read().lower()
            self.assertNotIn("drop column if exists current_level", text, f)


if PG_URL:
    from test_fresh_database_init import _FreshDatabase
    import run_migrations
else:  # pragma: no cover
    class _FreshDatabase:  # placeholder: the class below is skipped without PostgreSQL
        pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class MigrationRunnerTests(_FreshDatabase, unittest.TestCase):
    def _q(self, sql, args=()):
        conn = self.pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, args)
                rows = cur.fetchall() if cur.description else None
            conn.commit()
            return rows
        finally:
            self.pool.putconn(conn)

    def _columns(self, table):
        return {r[0] for r in self._q("SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' "
                                      "AND table_name = %s", (table,))}

    def test_fresh_database_gets_001_to_016_only(self):
        """A fresh database: 001-016 and 019 applied, no level objects ever created (001 no longer makes them;
        an EXISTING database keeps its old columns until 017, see test_membership_final)."""
        run_migrations.run_all_migrations()
        applied = [r[0] for r in self._q("SELECT version FROM schema_migrations ORDER BY version")]
        self.assertEqual([v[:3] for v in applied], [f"{i:03d}" for i in range(1, 17)] + ["019"])
        self.assertIn("chain_id", self._columns("member_subscriptions"))  # memberships are per network
        self.assertIn("device_id", self._columns("chat_auth_sessions"))
        self.assertNotIn("current_level", self._columns("chat_users"))
        self.assertIsNone(self._q("SELECT to_regclass('public.level_definitions')")[0][0])
        self.assertIn("is_paid", self._columns("group_access_policies"))  # kept: 006/009/010 refer to it

    def test_existing_database_rerun_changes_nothing(self):
        run_migrations.run_all_migrations()
        before = self._q("SELECT version, applied_at FROM schema_migrations ORDER BY version")
        platform_db._platform_tables_initialized = e2ee_db._e2ee_tables_initialized = False
        run_migrations.run_all_migrations()
        self.assertEqual(self._q("SELECT version, applied_at FROM schema_migrations ORDER BY version"), before)

    def test_a_failing_migration_leaves_no_partial_change(self):
        run_migrations.run_all_migrations()
        real = sorted(glob.glob(os.path.join(HERE, "migrations", "*.sql")))
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "099_phase3_probe.sql")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("CREATE TABLE p3_partial (x INT);\nINSERT INTO p3_partial VALUES (1);\nSELECT 1/0;\n")
            with patch.object(run_migrations.glob, "glob", return_value=real + [bad]):
                with self.assertRaises(Exception):
                    run_migrations.run_all_migrations()
            self.assertEqual(self._q("SELECT to_regclass('public.p3_partial')")[0][0], None)
            self.assertEqual(self._q("SELECT COUNT(*) FROM schema_migrations WHERE version = '099_phase3_probe.sql'")[0][0], 0)
            # fixed and deployed again: applied once
            with open(bad, "w", encoding="utf-8") as f:
                f.write("CREATE TABLE p3_partial (x INT);\n")
            platform_db._platform_tables_initialized = e2ee_db._e2ee_tables_initialized = False
            with patch.object(run_migrations.glob, "glob", return_value=real + [bad]):
                run_migrations.run_all_migrations()
            self.assertEqual(self._q("SELECT COUNT(*) FROM schema_migrations WHERE version = '099_phase3_probe.sql'")[0][0], 1)
            self.assertIsNotNone(self._q("SELECT to_regclass('public.p3_partial')")[0][0])

    def test_deferred_018_frees_legacy_paid_groups_and_keeps_everything_else(self):
        run_migrations.run_all_migrations()
        self._q("INSERT INTO group_access_policies (group_id, visibility, is_paid, entry_fee_eth, entry_fee_wei, "
                "entry_fee_usd, entry_fee_yearly_usd) VALUES ('grp_p3paid', 'public', TRUE, '5', '5000', '20', '200'), "
                "('grp_p3free', 'invite_only', FALSE, '0', '0', '0', '0')")
        with open(os.path.join(HERE, "migrations", "deferred", "018_clear_legacy_group_prices.sql"), encoding="utf-8") as f:
            sql = f.read()
        count_sql = ("SELECT COUNT(*) FROM group_access_policies WHERE is_paid = TRUE OR entry_fee_wei <> '0' "
                     "OR entry_fee_eth <> '0' OR entry_fee_usd <> '0' OR entry_fee_yearly_usd <> '0'")
        self.assertEqual(self._q(count_sql)[0][0], 1)
        tables = ("payment_records", "member_subscriptions", "chat_group_members", "chat_group_messages")
        existing = [t for t in tables if self._q("SELECT to_regclass(%s)", (f"public.{t}",))[0][0]]
        before = {t: self._q(f"SELECT COUNT(*) FROM {t}")[0][0] for t in existing}
        self._q(sql)
        self._q(sql)  # twice: no change
        self.assertEqual(self._q(count_sql)[0][0], 0)
        self.assertEqual(self._q("SELECT visibility FROM group_access_policies WHERE group_id = 'grp_p3free'")[0][0],
                         "invite_only")
        self.assertEqual({t: self._q(f"SELECT COUNT(*) FROM {t}")[0][0] for t in existing}, before)


# ====================================================================================================
# 5. Capacity: the limit counts MEMBERS (each with up to three sockets), not sockets
# ====================================================================================================
SOCKETS = {"e2ee": "/ws/e2ee", "public": "/ws/public-chat", "presence": "/ws/member-presence"}
WELCOMES = {"e2ee": "authenticated", "public": "public_connected", "presence": "member_presence_ack"}


class CapacityAdmissionTests(_Base):
    def _open(self, member, ch):
        """Opens one socket like the app; returns (context manager, websocket) or (None, close code)."""
        cm = self.client.websocket_connect(SOCKETS[ch])
        ws = cm.__enter__()
        frame = {"type": "member_online" if ch == "presence" else "auth", "token": member["token"]}
        ws.send_json(frame)
        kind, data = self._recv(ws)
        if kind == "frame" and data.get("type") == WELCOMES[ch]:
            self.addCleanup(self._close, cm)
            return cm, ws
        self._close(cm)
        return None, data

    @staticmethod
    def _close(cm):
        """Leaves a test socket exactly once (a second __exit__ would wait for the server forever)."""
        if getattr(cm, "_lt_closed", False):
            return
        cm._lt_closed = True
        try:
            cm.__exit__(None, None, None)
        except Exception:
            pass

    def _member_tokens(self, n):
        out = []
        for _ in range(n):
            u = self._user()
            out.append({"id": u["id"], "token": u["h"]["Authorization"].split(" ", 1)[1], "h": u["h"]})
        return out

    def _alive(self, ws):
        ws.send_json({"type": "ping"})
        kind, data = self._recv(ws)
        while kind == "frame" and data.get("type") != "pong":
            kind, data = self._recv(ws)
        return kind == "frame"

    def test_cap_admits_that_many_members_with_three_sockets_each(self):
        a, b, c = self._member_tokens(3)
        with patch.object(capacity, "max_online_users", return_value=2):
            opened = {(m["id"], ch): self._open(m, ch) for m in (a, b) for ch in SOCKETS}
            self.assertTrue(all(ws for _, ws in opened.values()), "2 members x 3 sockets must all connect")
            # the third member is refused on every channel, gracefully (4503)
            for ch in SOCKETS:
                cm, code = self._open(c, ch)
                self.assertIsNone(cm)
                self.assertEqual(code, 4503, ch)
            # and the members already online are unaffected
            for (_uid, ch), (_cm, ws) in opened.items():
                self.assertTrue(self._alive(ws), ch)

    def test_member_already_online_can_reconnect_or_open_a_second_tab_at_capacity(self):
        """A reconnect while the server still holds the dropped connection must not be refused."""
        a, b = self._member_tokens(2)
        with patch.object(capacity, "max_online_users", return_value=2):
            for m in (a, b):
                for ch in SOCKETS:
                    self.assertIsNotNone(self._open(m, ch)[0])
            for ch in SOCKETS:  # a's old sockets are still open (stale), a connects again
                cm, ws = self._open(a, ch)
                self.assertIsNotNone(cm, f"{ch}: {ws}")

    def test_raw_socket_ceiling_is_checked_before_sign_in(self):
        a, b = self._member_tokens(2)
        with patch.object(capacity, "max_online_users", return_value=1):
            # one member may hold up to 2 x capacity sockets per channel (headroom for reconnects)
            for _ in range(e2ee_routes.CAPACITY_SOCKET_HEADROOM):
                self.assertIsNotNone(self._open(a, "presence")[0])
            import platform_routes
            with patch.object(platform_routes, "_check_live_member", wraps=platform_routes._check_live_member) as live:
                cm = self.client.websocket_connect(SOCKETS["presence"])
                ws = cm.__enter__()
                self.addCleanup(self._close, cm)
                ws.send_json({"type": "member_online", "token": b["token"]})
                self.assertEqual(self._recv(ws), ("closed", 4503))
                self.assertEqual(live.call_count, 0)  # refused before any session lookup

    def test_a_member_leaving_frees_a_place(self):
        a, b, c = self._member_tokens(3)
        with patch.object(capacity, "max_online_users", return_value=2):
            self._open(a, "public")
            cm_b, ws_b = self._open(b, "public")
            self.assertEqual(self._open(c, "public")[1], 4503)
            self._close(cm_b)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and any(v[0] == b["id"] for v in e2ee_routes.realtime_hub._socket_sessions.values()):
                time.sleep(0.05)
            self.assertIsNotNone(self._open(c, "public")[0])

    def test_free_plan_capacity_and_override(self):
        free = capacity.compute_capacity(0.1, 512)
        self.assertEqual(free["max_online_users"], capacity.compute_capacity(0.1, 512)["max_online_users"])
        self.assertLessEqual(free["max_online_users"], 120, "0.1 CPU must not be sized for far more than measured")
        self.assertGreaterEqual(free["max_online_users"], 50)
        self.assertEqual(capacity.compute_capacity(0.1, 512, "50")["max_online_users"], 50)
        self.assertGreater(capacity.compute_capacity(0.5, 512)["max_online_users"], free["max_online_users"])
        self.assertGreater(capacity.compute_capacity(1.0, 2048)["max_online_users"], 500)


# ====================================================================================================
# 6. Database pool and the event loop under a slow database
# ====================================================================================================
@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class DatabasePoolTests(unittest.TestCase):
    def test_busy_pool_waits_then_serves_and_times_out_cleanly(self):
        pool = chat_db.ResilientConnectionPool(1, 1, PG_URL)
        try:
            before = chat_db.pool_stats()
            held = pool.getconn()
            got = {}

            def second():
                t0 = time.monotonic()
                c = pool.getconn()  # waits for the only connection instead of failing at once
                got["wait"] = time.monotonic() - t0
                pool.putconn(c)

            th = threading.Thread(target=second)
            th.start()
            time.sleep(0.5)
            pool.putconn(held)
            th.join(10)
            self.assertGreaterEqual(got.get("wait", 0), 0.4)
            after = chat_db.pool_stats()
            self.assertGreaterEqual(after["waited"], before["waited"] + 1)
            self.assertGreaterEqual(after["max_wait_secs"], 0.4)
            # a pool that stays busy longer than the wait limit refuses with PoolError (shown to users as 503)
            held = pool.getconn()
            with patch.object(chat_db, "_DB_POOL_WAIT_SECS", 0.2):
                import psycopg2.pool
                with self.assertRaises(psycopg2.pool.PoolError):
                    pool.getconn()
            pool.putconn(held)
            self.assertGreaterEqual(chat_db.pool_stats()["timeouts"], before["timeouts"] + 1)
        finally:
            pool.closeall()


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PoolReuseTests(unittest.TestCase):
    """psycopg2's pool closed every returned connection once 3 were idle, so busy moments opened new
    TLS connections over and over (the main cost found by the Render-Free load test)."""

    def test_returned_connections_are_kept_up_to_maxconn(self):
        pool = chat_db.ResilientConnectionPool(1, 8, PG_URL)
        try:
            def pids(conns):
                out = []
                for c in conns:
                    with c.cursor() as cur:
                        cur.execute("SELECT pg_backend_pid()")
                        out.append(cur.fetchone()[0])
                    c.rollback()
                return out

            first = [pool.getconn() for _ in range(6)]
            p1 = sorted(pids(first))
            for c in first:
                pool.putconn(c)
            self.assertEqual(len(pool._pool), 6)  # all kept idle (psycopg2 alone would keep 1)
            with patch("psycopg2.connect", side_effect=AssertionError("a new connection was opened")):
                second = [pool.getconn() for _ in range(6)]
            self.assertEqual(sorted(pids(second)), p1)
            for c in second:
                pool.putconn(c)
            # a broken connection is still thrown away, never handed out again
            bad = pool.getconn()
            bad.close()
            pool.putconn(bad)
            self.assertNotIn(bad, pool._pool)
        finally:
            pool.closeall()


class EventLoopTests(_Base):
    """A slow database (Neon waking up, a busy pool) must not freeze the server's single event loop:
    WebSocket sign-in runs its database lookup in a worker thread."""

    @classmethod
    def setUpClass(cls):
        import uvicorn

        super().setUpClass()
        from app import app as _app
        cls.server = uvicorn.Server(uvicorn.Config(_app, host="127.0.0.1", port=0, lifespan="off", log_level="critical"))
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

    def test_slow_session_lookup_does_not_block_other_requests(self):
        import json as _json
        import urllib.request
        from websockets.sync.client import connect

        m = self._user()
        token = m["h"]["Authorization"].split(" ", 1)[1]
        real = e2ee_db.get_session_by_token

        def slow(tok):
            time.sleep(1.5)  # the database is slow
            return real(tok)

        with patch.object(e2ee_db, "get_session_by_token", side_effect=slow):
            done = {}

            def sign_in():
                with connect(f"ws://127.0.0.1:{self.port}/ws/e2ee", open_timeout=10) as ws:
                    ws.send(_json.dumps({"type": "auth", "token": token}))
                    done["frame"] = _json.loads(ws.recv(timeout=10))["type"]

            th = threading.Thread(target=sign_in)
            th.start()
            time.sleep(0.3)  # the socket is now waiting for its slow lookup
            t0 = time.monotonic()
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/ping", timeout=5) as r:
                self.assertEqual(r.status, 200)
            self.assertLess(time.monotonic() - t0, 0.5, "the event loop was blocked by the database call")
            th.join(15)
        self.assertEqual(done.get("frame"), "authenticated")

    def test_admin_overview_reports_server_and_pool(self):
        import runtime_stats

        s = runtime_stats.process_stats()
        for key in ("pid", "uptime_secs", "cpu_secs", "rss_mb", "db_pool", "max_online_users"):
            self.assertIn(key, s)
        for key in ("acquired", "waited", "timeouts", "max_wait_secs"):
            self.assertIn(key, s["db_pool"])


# ----------------------------------------------------------------------------------------------------
# PostgreSQL variants of the app-level tests
# ----------------------------------------------------------------------------------------------------
@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresLiveSocketSignOutTests(PostgresSchemaMixin, LiveSocketSignOutTests):
    pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresLegacyPaidGroupTests(PostgresSchemaMixin, LegacyPaidGroupTests):
    pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresPaymentNetworkTests(PostgresSchemaMixin, PaymentNetworkTests):
    pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresCapacityAdmissionTests(PostgresSchemaMixin, CapacityAdmissionTests):
    pass


if __name__ == "__main__":
    logging.basicConfig(level=logging.CRITICAL)
    unittest.main()
