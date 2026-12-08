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
        while time.monotonic() < deadline and any(uid == m["id"] for uid, _ in e2ee_routes.realtime_hub._socket_sessions.values()):
            time.sleep(0.05)
        self.assertFalse(any(uid == m["id"] for uid, _ in e2ee_routes.realtime_hub._socket_sessions.values()))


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

    def _store_chain(self, cid):
        """Saves the Active network while the server is still in development mode (as an older
        release, or the Sepolia default of a fresh database, left it before going to production)."""
        platform_db.update_platform_settings({"default_balance_chain_id": cid}, "test")
        platform_db.clear_payment_change_state("test")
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

    def test_production_refuses_sepolia_as_active_network(self):
        with _env(RENDER="true"):
            with self.assertRaises(ValueError) as cm:
                platform_db.update_platform_settings({"default_balance_chain_id": 11155111}, "test")
            self.assertIn("Mainnet only", str(cm.exception))

    def test_production_uses_mainnet_even_if_sepolia_is_stored(self):
        self._store_chain(11155111)  # also what a fresh database starts with
        with _env(ENVIRONMENT="production"):
            auth_cache.invalidate_all()
            self.assertEqual(platform_db.get_active_chain_id(), 1)
            self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [1])
            self.assertEqual(platform_db.get_platform_pricing()["allowed_payment_chain_ids"], [1])
            self.assertEqual(platform_db.get_platform_settings()["default_balance_chain_id"], 1)
            self.assertTrue(platform_db.stored_active_chain_id_differs())
            self.assertTrue(any("Mainnet only" in n for n in startup_checks.payment_config_notes()))

    def test_production_never_credits_a_sepolia_payment(self):
        self._store_chain(11155111)
        m = self._user()
        with _env(RENDER="true"):
            auth_cache.invalidate_all()
            r = self._pay(m, 11155111)
            self.assertEqual(r.status_code, 400, r.text)
            self.assertFalse(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))
            r = self._pay(m, 1)  # the same member paying on Mainnet is credited
            self.assertEqual(r.status_code, 200, r.text)
            self.assertTrue(platform_db.has_user_paid_platform_entry(m["id"], fresh=True))

    def test_staging_server_may_use_sepolia(self):
        with _env(RENDER="true", ALLOW_TESTNET_PAYMENTS="true"):
            platform_db.update_platform_settings({"default_balance_chain_id": 11155111}, "test")
            auth_cache.invalidate_all()
            self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [11155111])
            m = self._user()
            self.assertEqual(self._pay(m, 11155111).status_code, 200)
            self.assertTrue(any("ALLOW_TESTNET_PAYMENTS" in w for w in startup_checks.collect_warnings()))

    def test_development_is_unchanged(self):
        platform_db.update_platform_settings({"default_balance_chain_id": 11155111}, "test")
        auth_cache.invalidate_all()
        self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [11155111])
        platform_db.update_platform_settings({"default_balance_chain_id": 1}, "test")
        auth_cache.invalidate_all()
        self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [1])

    def test_yearly_price_comes_from_the_server_not_the_browser(self):
        """The request carries no amount: the server requires 12 x the monthly price for a year."""
        platform_db.update_platform_settings({"default_balance_chain_id": 1}, "test")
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


class _FakeEth:
    def __init__(self, chain_id):
        self._cid = chain_id

    @property
    def chain_id(self):
        return self._cid


class _FakeW3:
    def __init__(self, chain_id, url):
        self.eth = _FakeEth(chain_id)
        self.provider = type("P", (), {"endpoint_uri": url})()

    def is_connected(self):
        return True


class RpcNetworkTests(unittest.TestCase):
    def setUp(self):
        eth_rpc._endpoint_chain_cache.clear()
        eth_rpc._wrong_network_logged.clear()

    def _providers(self, **chains):
        return {name: (_FakeW3(cid, f"https://rpc.example/{name}/SECRETKEY") if cid else None)
                for name, cid in (("mainnet_primary", chains.get("mainnet_primary")),
                                  ("mainnet_fallback", chains.get("mainnet_fallback")),
                                  ("sepolia", chains.get("sepolia")), ("legacy", chains.get("legacy")))}

    def test_wrong_network_endpoint_is_skipped(self):
        with patch.object(eth_rpc, "_providers", return_value=self._providers(mainnet_primary=11155111, mainnet_fallback=1)):
            with self.assertLogs("zyphra.eth_rpc", level="ERROR") as logs:
                _, source = eth_rpc.get_w3_with_source(1)
        self.assertEqual(source, "mainnet_fallback")
        self.assertNotIn("SECRETKEY", "\n".join(logs.output))
        self.assertIn("mainnet_primary", "\n".join(logs.output))

    def test_sepolia_legacy_url_is_never_used_for_mainnet(self):
        with patch.object(eth_rpc, "_providers", return_value=self._providers(legacy=11155111)):
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError):
                eth_rpc.get_w3_with_source(1)

    def test_mainnet_endpoint_is_never_used_for_sepolia(self):
        with patch.object(eth_rpc, "_providers", return_value=self._providers(sepolia=1, legacy=1)):
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError):
                eth_rpc.get_w3_with_source(11155111)

    def test_correct_endpoints_still_work(self):
        with patch.object(eth_rpc, "_providers", return_value=self._providers(mainnet_primary=1, sepolia=11155111)):
            self.assertEqual(eth_rpc.get_w3_with_source(1)[1], "mainnet_primary")
            self.assertEqual(eth_rpc.get_w3_with_source(11155111)[1], "sepolia_rpc")

    def test_payment_verification_fails_closed_on_a_wrong_network_endpoint(self):
        with patch.object(eth_rpc, "_providers", return_value=self._providers(mainnet_primary=11155111)):
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError):
                eth_rpc.verify_onchain_payment_transaction("0x" + "ab" * 32, chain_id=1, expected_recipient=DEST,
                                                           allowed_chain_ids=[1])


# ====================================================================================================
# 4. Migrations
# ====================================================================================================
class MigrationLayoutTests(unittest.TestCase):
    def test_auto_applied_migrations_are_001_to_016_in_order(self):
        names = [os.path.basename(f) for f in sorted(glob.glob(os.path.join(HERE, "migrations", "*.sql")))]
        self.assertEqual([n[:3] for n in names], [f"{i:03d}" for i in range(1, 17)])
        self.assertIn("016_eth_membership_price_and_session_devices.sql", names)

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
        """A fresh database: 001-016 applied, no level objects ever created (001 no longer makes them;
        an EXISTING database keeps its old columns until 017, see test_membership_final)."""
        run_migrations.run_all_migrations()
        applied = [r[0] for r in self._q("SELECT version FROM schema_migrations ORDER BY version")]
        self.assertEqual([v[:3] for v in applied], [f"{i:03d}" for i in range(1, 17)])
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


if __name__ == "__main__":
    logging.basicConfig(level=logging.CRITICAL)
    unittest.main()
