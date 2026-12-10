"""
Final membership phase:
  1. Signing a device out signs that BROWSER out (its login ends), so it cannot quietly re-register.
  2. Payment processing under concurrency: one transaction is credited once; two transactions both count.
  3. Upgrading an existing database: migration 016 (price carry-over), the app working with the old
     level / balance columns still present, the deferred drop (017), and start-up not re-creating them.

SQLite always; PostgreSQL too when ZYPHRA_TEST_POSTGRES_URL points at a LOCAL server (throwaway schema).
"""
import os
import secrets
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import patch

os.environ["TESTING"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from web3 import Web3

import auth_cache
import chat_db
import e2ee_db
import platform_db
from test_e2ee_security import generate_signed_test_device
from test_payload_limits import PG_URL, PostgresSchemaMixin, _AppCase

DEST = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
HERE = os.path.dirname(os.path.abspath(__file__))


def _tx(wallet, eth):
    return {
        "status": "verified", "wallet_address": wallet, "recipient_address": DEST,
        "amount_atomic": str(Web3.to_wei(eth, "ether")), "amount_formatted": str(eth), "currency": "ETH",
        "network": "ethereum", "chain_id": 1, "block_number": 19500100, "verification_source": "ethereum_rpc",
    }


class _Base(_AppCase):
    def _login(self, wallet=None, user_id=None):
        """A separate login (= a separate browser) for a wallet."""
        wallet = wallet or Web3.to_checksum_address("0x" + secrets.token_hex(20))
        user, _ = e2ee_db.get_or_create_user_for_wallet(wallet)
        exp = (e2ee_db.now_utc() + timedelta(hours=1)).isoformat()
        token, _ = e2ee_db.create_auth_session(user["user_id"], wallet, exp)
        return {"id": user["user_id"], "wallet": wallet, "h": {"Authorization": f"Bearer {token}"}}

    def _register(self, login):
        dev = "dev_" + secrets.token_hex(8)
        payload, _ = generate_signed_test_device(login["id"], dev)
        r = self.client.post("/api/e2ee/devices/register", json=payload, headers=login["h"])
        self.assertEqual(r.status_code, 200, r.text)
        return dev

    def _ok(self, login):
        return self.client.get("/api/e2ee/me", headers=login["h"]).status_code

    def _sql(self, sql, args=(), fetch=False):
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


# ============================================================================
# 1. Device sign-out ends that browser's login
# ============================================================================
class DeviceSignOutTests(_Base):
    def test_signing_a_device_out_ends_that_browsers_login(self):
        laptop = self._login()
        phone = self._login(wallet=laptop["wallet"])  # same member, second browser
        self._register(laptop)
        phone_dev = self._register(phone)
        self.assertEqual((self._ok(laptop), self._ok(phone)), (200, 200))

        r = self.client.post(f"/api/e2ee/devices/{phone_dev}/revoke", headers=laptop["h"])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["sessions_ended"], 1)
        self.assertEqual(self._ok(phone), 401)    # signed out at once (cache cleared)
        self.assertEqual(self._ok(laptop), 200)   # the member doing it stays signed in
        # The signed-out browser cannot register a fresh device with its old login
        dev = "dev_" + secrets.token_hex(8)
        payload, _ = generate_signed_test_device(phone["id"], dev)
        self.assertEqual(self.client.post("/api/e2ee/devices/register", json=payload, headers=phone["h"]).status_code, 401)
        active = [d["device_id"] for d in e2ee_db.list_user_devices(laptop["id"]) if d.get("status") == "active"]
        self.assertNotIn(dev, active)
        self.assertNotIn(phone_dev, active)
        # A new wallet signature (a new login) can come back, as a NEW device
        again = self._login(wallet=laptop["wallet"])
        self._register(again)
        self.assertEqual(self._ok(again), 200)

    def test_other_browsers_are_not_affected(self):
        a, b, c = self._login(), None, None
        b = self._login(wallet=a["wallet"])
        c = self._login(wallet=a["wallet"])
        self._register(a)
        b_dev = self._register(b)
        self._register(c)
        self.client.post(f"/api/e2ee/devices/{b_dev}/revoke", headers=a["h"])
        self.assertEqual([self._ok(x) for x in (a, b, c)], [200, 401, 200])

    def test_login_from_before_the_device_link_is_signed_out_too(self):
        """Logins created before migration 016 are not tied to a device yet. If none is tied to the device
        being signed out, every untied login of the member ends (except the one doing it)."""
        a = self._login()
        old = self._login(wallet=a["wallet"])
        self._register(a)
        old_dev = self._register(old)
        self._sql("UPDATE chat_auth_sessions SET device_id = NULL WHERE user_id = %s", (a["id"],))  # pre-016 state
        auth_cache.invalidate_all()
        r = self.client.post(f"/api/e2ee/devices/{old_dev}/revoke", headers=a["h"])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((self._ok(a), self._ok(old)), (200, 401))

    def test_one_member_cannot_sign_out_another_members_device(self):
        a, b = self._login(), self._login()
        self._register(a)
        b_dev = self._register(b)
        self.assertEqual(self.client.post(f"/api/e2ee/devices/{b_dev}/revoke", headers=a["h"]).status_code, 403)
        self.assertEqual(self._ok(b), 200)


# ============================================================================
# 2. Payments under concurrency
# ============================================================================
class ConcurrentPaymentTests(_Base):
    def setUp(self):
        super().setUp()
        mainnet = patch("eth_rpc.expected_chain_id", return_value=1)  # production server: Mainnet
        mainnet.start()
        self.addCleanup(mainnet.stop)
        platform_db.update_platform_settings(
            {"authorized_payment_destination": DEST,
             platform_db.MEMBERSHIP_PRICE_KEY: "0.004"}, actor_user_id="test")
        platform_db.clear_payment_change_state("test")

    def tearDown(self):
        # Leave the shared test database free again, so later test modules (in any runner order)
        # are not met by a paywall they never set up.
        platform_db.update_platform_settings({platform_db.MEMBERSHIP_PRICE_KEY: "0"}, actor_user_id="test")
        platform_db.clear_payment_change_state("test")
        super().tearDown()

    def _submit_together(self, login, refs, eth="0.004"):
        gate = threading.Barrier(len(refs))

        def one(ref):
            gate.wait()
            return self.client.post("/api/platform/payments/verify", headers=login["h"],
                                    json={"transaction_reference": ref, "chain_id": 1})

        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=_tx(login["wallet"], eth)):
            with ThreadPoolExecutor(len(refs)) as pool:
                return list(pool.map(one, refs))

    def _days_left(self, uid):
        sub = platform_db.get_subscription(uid, "platform", "platform")
        return (platform_db._to_dt(sub["paid_until"]) - platform_db._now()).total_seconds() / 86400

    def test_one_transaction_submitted_many_times_at_once_is_credited_once(self):
        m = self._login()
        ref = "0x" + secrets.token_hex(32)
        res = self._submit_together(m, [ref] * 8)
        self.assertTrue(all(r.status_code == 200 for r in res), [r.text for r in res])
        self.assertTrue(all(r.json()["success"] for r in res))
        rows = self._sql("SELECT COUNT(*) FROM payment_records WHERE transaction_reference = %s", (ref,), fetch=True)
        self.assertEqual(rows[0][0], 1)
        self.assertAlmostEqual(self._days_left(m["id"]), 30, delta=0.01)  # 30 days, not 8 x 30

    def test_two_different_transactions_at_once_both_count(self):
        m = self._login()
        res = self._submit_together(m, ["0x" + secrets.token_hex(32), "0x" + secrets.token_hex(32)])
        self.assertTrue(all(r.json()["success"] for r in res), [r.text for r in res])
        self.assertAlmostEqual(self._days_left(m["id"]), 60, delta=0.01)  # no payment's time is lost

    def test_the_same_hash_from_two_accounts_at_once_belongs_to_one(self):
        a, b = self._login(), self._login()
        ref = "0x" + secrets.token_hex(32)
        gate = threading.Barrier(2)

        def one(login):
            gate.wait()
            return self.client.post("/api/platform/payments/verify", headers=login["h"],
                                    json={"transaction_reference": ref, "chain_id": 1})

        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=_tx(a["wallet"], "0.004")):
            with ThreadPoolExecutor(2) as pool:
                res = list(pool.map(one, [a, b]))
        codes = sorted(r.status_code for r in res)
        self.assertIn(409, codes, [r.text for r in res])
        owner = platform_db.get_payment_by_tx_ref(ref)["user_id"]
        paid = [x for x in (a, b) if platform_db.has_active_subscription(x["id"], "platform", "platform")]
        self.assertEqual([x["id"] for x in paid], [owner])


# ============================================================================
# 3. Upgrading an existing database (PostgreSQL only: migrations are PostgreSQL SQL)
# ============================================================================
LEGACY_DDL = """
ALTER TABLE chat_users ADD COLUMN IF NOT EXISTS current_level INT NOT NULL DEFAULT 7;
ALTER TABLE chat_users ADD COLUMN IF NOT EXISTS highest_level INT NOT NULL DEFAULT 7;
ALTER TABLE chat_users ADD COLUMN IF NOT EXISTS qualifying_balance_wei VARCHAR(78) NOT NULL DEFAULT '0';
ALTER TABLE chat_users ADD COLUMN IF NOT EXISTS qualifying_chain_id INT NOT NULL DEFAULT 1;
ALTER TABLE chat_users ADD COLUMN IF NOT EXISTS last_balance_verified_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE chat_users ADD COLUMN IF NOT EXISTS level_grace_expires_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE public_chat_messages ADD COLUMN IF NOT EXISTS author_level INT NOT NULL DEFAULT 7;
ALTER TABLE group_access_policies ADD COLUMN IF NOT EXISTS min_level INT NOT NULL DEFAULT 7;
ALTER TABLE group_access_policies ADD COLUMN IF NOT EXISTS min_eth_balance_wei VARCHAR(78) NOT NULL DEFAULT '0';
CREATE TABLE IF NOT EXISTS level_definitions (level INT PRIMARY KEY, name VARCHAR(80) NOT NULL,
    min_balance_wei VARCHAR(78) NOT NULL DEFAULT '0', min_payment_wei VARCHAR(78) NOT NULL DEFAULT '0');
CREATE TABLE IF NOT EXISTS wallet_balance_snapshots (snapshot_id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES chat_users(user_id), balance_wei VARCHAR(78) NOT NULL);
CREATE TABLE IF NOT EXISTS level_history (id BIGSERIAL PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES chat_users(user_id), new_level INT NOT NULL);
"""
LEGACY_COLUMNS = {
    "chat_users": {"current_level", "highest_level", "qualifying_balance_wei", "qualifying_chain_id",
                   "last_balance_verified_at", "level_grace_expires_at"},
    "public_chat_messages": {"author_level"},
    "group_access_policies": {"min_level", "min_eth_balance_wei"},
}
LEGACY_TABLES = {"level_definitions", "wallet_balance_snapshots", "level_history"}


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to run against a local PostgreSQL")
class PostgresUpgradeTests(PostgresSchemaMixin, _Base):
    def _read(self, path):
        with open(os.path.join(HERE, path), encoding="utf-8") as f:
            return f.read()

    def _columns(self, table):
        rows = self._sql("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() "
                         "AND table_name = %s", (table,), fetch=True)
        return {r[0] for r in rows}

    def _tables(self):
        rows = self._sql("SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()", fetch=True)
        return {r[0] for r in rows}

    def _price_after_016(self, usd_json):
        self._sql("DELETE FROM platform_settings WHERE setting_key IN ('membership_monthly_fee_eth', 'platform_entry_fee_usd')")
        if usd_json is not None:
            self._sql("INSERT INTO platform_settings (setting_key, setting_value_json) VALUES ('platform_entry_fee_usd', %s::jsonb)",
                      (usd_json,))
        self._sql(self._read("migrations/016_eth_membership_price_and_session_devices.sql"))
        auth_cache.invalidate_all()
        rows = self._sql("SELECT setting_value_json FROM platform_settings WHERE setting_key = 'membership_monthly_fee_eth'",
                         fetch=True)
        return rows[0][0] if rows else None

    def test_016_keeps_free_membership_free_and_closes_a_priced_one(self):
        self.assertEqual(self._price_after_016(None), "0")        # fresh / never priced: free
        self.assertEqual(self._price_after_016('"0"'), "0")       # $0: stays free
        self.assertEqual(self._price_after_016("0"), "0")
        self.assertIsNone(self._price_after_016('"10"'))          # was paid: no ETH price yet (closed)
        self.assertIsNone(self._price_after_016('"10.50"'))
        self.assertIsNone(self._price_after_016('"garbage"'))     # unreadable: fail closed, not free
        self.assertFalse(platform_db.get_platform_pricing()["price_configured"])
        self.assertFalse(platform_db._membership_is_free())
        # An admin price, once set, is never overwritten by re-running 016
        platform_db.update_platform_settings({platform_db.MEMBERSHIP_PRICE_KEY: "0.02"}, "t")
        self._sql(self._read("migrations/016_eth_membership_price_and_session_devices.sql"))
        auth_cache.invalidate_all()
        self.assertEqual(platform_db.get_platform_pricing()["plans"]["monthly"]["eth"], "0.02")
        platform_db.update_platform_settings({platform_db.MEMBERSHIP_PRICE_KEY: "0"}, "t")

    def _exercise_the_app(self):
        """Every path that used to read or write a level / balance column, through the real API."""
        mainnet = patch("eth_rpc.expected_chain_id", return_value=1)  # production server: Mainnet
        mainnet.start()
        self.addCleanup(mainnet.stop)
        platform_db.update_platform_settings(
            {"authorized_payment_destination": DEST,
             platform_db.MEMBERSHIP_PRICE_KEY: "0.004"}, "t")
        platform_db.clear_payment_change_state("t")
        m, owner = self._login(), self._login()
        self._register(m)
        owner_dev = self._register(owner)
        # existing member keeps access through an existing subscription; new member pays
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=_tx(m["wallet"], "0.004")):
            r = self.client.post("/api/platform/payments/verify", headers=m["h"],
                                 json={"transaction_reference": "0x" + secrets.token_hex(32), "chain_id": 1})
        self.assertTrue(r.json()["success"], r.text)
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=_tx(owner["wallet"], "0.048")):
            r = self.client.post("/api/platform/payments/verify", headers=owner["h"],
                                 json={"transaction_reference": "0x" + secrets.token_hex(32), "chain_id": 1,
                                       "billing_period": "yearly"})
        self.assertTrue(r.json()["success"], r.text)
        self.assertEqual(self.client.get("/api/e2ee/me", headers=m["h"]).status_code, 200)
        self.assertEqual(self.client.post("/api/platform/public-chat/messages", headers=m["h"],
                                          json={"content": "hi " + secrets.token_hex(4)}).status_code, 200)
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=m["h"]).status_code, 200)
        self.assertEqual(self.client.get("/api/platform/users/search?q=", headers=m["h"]).status_code, 200)
        g = self.client.post("/api/e2ee/groups", headers=owner["h"], json={
            "name": "Upgrade room", "mls_group_id_b64": "Z3JvdXA" + secrets.token_hex(6), "creator_device_id": owner_dev,
            "visibility": "public", "require_invitation": False, "min_eth_balance_wei": "5"})
        self.assertEqual(g.status_code, 200, g.text)
        gid = g.json()["group"]["group_id"]
        disc = self.client.get("/api/platform/groups/discover", headers=m["h"]).json()["groups"]
        self.assertTrue(next(x for x in disc if x["group_id"] == gid)["eligible"])
        self.assertEqual(self.client.post(f"/api/platform/groups/{gid}/join-request", headers=m["h"]).status_code, 200)
        self.assertEqual(self.client.get(f"/api/platform/groups/{gid}/join-requests", headers=owner["h"]).status_code, 200)
        self.assertEqual(self.client.put(f"/api/platform/groups/{gid}/policy", headers=owner["h"],
                                         json={"description": "d", "visibility": "public"}).status_code, 200)
        platform_db.set_admin_role(owner["id"], "superadmin", actor_user_id="system")
        for path in ("/api/platform/admin/users", f"/api/platform/admin/users/{m['id']}/inspect",
                     "/api/platform/admin/groups", "/api/platform/admin/overview"):
            self.assertEqual(self.client.get(path, headers=owner["h"]).status_code, 200, path)
        self.assertEqual(self.client.get("/api/platform/membership/status", headers=m["h"]).json()["latest_payment"]["status"],
                         "verified")
        return m

    def test_app_works_with_old_columns_present_then_after_the_deferred_drop(self):
        self._sql(LEGACY_DDL)  # the state of a database created before this release
        before = self._login()
        self._sql("INSERT INTO wallet_balance_snapshots (snapshot_id, user_id, balance_wei) VALUES ('s1', %s, '5')",
                  (before["id"],))
        self._exercise_the_app()

        # Payment history and accounts survive the deferred drop
        pay_before = self._sql("SELECT COUNT(*) FROM payment_records", fetch=True)[0][0]
        users_before = self._sql("SELECT COUNT(*) FROM chat_users", fetch=True)[0][0]
        self._sql("INSERT INTO platform_settings (setting_key, setting_value_json) VALUES ('platform_entry_fee_usd', '\"10\"'::jsonb) "
                  "ON CONFLICT (setting_key) DO NOTHING")
        self._sql(self._read("migrations/deferred/017_drop_legacy_levels.sql"))
        auth_cache.invalidate_all()
        for table, cols in LEGACY_COLUMNS.items():
            self.assertFalse(cols & self._columns(table), table)
        self.assertFalse(LEGACY_TABLES & self._tables())
        self.assertEqual(self._sql("SELECT COUNT(*) FROM payment_records", fetch=True)[0][0], pay_before)
        self.assertEqual(self._sql("SELECT COUNT(*) FROM chat_users", fetch=True)[0][0], users_before)
        self.assertFalse(self._sql("SELECT 1 FROM platform_settings WHERE setting_key = 'platform_entry_fee_usd'", fetch=True))
        self.assertEqual(platform_db.get_platform_pricing()["plans"]["monthly"]["eth"], "0.004")  # price untouched

        # Start-up re-runs migrations 001-015 and the table code: nothing removed may come back
        platform_db._platform_tables_initialized = False
        e2ee_db._e2ee_tables_initialized = False
        e2ee_db.ensure_e2ee_tables()
        platform_db.ensure_platform_tables()
        for table, cols in LEGACY_COLUMNS.items():
            self.assertFalse(cols & self._columns(table), table)
        self.assertFalse(LEGACY_TABLES & self._tables())
        self._exercise_the_app()
        self.assertEqual(self._ok(before), 200)  # an account from before still signs in fine

        # Running the deferred drop twice is harmless
        self._sql(self._read("migrations/deferred/017_drop_legacy_levels.sql"))

    def test_session_device_column_exists_after_startup(self):
        self.assertIn("device_id", self._columns("chat_auth_sessions"))


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to run against a local PostgreSQL")
class PostgresDeviceSignOutTests(PostgresSchemaMixin, DeviceSignOutTests):
    pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to run against a local PostgreSQL")
class PostgresConcurrentPaymentTests(PostgresSchemaMixin, ConcurrentPaymentTests):
    pass


if __name__ == "__main__":
    unittest.main()
