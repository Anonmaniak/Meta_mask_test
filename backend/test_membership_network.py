"""
Membership follows the server's payment network, which its deployment environment fixes
(production = Ethereum Mainnet, staging = Sepolia; RPC_URL / ALLOW_TESTNET_PAYMENTS). The admin can no
longer switch it in /Admin456.

A membership paid on Sepolia (test ETH) gives access only on a Sepolia server. On a Mainnet server that
member must pay again with real ETH; each network keeps its own paid-until date. The member's identity
(wallet -> user id) is the same on both: only the membership is per network.
"""
import os
import secrets
import sys
import unittest
from unittest.mock import patch

os.environ["TESTING"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from eth_account import Account

import platform_db
from test_paid_membership_and_groups import TestPaidMembershipAndGroups as _Base

SEPOLIA, MAINNET = 11155111, 1


class _Fixtures(unittest.TestCase):
    __test__ = False


for _name in ("setUpClass", "tearDownClass", "setUp", "_siwe_login", "_tx_result", "_set_price"):
    setattr(_Fixtures, _name, _Base.__dict__[_name])
del _Base


class TestMembershipFollowsNetwork(_Fixtures):
    __test__ = True

    def _network(self, chain):
        """From here on, run as a server whose environment selects `chain` (a redeploy, not an admin click)."""
        p = patch("eth_rpc.expected_chain_id", return_value=chain)
        p.start()
        self.addCleanup(p.stop)
        platform_db.auth_cache.invalidate_all()

    def _pay(self, h, acc, chain, eth="0.002"):
        body = {"transaction_reference": "0x" + secrets.token_hex(32), "chain_id": chain,
                "purpose": "platform_entry", "billing_period": "monthly"}
        with patch("eth_rpc.verify_onchain_payment_transaction",
                   return_value=self._tx_result(acc.address, eth, tx_chain=chain)):
            return self.client.post("/api/platform/payments/verify", headers=h, json=body)

    def _status(self, h):
        return self.client.get("/api/platform/membership/status", headers=h).json()

    def _can_chat(self, h):
        return self.client.get("/api/platform/public-chat/messages", headers=h).status_code == 200

    def test_sepolia_membership_does_not_count_on_mainnet(self):
        self._set_price("0.002")
        self._network(SEPOLIA)
        acc = Account.create()
        d = self._siwe_login(acc)
        h = {"Authorization": f"Bearer {d['session_token']}"}
        self.assertFalse(self._can_chat(h))

        # Paid with test ETH on Sepolia while Sepolia is selected -> member
        r = self._pay(h, acc, SEPOLIA)
        self.assertTrue(r.json().get("success"), r.text)
        self.assertTrue(self._can_chat(h))
        self.assertTrue(self._status(h)["is_platform_paid"])

        # The server now runs on Ethereum Mainnet -> the Sepolia membership no longer counts
        self._network(MAINNET)
        self.assertFalse(self._can_chat(h))
        st = self._status(h)
        self.assertFalse(st["is_platform_paid"])
        self.assertEqual(st["total_verified_wei"], "0")  # test ETH is not shown as paid on Mainnet
        # ... and test ETH is not accepted as payment now
        self.assertFalse(self._pay(h, acc, SEPOLIA).json().get("success"))
        self.assertFalse(self._can_chat(h))

        # Paying with real ETH on Mainnet -> member again
        r = self._pay(h, acc, MAINNET)
        self.assertTrue(r.json().get("success"), r.text)
        self.assertTrue(self._can_chat(h))
        self.assertTrue(self._status(h)["is_platform_paid"])

        # Back on a Sepolia server -> the Sepolia membership counts again (kept per network)
        self._network(SEPOLIA)
        self.assertTrue(self._can_chat(h))

    def test_mainnet_time_is_not_added_to_a_sepolia_membership(self):
        self._set_price("0.002")
        self._network(SEPOLIA)
        acc = Account.create()
        d = self._siwe_login(acc)
        uid = d["user"]["user_id"]
        h = {"Authorization": f"Bearer {d['session_token']}"}
        self.assertTrue(self._pay(h, acc, SEPOLIA).json().get("success"))
        sep_until = platform_db.get_subscription(uid, "platform", "platform", chain_id=SEPOLIA)["paid_until"]
        self.assertIsNone(platform_db.get_subscription(uid, "platform", "platform", chain_id=MAINNET))

        self._network(MAINNET)
        self.assertTrue(self._pay(h, acc, MAINNET).json().get("success"))
        main = platform_db.get_subscription(uid, "platform", "platform", chain_id=MAINNET)
        self.assertTrue(main["active"])
        # each network has its own 30 days; the Sepolia date did not move
        self.assertEqual(platform_db.get_subscription(uid, "platform", "platform", chain_id=SEPOLIA)["paid_until"], sep_until)
        # on a Mainnet server, the default view is the Mainnet membership
        self.assertEqual(platform_db.get_subscription(uid, "platform", "platform")["paid_until"], main["paid_until"])


class TestSqliteUpgrade(unittest.TestCase):
    """An existing local (SQLite) database is rebuilt once with memberships per network."""

    def test_old_table_is_rebuilt_per_network(self):
        import sqlite3

        conn = sqlite3.connect(":memory:")
        cur = conn.cursor()
        cur.executescript("""
            CREATE TABLE platform_settings (setting_key TEXT PRIMARY KEY, setting_value_json TEXT);
            CREATE TABLE payment_records (payment_id TEXT PRIMARY KEY, user_id TEXT, chain_id INTEGER, status TEXT,
                                          purpose TEXT, target_id TEXT, verified_at TEXT);
            CREATE TABLE member_subscriptions (user_id TEXT NOT NULL, scope_type TEXT NOT NULL, scope_id TEXT NOT NULL,
                paid_until TEXT NOT NULL, last_period TEXT NOT NULL DEFAULT 'monthly', updated_at TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (user_id, scope_type, scope_id));
            INSERT INTO platform_settings VALUES ('default_balance_chain_id', '1');
            INSERT INTO payment_records VALUES ('p1', 'u_sep', 11155111, 'verified', 'platform_entry', NULL, '2026-12-01');
            INSERT INTO member_subscriptions (user_id, scope_type, scope_id, paid_until) VALUES
                ('u_sep', 'platform', 'platform', '2027-01-08T00:00:00+00:00'),
                ('u_old', 'platform', 'platform', '2027-01-01T00:00:00+00:00');
        """)
        platform_db._sqlite_subscriptions_per_network(cur)
        platform_db._sqlite_subscriptions_per_network(cur)  # second run: nothing to do
        rows = dict(cur.execute("SELECT user_id, chain_id FROM member_subscriptions").fetchall())
        self.assertEqual(rows, {"u_sep": SEPOLIA, "u_old": MAINNET})
        cur.execute("INSERT INTO member_subscriptions (user_id, scope_type, scope_id, chain_id, paid_until) "
                    "VALUES ('u_sep', 'platform', 'platform', 1, '2027-02-01')")  # both networks allowed now
        self.assertEqual(cur.execute("SELECT COUNT(*) FROM member_subscriptions WHERE user_id = 'u_sep'").fetchone()[0], 2)
        conn.close()


if __name__ == "__main__":
    unittest.main()
