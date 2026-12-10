"""
Membership: ONE admin-set monthly ETH price (a year = 12 x), verified on-chain, full access once paid.
Groups are free and have no price, level or balance requirement.
"""

import os
import sys
import secrets
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from fastapi.testclient import TestClient
from web3 import Web3
from eth_account import Account
from eth_account.messages import encode_defunct

from app import app
import chat_db
import e2ee_db
import platform_db
from test_e2ee_security import generate_signed_test_device, _b64

AUTH_DESTINATION = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
OTHER_ADDRESS = "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF"


class TestPaidMembershipAndGroups(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_use_sqlite = chat_db._use_sqlite_fallback
        cls._orig_sqlite_conn = chat_db._sqlite_conn
        cls._orig_e2ee_init = e2ee_db._e2ee_tables_initialized
        cls._orig_plat_init = platform_db._platform_tables_initialized

        chat_db._use_sqlite_fallback = True
        chat_db._sqlite_conn = None
        chat_db._init_sqlite_engine()
        e2ee_db._e2ee_tables_initialized = False
        platform_db._platform_tables_initialized = False
        e2ee_db.ensure_e2ee_tables()
        platform_db.ensure_platform_tables()

        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        if chat_db._sqlite_conn is not None and chat_db._sqlite_conn is not cls._orig_sqlite_conn:
            try:
                chat_db._sqlite_conn.close()
            except Exception:
                pass
        chat_db._use_sqlite_fallback = cls._orig_use_sqlite
        chat_db._sqlite_conn = cls._orig_sqlite_conn
        e2ee_db._e2ee_tables_initialized = cls._orig_e2ee_init
        platform_db._platform_tables_initialized = cls._orig_plat_init

    def setUp(self):
        self.client.cookies.clear()
        # Run as a production server: its environment fixes the payment network to Ethereum Mainnet.
        mainnet = patch("eth_rpc.expected_chain_id", return_value=1)
        mainnet.start()
        self.addCleanup(mainnet.stop)
        platform_db.update_platform_settings(
            {
                "authorized_payment_destination": AUTH_DESTINATION,
                platform_db.MEMBERSHIP_PRICE_KEY: "0",  # free by default; paywall tests set a price
            },
            actor_user_id="test_setup",
        )
        platform_db.clear_payment_change_state("test_setup")

    def _enable_paywall(self, eth):
        """Sets the monthly ETH price like the admin does (a real change also pauses payments briefly)."""
        platform_db.update_platform_settings({platform_db.MEMBERSHIP_PRICE_KEY: eth}, actor_user_id="test_setup")

    def _set_price(self, eth):
        platform_db.update_platform_settings({platform_db.MEMBERSHIP_PRICE_KEY: eth}, actor_user_id="test_setup")
        platform_db.clear_payment_change_state("test_setup")  # no "payments updating" pause in these tests

    def _unset_price(self):
        """The state right after upgrading a database whose old price was in USD: no ETH price yet."""
        if chat_db._use_sqlite_fallback:
            with chat_db._sqlite_lock:
                chat_db._sqlite_conn.execute(
                    "DELETE FROM platform_settings WHERE setting_key = ?", (platform_db.MEMBERSHIP_PRICE_KEY,)
                )
                chat_db._sqlite_conn.commit()
        import auth_cache
        auth_cache.invalidate_all()

    @staticmethod
    def _tx_result(wallet, eth, tx_chain=1, recipient=AUTH_DESTINATION, status="verified"):
        return {
            "status": status,
            "wallet_address": wallet,
            "recipient_address": recipient,
            "amount_atomic": str(Web3.to_wei(eth, "ether")),
            "amount_formatted": str(eth),
            "currency": "ETH",
            "network": "ethereum",
            "chain_id": tx_chain,
            "block_number": 19500100,
            "verification_source": "ethereum_rpc",
            "reason": "Transaction reverted on-chain" if status == "failed" else None,
        }

    def _siwe_login(self, account: Account) -> dict:
        c_res = self.client.post("/api/e2ee/auth/challenge", json={"wallet_address": account.address})
        self.assertEqual(c_res.status_code, 200, c_res.text)
        c_data = c_res.json()
        signed = account.sign_message(encode_defunct(text=c_data["message"]))
        v_res = self.client.post(
            "/api/e2ee/auth/verify",
            json={"challenge_id": c_data["challenge_id"], "wallet_address": account.address,
                  "signature": signed.signature.hex()},
        )
        self.assertEqual(v_res.status_code, 200, v_res.text)
        return v_res.json()

    def _pay_membership(self, headers, wallet, eth, tx=None, period="monthly", **kw):
        tx = tx or "0x" + secrets.token_hex(32)
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=self._tx_result(wallet, eth, **kw)):
            r = self.client.post("/api/platform/payments/verify", headers=headers,
                                 json={"transaction_reference": tx, "chain_id": 1, "billing_period": period})
        return r, tx

    # ------------------------------------------------------------------ pricing
    def test_01_price_is_one_eth_amount_and_a_year_is_twelve_months(self):
        self._set_price("0.05")
        data = self.client.get("/api/platform/pricing").json()
        self.assertTrue(data["price_configured"])
        self.assertFalse(data["membership_free"])
        self.assertEqual(data["currency"], "ETH")
        self.assertEqual(data["plans"]["monthly"], {"eth": "0.05", "wei": str(Web3.to_wei("0.05", "ether")), "days": 30})
        self.assertEqual(data["plans"]["yearly"], {"eth": "0.6", "wei": str(Web3.to_wei("0.6", "ether")), "days": 365})
        self.assertEqual(data["platform_entry_fee_eth"], "0.05")  # monthly, for older clients
        self.assertEqual(data["authorized_payment_destination"], AUTH_DESTINATION)
        for gone in ("platform_entry_fee_usd", "eth_usd_price", "rate_source", "platform_yearly_fee_usd"):
            self.assertNotIn(gone, data)

        # Exact to the wei, no floating point: 18 decimals are kept
        self._set_price("0.000000000000000001")
        self.assertEqual(self.client.get("/api/platform/pricing").json()["plans"]["yearly"]["wei"], "12")

        admin_data = self._siwe_login(Account.create())
        platform_db.set_admin_role(admin_data["user"]["user_id"], "superadmin", actor_user_id="system")
        headers = {"Authorization": f"Bearer {admin_data['session_token']}"}
        up = self.client.put("/api/platform/admin/pricing", headers=headers, json={"membership_monthly_fee_eth": "0.25"})
        self.assertEqual(up.status_code, 200, up.text)
        self.assertEqual(up.json()["pricing"]["plans"]["yearly"]["eth"], "3")
        st = self.client.put("/api/platform/admin/settings", headers=headers, json={"membership_monthly_fee_eth": "0.1"})
        self.assertEqual(st.status_code, 200, st.text)
        self.assertEqual(self.client.get("/api/platform/pricing").json()["plans"]["monthly"]["eth"], "0.1")

        # Bad amounts are refused (and the old USD fields are no longer accepted by the pricing endpoint)
        for bad in ("-1", "abc", "0.0000000000000000001", "1e3", "2000"):
            r = self.client.put("/api/platform/admin/pricing", headers=headers, json={"membership_monthly_fee_eth": bad})
            self.assertIn(r.status_code, (400, 422), bad)
        r = self.client.put("/api/platform/admin/pricing", headers=headers, json={"platform_entry_fee_usd": 10})
        self.assertEqual(r.status_code, 422)
        self.assertEqual(self.client.get("/api/platform/pricing").json()["plans"]["monthly"]["eth"], "0.1")

        # Only a superadmin may change the price
        member = self._siwe_login(Account.create())
        r = self.client.put("/api/platform/admin/pricing", headers={"Authorization": f"Bearer {member['session_token']}"},
                            json={"membership_monthly_fee_eth": "0"})
        self.assertIn(r.status_code, (401, 403))

    # ------------------------------------------------------------------ enforcement
    def test_02_server_enforces_membership_and_payment_amount(self):
        self._set_price("0.004")
        acc = Account.create()
        data = self._siwe_login(acc)
        headers = {"Authorization": f"Bearer {data['session_token']}"}
        self.assertFalse(data["user"].get("is_platform_paid"))

        # --- Unpaid: every member endpoint is blocked server-side, not just in the UI
        self.client.cookies.clear()
        self.assertEqual(self.client.get("/api/platform/public-chat/messages").status_code, 401)
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=headers).status_code, 402)
        self.assertEqual(
            self.client.post("/api/platform/public-chat/messages", headers=headers, json={"content": "hi"}).status_code, 402)
        self.assertEqual(self.client.get("/api/platform/users/search?q=a", headers=headers).status_code, 402)
        self.assertEqual(self.client.get("/api/e2ee/dm/conversations", headers=headers).status_code, 402)
        self.assertEqual(self.client.get("/api/e2ee/groups", headers=headers).status_code, 402)
        # ...but sign-in / status / pricing stay reachable so the user can pay
        self.assertEqual(self.client.get("/api/e2ee/me", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/api/platform/membership/status", headers=headers).status_code, 200)

        # --- Underpayment, even by 1 wei, is refused (the price is fixed in ETH: no tolerance)
        one_wei_short = str(Web3.from_wei(Web3.to_wei("0.004", "ether") - 1, "ether"))
        r, tx_low = self._pay_membership(headers, acc.address, one_wei_short)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["success"])
        self.assertIn("Insufficient payment", r.json()["reason"])
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=headers).status_code, 402)
        st = self.client.get("/api/platform/membership/status", headers=headers).json()
        self.assertEqual(st["latest_payment"]["status"], "failed")
        self.assertIn("Insufficient payment", st["latest_payment"]["error_message"])
        self.assertEqual(st["latest_payment"]["required_eth"], "0.004")

        # --- Another account cannot claim or interfere with someone else's tx hash
        thief = self._siwe_login(Account.create())
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=self._tx_result(acc.address, "0.004")):
            r = self.client.post("/api/platform/payments/verify",
                                 headers={"Authorization": f"Bearer {thief['session_token']}"},
                                 json={"transaction_reference": tx_low, "chain_id": 1})
        self.assertEqual(r.status_code, 409, r.text)

        # --- The exact price unlocks membership: every member feature becomes reachable
        r, _ = self._pay_membership(headers, acc.address, "0.004")
        self.assertTrue(r.json()["success"], r.text)
        self.assertTrue(r.json()["is_platform_paid"])
        self.assertEqual(r.json()["billing_period"], "monthly")
        for path in ("/api/platform/public-chat/messages", "/api/platform/users/search?q=a",
                     "/api/e2ee/dm/conversations", "/api/e2ee/groups", "/api/platform/groups/discover"):
            self.assertEqual(self.client.get(path, headers=headers).status_code, 200, path)
        self.assertEqual(
            self.client.post("/api/platform/public-chat/messages", headers=headers, json={"content": "hello members"}).status_code, 200)
        st = self.client.get("/api/platform/membership/status", headers=headers).json()
        self.assertEqual(st["latest_payment"]["status"], "verified")
        self.assertTrue(st["is_platform_paid"])

        # --- Paid on one device, connect from another: same wallet -> verified -> no second payment
        second_device = self._siwe_login(acc)
        self.assertTrue(second_device["user"].get("is_platform_paid"))
        h2 = {"Authorization": f"Bearer {second_device['session_token']}"}
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=h2).status_code, 200)

        # --- Paid membership is not an admin role: admin endpoints stay closed
        self.assertIn(self.client.get("/api/platform/admin/users", headers=headers).status_code, (401, 403))

    def test_02b_yearly_free_mode_and_bad_purpose(self):
        self._set_price("0.01")
        acc = Account.create()
        h = {"Authorization": f"Bearer {self._siwe_login(acc)['session_token']}"}
        # A year costs exactly 12 x the monthly price: 11 months' worth is not enough
        r, _ = self._pay_membership(h, acc.address, "0.11", period="yearly")
        self.assertFalse(r.json()["success"])
        r, _ = self._pay_membership(h, acc.address, "0.12", period="yearly")
        self.assertTrue(r.json()["success"], r.text)
        self.assertEqual(r.json()["billing_period"], "yearly")
        until = platform_db._to_dt(r.json()["subscription"]["paid_until"])
        self.assertGreater(until, platform_db._now() + timedelta(days=364))

        bad = self.client.post("/api/platform/payments/verify", headers=h,
                               json={"transaction_reference": "0x" + "7d" * 32, "chain_id": 1, "purpose": "nonsense"})
        self.assertEqual(bad.status_code, 400)

        # Admin sets the price to 0 -> membership becomes free for everyone
        newbie = self._siwe_login(Account.create())
        hn = {"Authorization": f"Bearer {newbie['session_token']}"}
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=hn).status_code, 402)
        self._set_price("0")
        self.assertTrue(self.client.get("/api/platform/pricing").json()["membership_free"])
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=hn).status_code, 200)
        self.assertTrue(self._siwe_login(Account.create())["user"]["is_platform_paid"])
        self.assertTrue(self.client.get("/api/e2ee/me", headers=hn).json()["user"]["is_platform_paid"])

    def test_02c_public_websocket_requires_paid_membership(self):
        from starlette.websockets import WebSocketDisconnect
        self._set_price("0.004")
        d = self._siwe_login(Account.create())
        self.client.cookies.clear()  # rely only on the token sent in the first frame

        with self.client.websocket_connect("/ws/public-chat") as ws:
            ws.send_json({"type": "auth", "token": "not-a-real-token"})
            with self.assertRaises(WebSocketDisconnect) as cm:
                ws.receive_json()
            self.assertEqual(cm.exception.code, 4401)

        with self.client.websocket_connect("/ws/public-chat") as ws:  # valid session but unpaid
            ws.send_json({"type": "auth", "token": d["session_token"]})
            with self.assertRaises(WebSocketDisconnect) as cm:
                ws.receive_json()
            self.assertEqual(cm.exception.code, 4402)

        self._set_price("0")  # now free -> allowed
        with self.client.websocket_connect("/ws/public-chat") as ws:
            ws.send_json({"type": "auth", "token": d["session_token"]})
            self.assertEqual(ws.receive_json()["type"], "public_connected")

    def test_02d_recipient_chain_and_transaction_status_are_verified(self):
        self._set_price("0.004")
        acc = Account.create()
        h = {"Authorization": f"Bearer {self._siwe_login(acc)['session_token']}"}
        # Paid to someone else
        r, _ = self._pay_membership(h, acc.address, "0.004", recipient=OTHER_ADDRESS)
        self.assertFalse(r.json()["success"])
        self.assertIn("Recipient mismatch", r.json()["reason"])
        # Reverted on-chain
        r, _ = self._pay_membership(h, acc.address, "0.004", status="failed")
        self.assertFalse(r.json()["success"])
        self.assertEqual(r.json()["status"], "failed")
        # Not yet confirmed: pending, retryable, no access
        r, tx_pending = self._pay_membership(h, acc.address, "0.004", status="pending")
        self.assertEqual(r.json()["status"], "pending")
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=h).status_code, 402)
        self.assertEqual(
            self.client.get("/api/platform/membership/status", headers=h).json()["latest_payment"]["status"], "pending")
        # Wrong network (the active one is Mainnet): refused before any RPC call
        with patch("eth_rpc.verify_onchain_payment_transaction", side_effect=AssertionError("RPC must not be asked")):
            r = self.client.post("/api/platform/payments/verify", headers=h,
                                 json={"transaction_reference": "0x" + secrets.token_hex(32), "chain_id": 11155111})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=h).status_code, 402)
        # The pending one confirms later -> access
        r, _ = self._pay_membership(h, acc.address, "0.004", tx=tx_pending)
        self.assertTrue(r.json()["success"], r.text)
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=h).status_code, 200)

    def test_02e_duplicate_submission_never_credits_twice(self):
        self._set_price("0.004")
        acc = Account.create()
        d = self._siwe_login(acc)
        h = {"Authorization": f"Bearer {d['session_token']}"}
        uid = d["user"]["user_id"]
        r, tx = self._pay_membership(h, acc.address, "0.004")
        self.assertTrue(r.json()["success"])
        first_until = platform_db.get_subscription(uid, "platform", "platform")["paid_until"]
        # The same transaction again (retry, double click, replay): answered from the record, no RPC, no extra time
        with patch("eth_rpc.verify_onchain_payment_transaction", side_effect=AssertionError("no second RPC call")):
            r2 = self.client.post("/api/platform/payments/verify", headers=h,
                                  json={"transaction_reference": tx, "chain_id": 1})
        self.assertTrue(r2.json()["already_verified"])
        self.assertEqual(platform_db.get_subscription(uid, "platform", "platform")["paid_until"], first_until)
        # Case does not create a second record either
        with patch("eth_rpc.verify_onchain_payment_transaction", side_effect=AssertionError("no second RPC call")):
            r3 = self.client.post("/api/platform/payments/verify", headers=h,
                                  json={"transaction_reference": tx.upper().replace("0X", "0x"), "chain_id": 1})
        self.assertTrue(r3.json()["already_verified"])
        self.assertEqual(platform_db.get_subscription(uid, "platform", "platform")["paid_until"], first_until)
        # A second, different payment extends by another 30 days (paying early never loses time)
        self._pay_membership(h, acc.address, "0.004")
        second_until = platform_db._to_dt(platform_db.get_subscription(uid, "platform", "platform")["paid_until"])
        self.assertAlmostEqual((second_until - platform_db._to_dt(first_until)).total_seconds(), 30 * 86400, delta=5)

    def test_02f_unset_price_fails_closed_and_keeps_the_claim(self):
        """Right after upgrading from the USD price: no ETH price yet -> nobody gets in free, payments wait."""
        self._unset_price()
        pricing = self.client.get("/api/platform/pricing").json()
        self.assertFalse(pricing["price_configured"])
        self.assertFalse(pricing["membership_free"])
        acc = Account.create()
        d = self._siwe_login(acc)
        h = {"Authorization": f"Bearer {d['session_token']}"}
        self.assertFalse(d["user"]["is_platform_paid"])
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=h).status_code, 402)

        tx = "0x" + secrets.token_hex(32)
        with patch("eth_rpc.verify_onchain_payment_transaction", side_effect=AssertionError("no price: no RPC call")):
            r = self.client.post("/api/platform/payments/verify", headers=h, json={"transaction_reference": tx, "chain_id": 1})
        self.assertEqual(r.status_code, 503, r.text)
        rec = platform_db.get_payment_by_tx_ref(tx)
        self.assertEqual((rec["user_id"], rec["status"]), (d["user"]["user_id"], "pending"))
        # The hash stays this member's
        thief = self._siwe_login(Account.create())
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=self._tx_result(acc.address, "1")):
            r = self.client.post("/api/platform/payments/verify", headers={"Authorization": f"Bearer {thief['session_token']}"},
                                 json={"transaction_reference": tx, "chain_id": 1})
        self.assertIn(r.status_code, (409, 503))
        self.assertEqual(platform_db.get_payment_by_tx_ref(tx)["user_id"], d["user"]["user_id"])

        # The admin's retry cannot credit it either while there is no price
        admin = self._siwe_login(Account.create())
        platform_db.set_admin_role(admin["user"]["user_id"], "superadmin", actor_user_id="system")
        ah = {"Authorization": f"Bearer {admin['session_token']}"}
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=self._tx_result(acc.address, "0.000001")):
            r = self.client.post(f"/api/platform/admin/payments/{rec['payment_id']}/retry", headers=ah)
        self.assertEqual(r.status_code, 503, r.text)
        self.assertEqual(platform_db.get_payment_by_tx_ref(tx)["status"], "pending")

        # Admin sets the price; the member's retry of the same hash is verified against it
        self._set_price("0.004")
        r, _ = self._pay_membership(h, acc.address, "0.004", tx=tx)
        self.assertTrue(r.json()["success"], r.text)
        self.assertEqual(self.client.get("/api/platform/public-chat/messages", headers=h).status_code, 200)

    # ------------------------------------------------------------------ groups: free, no requirements
    def _make_admin(self):
        acc = Account.create()
        data = self._siwe_login(acc)
        platform_db.set_admin_role(data["user"]["user_id"], "superadmin", actor_user_id="system")
        headers = {"Authorization": f"Bearer {data['session_token']}"}
        dev = f"dev_adm_{secrets.token_hex(4)}"
        bundle, _ = generate_signed_test_device(data["user"]["user_id"], dev)
        self.client.post("/api/e2ee/devices/register", json=bundle, headers=headers)
        return acc, data, headers, dev

    def _create_group(self, headers, dev, **extra):
        return self.client.post(
            "/api/e2ee/groups", headers=headers,
            json={"name": "VIP Alpha Traders", "mls_group_id_b64": _b64(secrets.token_bytes(16)),
                  "creator_device_id": dev, **extra},
        )

    def test_03_groups_have_no_price_level_or_balance_requirement(self):
        self._set_price("0.004")
        _, admin_data, admin_h, admin_dev = self._make_admin()
        # Old clients may still send a price, a level or a minimum balance: accepted and ignored
        g = self._create_group(admin_h, admin_dev, is_paid=True, entry_fee_usd=20, min_eth_balance_wei=str(10**21),
                               min_level=9, visibility="public")
        self.assertEqual(g.status_code, 200, g.text)
        group_id = g.json()["group"]["group_id"]
        pol = g.json()["group"]["policy"]
        for gone in ("is_paid", "min_eth_balance_wei", "min_level", "entry_fee_usd", "entry_fee_eth"):
            self.assertNotIn(gone, pol)

        # A paid member with a zero wallet balance is eligible and can ask to join
        cand_acc = Account.create()
        cand = self._siwe_login(cand_acc)
        cand_uid = cand["user"]["user_id"]
        cand_h = {"Authorization": f"Bearer {cand['session_token']}"}
        self._pay_membership(cand_h, cand_acc.address, "0.004")
        self.assertTrue(platform_db.verify_user_meets_group_policy(group_id, cand_uid)[0])
        listed = {x["group_id"]: x for x in self.client.get("/api/platform/groups/discover", headers=cand_h).json()["groups"]}
        self.assertTrue(listed[group_id]["eligible"])
        self.assertNotIn("min_eth_balance_wei", listed[group_id])
        jr = self.client.post(f"/api/platform/groups/{group_id}/join-request", headers=cand_h)
        self.assertEqual(jr.status_code, 200, jr.text)
        # The group price endpoint is gone
        self.assertEqual(self.client.get(f"/api/platform/groups/{group_id}/pricing", headers=cand_h).status_code, 404)

        # ETH really sent for a group (by an older app version) is recorded, never lost, but unlocks nothing
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=self._tx_result(cand_acc.address, "0.01")):
            r = self.client.post("/api/platform/payments/verify", headers=cand_h, json={
                "transaction_reference": "0x" + "8a" * 32, "chain_id": 1, "purpose": "group_entry", "group_id": group_id})
        self.assertTrue(r.json()["success"], r.text)
        self.assertEqual(platform_db.get_payment_by_tx_ref("0x" + "8a" * 32)["status"], "verified")
        status_body = self.client.get("/api/platform/membership/status", headers=cand_h).json()
        self.assertEqual(status_body["group_subscriptions"], [])

    def test_03b_saving_group_settings_ignores_removed_fields(self):
        _, admin_data, admin_h, admin_dev = self._make_admin()
        g = self._create_group(admin_h, admin_dev, visibility="public")
        group_id = g.json()["group"]["group_id"]
        r = self.client.put(
            f"/api/platform/groups/{group_id}/policy",
            headers=admin_h,
            json={"description": "x", "visibility": "public", "require_invitation": False,
                  "is_paid": True, "entry_fee_usd": 50, "min_eth_balance_eth": "5"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["policy"]["description"], "x")
        self.assertNotIn("is_paid", r.json()["policy"])
        self.assertNotIn("min_eth_balance_wei", platform_db.get_group_access_policy(group_id))

    def test_04_removed_level_and_balance_endpoints_are_gone(self):
        d = self._siwe_login(Account.create())
        h = {"Authorization": f"Bearer {d['session_token']}"}
        self.assertEqual(self.client.post("/api/platform/wallet/verify-balance", headers=h, json={}).status_code, 404)
        me = self.client.get("/api/e2ee/me", headers=h).json()["user"]
        for gone in ("current_level", "highest_level", "qualifying_balance_wei", "level_grace_expires_at"):
            self.assertNotIn(gone, me)
        hist = self.client.get("/api/platform/profile/history", headers=h).json()
        self.assertNotIn("balance_snapshots", hist)


if __name__ == "__main__":
    unittest.main()
