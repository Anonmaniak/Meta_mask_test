"""
Changing the membership price, treasury address or network:
- new payments pause for a few minutes ("Payments are being updated"),
- a payment already on its way (old address / old price / Mainnet before a switch) is still accepted
  for a short grace period, but free Sepolia test ETH is never accepted once Mainnet is active,
- Mainnet payments wait for a few confirmations; Sepolia needs only one.
"""

import os
import sys
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from web3 import Web3
from eth_account import Account

import eth_rpc
import platform_db
from test_paid_membership_and_groups import TestPaidMembershipAndGroups as _Base, AUTH_DESTINATION

NEW_DESTINATION = "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF"


class TestPaymentSettingsChange(_Base):
    def setUp(self):
        super().setUp()
        platform_db.clear_payment_change_state()  # start every test without a pause / previous settings

    def _member(self):
        acc = Account.create()
        data = self._siwe_login(acc)
        return acc, {"Authorization": f"Bearer {data['session_token']}"}

    def _pay(self, headers, tx_result, ref_byte, chain_id=1, period="monthly"):
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=tx_result) as m:
            r = self.client.post("/api/platform/payments/verify", headers=headers, json={
                "transaction_reference": "0x" + ref_byte * 32, "chain_id": chain_id, "billing_period": period})
        return r, m

    def test_saving_unchanged_settings_does_not_pause_payments(self):
        self._enable_paywall("0.004")
        platform_db.clear_payment_change_state()
        self._enable_paywall("0.004")  # same values again
        self.assertFalse(self.client.get("/api/platform/pricing").json()["payments_updating"])

    def test_price_change_pauses_new_payments_and_pricing_says_so(self):
        from datetime import datetime, timezone
        self._enable_paywall("0.004")
        platform_db.clear_payment_change_state()
        before = datetime.now(timezone.utc)
        self._enable_paywall("0.008")
        body = self.client.get("/api/platform/pricing").json()
        self.assertTrue(body["payments_updating"])
        self.assertTrue(body["payments_updating_until"])
        until = datetime.fromisoformat(body["payments_updating_until"])
        remaining_secs = (until - before).total_seconds()
        self.assertGreaterEqual(remaining_secs, 50)
        self.assertLessEqual(remaining_secs, 70)
        platform_db.clear_payment_change_state()
        self.assertFalse(self.client.get("/api/platform/pricing").json()["payments_updating"])

    def test_same_price_written_differently_does_not_pause(self):
        self._enable_paywall("0.005")
        platform_db.clear_payment_change_state()
        self._enable_paywall("0.0050")  # the same amount: not a price change
        self.assertFalse(platform_db.payments_updating_status()["updating"])
        self.assertEqual(platform_db.get_platform_settings()[platform_db.MEMBERSHIP_PRICE_KEY], "0.005")

    def test_old_price_still_accepted_right_after_a_price_rise(self):
        self._enable_paywall("0.005")  # 0.005 ETH
        platform_db.clear_payment_change_state()
        self._enable_paywall("0.01")  # now 0.01 ETH
        acc, h = self._member()
        r, _ = self._pay(h, self._tx_result(acc.address, "0.005"), "c1")
        self.assertTrue(r.json()["success"], r.text)

    def test_old_price_not_accepted_after_the_grace_period(self):
        self._enable_paywall("0.005")
        platform_db.clear_payment_change_state()
        self._enable_paywall("0.01")
        acc, h = self._member()
        with patch.dict(os.environ, {"PAYMENT_PREVIOUS_SETTINGS_GRACE_MINUTES": "0"}):
            r, _ = self._pay(h, self._tx_result(acc.address, "0.005"), "c2")
        self.assertFalse(r.json()["success"])
        self.assertIn("Insufficient", r.json()["reason"])

    def test_payment_to_previous_treasury_is_accepted_during_grace(self):
        self._enable_paywall("0.005")
        platform_db.clear_payment_change_state()
        platform_db.update_platform_settings({"authorized_payment_destination": NEW_DESTINATION}, actor_user_id="t")
        acc, h = self._member()
        r, m = self._pay(h, self._tx_result(acc.address, "0.005"), "c3")  # sent to AUTH_DESTINATION (old)
        self.assertTrue(r.json()["success"], r.text)
        kwargs = m.call_args.kwargs
        self.assertEqual(kwargs["expected_recipient"], NEW_DESTINATION)
        self.assertIn(AUTH_DESTINATION, kwargs["allowed_recipients"])

    def test_admin_cannot_change_the_network_so_no_network_grace_exists(self):
        """The network is fixed by the environment: no admin change, and no "previous network" grace."""
        self._enable_paywall("0.005")
        platform_db.clear_payment_change_state()
        with self.assertRaises(ValueError):
            platform_db.update_platform_settings({"default_balance_chain_id": 11155111}, actor_user_id="t")
        self.assertFalse(self.client.get("/api/platform/pricing").json()["payments_updating"])

    def test_an_old_network_snapshot_never_widens_the_accepted_network(self):
        """A grace snapshot written by an older release (which still listed the previous network) must not
        let a Mainnet payment into a Sepolia staging server, nor the reverse."""
        from datetime import datetime, timezone
        self._enable_paywall("0.005")
        stale = {"changed_at": datetime.now(timezone.utc).isoformat(), "changed_keys": ["default_balance_chain_id"],
                 "destinations": [], "chain_ids": [1, 11155111], "monthly_wei": "0", "yearly_wei": "0"}
        platform_db.update_platform_settings({"payment_settings_previous": stale}, "t", _internal=True)
        for server_chain, tx_chain, ref in ((11155111, 1, "c4"), (1, 11155111, "c5")):
            with patch("eth_rpc.expected_chain_id", return_value=server_chain):
                acc, h = self._member()
                r, m = self._pay(h, self._tx_result(acc.address, "0.005", tx_chain=tx_chain), ref, chain_id=tx_chain)
                self.assertEqual(r.status_code, 400, r.text)
                m.assert_not_called()  # refused before any RPC request

    def test_two_quick_changes_still_accept_the_first_address(self):
        self._enable_paywall("0.005")
        platform_db.clear_payment_change_state()
        platform_db.update_platform_settings({"authorized_payment_destination": NEW_DESTINATION}, actor_user_id="t")
        third = "0x6813Eb9362372EEF6200f3b1dbC3f819671cBA69"
        platform_db.update_platform_settings({"authorized_payment_destination": third}, actor_user_id="t")
        acc, h = self._member()
        r, m = self._pay(h, self._tx_result(acc.address, "0.005"), "c6")  # went to the FIRST address
        self.assertTrue(r.json()["success"], r.text)
        allowed = {a.lower() for a in m.call_args.kwargs["allowed_recipients"]}
        self.assertTrue({AUTH_DESTINATION.lower(), NEW_DESTINATION.lower(), third.lower()} <= allowed)

    def test_group_payment_already_on_its_way_is_still_recorded(self):
        """Money sent for a group before groups became free must not vanish: it can still be confirmed."""
        self._enable_paywall("0.005")
        acc, h = self._member()
        uid = self.client.get("/api/platform/membership/status", headers=h).json()["user_id"]
        ref = "0x" + "c7" * 32
        rec, _ = platform_db.create_or_submit_payment_record(
            user_id=uid, transaction_reference=ref, chain_id=1, wallet_address=acc.address,
            purpose="group_entry", target_id="grp_legacy")
        platform_db.set_payment_requirement(rec["payment_id"], Web3.to_wei("0.004", "ether"), "monthly")
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=self._tx_result(acc.address, "0.005")):
            r = self.client.post("/api/platform/payments/verify", headers=h, json={
                "transaction_reference": ref, "chain_id": 1, "purpose": "group_entry", "group_id": "grp_legacy"})
        self.assertTrue(r.json()["success"], r.text)
        self.assertEqual(platform_db.get_payment_by_tx_ref(ref)["status"], "verified")
        # ...but it does not count as membership
        self.assertFalse(platform_db.has_user_paid_platform_entry(uid, fresh=True))

    def test_membership_payment_cannot_be_relabelled_as_a_group_payment(self):
        self._enable_paywall("0.005")
        acc, h = self._member()
        ref_byte = "c9"
        # first submitted as membership, but still waiting on-chain
        pending = dict(self._tx_result(acc.address, "0.005"), status="pending")
        self._pay(h, pending, ref_byte)
        with patch("eth_rpc.verify_onchain_payment_transaction", return_value=self._tx_result(acc.address, "0.005")):
            r = self.client.post("/api/platform/payments/verify", headers=h, json={
                "transaction_reference": "0x" + ref_byte * 32, "chain_id": 1, "purpose": "group_entry"})
        self.assertEqual(r.status_code, 400)
        r2, _ = self._pay(h, self._tx_result(acc.address, "0.005"), ref_byte)  # membership still works
        self.assertTrue(r2.json()["success"], r2.text)

    def test_pasted_hash_after_speed_up_activates_membership(self):
        """MetaMask "Speed up" replaced the payment: the old hash never confirms, the pasted new one does."""
        self._enable_paywall("0.005")
        acc, h = self._member()
        stuck = dict(self._tx_result(acc.address, "0.005"), status="pending", reason="Transaction not found")
        r_old, _ = self._pay(h, stuck, "d1")
        self.assertEqual(r_old.json()["status"], "pending")
        r_new, _ = self._pay(h, self._tx_result(acc.address, "0.005"), "d2", period="auto")
        self.assertTrue(r_new.json()["success"], r_new.text)
        self.assertEqual(r_new.json()["billing_period"], "monthly")
        self.assertTrue(self.client.get("/api/platform/membership/status", headers=h).json()["is_platform_paid"])

    def test_auto_period_gives_a_year_when_a_year_was_paid(self):
        self._enable_paywall("0.005")  # monthly 0.005 ETH, yearly 0.06 ETH
        acc, h = self._member()
        r, _ = self._pay(h, self._tx_result(acc.address, "0.06"), "d3", period="auto")
        self.assertTrue(r.json()["success"], r.text)
        self.assertEqual(r.json()["billing_period"], "yearly")
        self.assertEqual(r.json()["subscription"]["last_period"], "yearly")

    def test_auto_period_still_refuses_an_underpayment(self):
        self._enable_paywall("0.005")
        acc, h = self._member()
        r, _ = self._pay(h, self._tx_result(acc.address, "0.001"), "d4", period="auto")
        self.assertFalse(r.json()["success"])
        self.assertIn("Insufficient", r.json()["reason"])

    def test_admin_sees_who_paid_and_from_which_wallet_and_can_search(self):
        self._enable_paywall("0.005")
        _, _, admin_h, _ = self._make_admin()
        acc, h = self._member()
        r_u = self.client.patch("/api/e2ee/account/username", headers=h, json={"username": "payer_d5"})
        self.assertEqual(r_u.status_code, 200, r_u.text)
        uname = self.client.get("/api/platform/membership/status", headers=h).json()
        self._pay(h, self._tx_result(acc.address, "0.005"), "d5")
        for q in ("payer_d5", "@payer_d5", acc.address.lower()[:12], "0x" + "d5" * 8, acc.address):
            rows = self.client.get("/api/platform/admin/payments", headers=admin_h, params={"q": q}).json()["payments"]
            mine = [r for r in rows if r["transaction_reference"] == "0x" + "d5" * 32]
            self.assertEqual(len(mine), 1, q)
            self.assertEqual(mine[0]["wallet_address"].lower(), acc.address.lower())
            self.assertEqual(mine[0]["user_id"], uname["user_id"])
            self.assertEqual(mine[0]["member_username"], "payer_d5")
        rows = self.client.get("/api/platform/admin/payments", headers=admin_h, params={"q": "nobody_like_this"}).json()
        self.assertEqual(rows["payments"], [])
        # members cannot use it
        self.assertIn(self.client.get("/api/platform/admin/payments", headers=h).status_code, (401, 403))


class TestMainnetConfirmations(unittest.TestCase):
    DEST = AUTH_DESTINATION

    def _verify(self, chain_id, head, mined_in=100):
        sender = Account.create().address
        w3 = MagicMock()
        w3.is_connected.return_value = True
        w3.eth.chain_id = chain_id
        w3.eth.get_transaction_receipt.return_value = {"status": 1, "blockNumber": mined_in}
        w3.eth.get_transaction.return_value = {"from": sender, "to": self.DEST, "value": 10**16}
        w3.eth.block_number = head
        with patch.object(eth_rpc, "_providers", return_value={"primary": w3}), \
             patch.object(eth_rpc, "expected_chain_id", return_value=chain_id):
            return eth_rpc.verify_onchain_payment_transaction(
                "0x" + "ab" * 32, chain_id, expected_sender=sender, expected_recipient=self.DEST,
                allowed_chain_ids=[chain_id])

    def test_mainnet_waits_for_three_confirmations(self):
        r = self._verify(1, head=101)  # 2 confirmations
        self.assertEqual(r["status"], "pending")
        self.assertIn("2/3", r["reason"])
        self.assertEqual(self._verify(1, head=102)["status"], "verified")  # 3 confirmations

    def test_sepolia_needs_only_one(self):
        self.assertEqual(self._verify(11155111, head=100)["status"], "verified")

    def test_confirmations_are_configurable(self):
        with patch.dict(os.environ, {"PAYMENT_MAINNET_CONFIRMATIONS": "1"}):
            self.assertEqual(self._verify(1, head=100)["status"], "verified")


# Run only this file's tests (the fixtures' own tests belong to their own classes).
for _name in [n for n in dir(_Base) if n.startswith("test_")]:
    setattr(TestPaymentSettingsChange, _name, None)

if __name__ == "__main__":
    unittest.main()