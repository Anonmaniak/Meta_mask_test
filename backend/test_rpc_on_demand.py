"""
The Ethereum RPC (Alchemy) is used only when a real money / eligibility question needs it:

- payments are verified on-chain (covered by test_verified_payments.py);
- a group's minimum-ETH-balance rule reads the balance fresh from the RPC when the saved one is too
  low and old, at most once per member per refresh window, and never while sending messages;
- health checks (polled by every open tab and the keep-alive pings) never call the RPC.
"""
import base64
import os
import secrets
import sys
import unittest
from unittest.mock import patch

os.environ["TESTING"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from eth_account import Account
from web3 import Web3

import e2ee_db
import e2ee_routes
import eth_rpc
import platform_db
from test_paid_membership_and_groups import TestPaidMembershipAndGroups as _Base
from test_e2ee_security import generate_signed_test_device

ONE_ETH = Web3.to_wei(1, "ether")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class _Fixtures(unittest.TestCase):
    __test__ = False


for _name in ("setUpClass", "tearDownClass", "setUp", "_enable_paywall", "_tx_result", "_siwe_login",
              "_make_admin", "_create_group"):
    setattr(_Fixtures, _name, _Base.__dict__[_name])
del _Base


class TestRpcOnDemand(_Fixtures):
    __test__ = True

    def setUp(self):
        super().setUp()
        e2ee_routes._rate_buckets.clear()
        platform_db.auth_cache.invalidate_all()

    def _member(self):
        data = self._siwe_login(Account.create())
        self.client.cookies.clear()
        uid = data["user"]["user_id"]
        h = {"Authorization": f"Bearer {data['session_token']}"}
        dev = f"dev_m_{secrets.token_hex(5)}"
        bundle, _ = generate_signed_test_device(uid, dev)
        self.assertEqual(self.client.post("/api/e2ee/devices/register", json=bundle, headers=h).status_code, 200)
        return {"uid": uid, "h": h, "dev": dev}

    def _group_with_old_balance_rule(self):
        """A group created by an older app that still sends a minimum balance (ignored now)."""
        _, _, admin_h, admin_dev = self._make_admin()
        self.client.cookies.clear()
        r = self._create_group(admin_h, admin_dev, visibility="public", min_eth_balance_wei=str(ONE_ETH))
        self.assertEqual(r.status_code, 200, r.text)
        return {"h": admin_h, "dev": admin_dev}, r.json()["group"]["group_id"]

    def _no_rpc(self, why):
        # _providers is where every RPC path (payment verification, get_w3, health probes) starts.
        return patch("eth_rpc._providers", side_effect=AssertionError(why))

    def test_joining_a_group_never_reads_a_wallet_balance(self):
        _, gid = self._group_with_old_balance_rule()
        m = self._member()  # zero balance, never verified
        with self._no_rpc("RPC called on join"):
            r = self.client.post(f"/api/platform/groups/{gid}/join-request", headers=m["h"])
        self.assertEqual(r.status_code, 200, r.text)

    def test_sending_group_messages_never_calls_the_rpc(self):
        admin, gid = self._group_with_old_balance_rule()
        m = self._member()
        with self._no_rpc("RPC called on join"):
            self.assertEqual(self.client.post(f"/api/platform/groups/{gid}/join-request", headers=m["h"]).status_code, 200)
        epoch = e2ee_db.get_mls_group(gid)["current_epoch"]
        r = self.client.post(f"/api/e2ee/groups/{gid}/commits", headers=admin["h"], json={
            "committer_device_id": admin["dev"], "expected_epoch": epoch, "commit_type": "add",
            "mls_commit_b64": _b64(secrets.token_bytes(96)),
            "added_members": [{"user_id": m["uid"], "device_id": m["dev"], "role": "member"}],
            "welcomes": [{"target_user_id": m["uid"], "target_device_id": m["dev"],
                          "mls_welcome_b64": _b64(secrets.token_bytes(120))}]})
        self.assertEqual(r.status_code, 200, r.text)
        with self._no_rpc("RPC called while sending"):
            for _ in range(5):
                epoch = e2ee_db.get_mls_group(gid)["current_epoch"]
                s = self.client.post(f"/api/e2ee/groups/{gid}/messages", headers=m["h"], json={
                    "message_id": "msg_" + secrets.token_hex(8), "epoch": epoch, "sender_device_id": m["dev"],
                    "mls_ciphertext_b64": _b64(secrets.token_bytes(40))})
                self.assertEqual(s.status_code, 200, s.text)

    def test_login_does_not_call_the_rpc(self):
        with self._no_rpc("RPC at login"):
            self._member()


class TestHealthNeverProbes(unittest.TestCase):
    def test_health_peek_makes_no_network_call(self):
        eth_rpc._rpc_health_cache.update({"at": 0.0, "value": None})
        with patch("eth_rpc.is_test_environment", return_value=False), \
             patch("eth_rpc.get_rpc_health_status", side_effect=AssertionError("probe from /api/health")):
            got = eth_rpc.peek_rpc_health_status()
            self.assertTrue(got.get("checking"))
            known = {"network": "mainnet", "chain_id": 1, "connected": True}
            eth_rpc._rpc_health_cache.update({"at": 0.0, "value": known})  # stale on purpose
            self.assertIs(eth_rpc.peek_rpc_health_status(), known)  # reported, not refreshed
        eth_rpc._rpc_health_cache.update({"at": 0.0, "value": None})


if __name__ == "__main__":
    unittest.main()
