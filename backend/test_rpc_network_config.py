"""
Payment network and RPC endpoints: exactly two settings, RPC_URL and RPC_URL_FALLBACK.

- The network comes from the deployment environment: production = Ethereum Mainnet (1), staging
  (ALLOW_TESTNET_PAYMENTS=true) = Sepolia (11155111). Never from /Admin456 or the browser.
- RPC_URL is the primary endpoint for that network. RPC_URL_FALLBACK is a second Mainnet endpoint,
  used only on a Mainnet server when the primary is down. It is never touched for Sepolia.
- Every endpoint must answer eth_chainId with the expected chain before it is used; otherwise the
  check fails closed. URLs (which carry API keys) never appear in errors or logs.

The endpoints are in-memory fakes (no network); the verifier, the routes and the database are real.
"""
import logging
import os
import secrets
import sys
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

os.environ["TESTING"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3
from web3.exceptions import TransactionNotFound

import e2ee_db
import eth_rpc
import platform_db
from test_e2ee_security import generate_signed_test_device
from test_paid_membership_and_groups import TestPaidMembershipAndGroups as _Base, AUTH_DESTINATION

MAINNET, SEPOLIA = 1, 11155111
DEST = AUTH_DESTINATION
SECRET = "SECRET-API-KEY"


# ---------------------------------------------------------------------------------------------------
# Fake JSON-RPC endpoints
# ---------------------------------------------------------------------------------------------------
class _FakeEth:
    def __init__(self, node):
        self._node = node

    @property
    def chain_id(self):
        self._node.calls.append("eth_chainId")
        self._node.maybe_fail("chain")
        return self._node.chain

    def get_transaction_receipt(self, tx_hash):
        self._node.calls.append("receipt")
        self._node.maybe_fail("query")
        if tx_hash in self._node.receipts:
            return self._node.receipts[tx_hash]
        raise TransactionNotFound(f"Transaction with hash {tx_hash} not found")

    def get_transaction(self, tx_hash):
        self._node.calls.append("transaction")
        self._node.maybe_fail("query")
        if tx_hash in self._node.txs:
            return self._node.txs[tx_hash]
        raise TransactionNotFound(f"Transaction with hash {tx_hash} not found")

    @property
    def block_number(self):
        self._node.calls.append("block_number")
        self._node.maybe_fail("query")
        return self._node.head


class FakeNode:
    """One RPC endpoint serving `chain`. `down`: not reachable; `fail`: a set of stages that raise
    ("connect", "chain", "query"), each with the URL (and its API key) in the error text."""

    def __init__(self, name, chain, down=False, fail=(), head=1000):
        self.name, self.chain, self.down, self.fail, self.head = name, chain, down, set(fail), head
        self.provider = SimpleNamespace(endpoint_uri=f"https://{name}.rpc.example/v2/{SECRET}")
        self.eth = _FakeEth(self)
        self.calls = []
        self.receipts, self.txs = {}, {}

    def maybe_fail(self, stage):
        if stage in self.fail:
            raise TimeoutError(f"HTTPSConnectionPool: read timed out ({self.provider.endpoint_uri})")

    def is_connected(self):
        self.calls.append("is_connected")
        self.maybe_fail("connect")
        return not self.down

    def add_payment(self, tx_hash, sender, value_wei, to=DEST, block=990, status=1, signed_chain=None):
        self.receipts[tx_hash] = {"status": status, "blockNumber": block}
        tx = {"from": sender, "to": to, "value": value_wei}
        if signed_chain is not None:
            tx["chainId"] = signed_chain
        self.txs[tx_hash] = tx


def _tx_hash():
    return "0x" + secrets.token_hex(32)


@contextmanager
def server(chain):
    """Runs as a real deployment would: production (Mainnet) or staging (Sepolia, flag on), with RPC_URL
    reporting that chain. (RpcNetworkDetectionTests covers the real eth_chainId detection.)"""
    env = {"ENVIRONMENT": "production"}
    if chain == SEPOLIA:
        env["ALLOW_TESTNET_PAYMENTS"] = "true"
    with patch.dict(os.environ, env), patch.object(eth_rpc, "detected_rpc_chain_id", return_value=chain):
        if chain == MAINNET:
            os.environ.pop("ALLOW_TESTNET_PAYMENTS", None)
        yield


@contextmanager
def endpoints(primary=None, fallback=None):
    """Serves the fake nodes as RPC_URL / RPC_URL_FALLBACK, and records which ones were even built."""
    nodes = {"primary": primary, "fallback": fallback}
    requested = []

    def _providers(names=("primary", "fallback")):
        requested.append(tuple(names))
        return {n: nodes.get(n) for n in names}

    with patch.object(eth_rpc, "_providers", side_effect=_providers):
        yield requested


def _reset_rpc_state():
    eth_rpc.reset_network_detection()
    eth_rpc._endpoint_chain_cache.clear()
    eth_rpc._wrong_network_logged.clear()
    eth_rpc._endpoint_down_until.clear()


# ---------------------------------------------------------------------------------------------------
# 1-9: endpoint selection, fallback and network isolation (eth_rpc)
# ---------------------------------------------------------------------------------------------------
class RpcEndpointSelectionTests(unittest.TestCase):
    def setUp(self):
        _reset_rpc_state()
        self.addCleanup(_reset_rpc_state)
        self.sender = Account.create().address

    def _verify(self, chain_id, tx_hash):
        return eth_rpc.verify_onchain_payment_transaction(
            tx_hash, chain_id, expected_sender=self.sender, expected_recipient=DEST)

    def _assert_no_secret(self, text):
        self.assertNotIn(SECRET, text)
        self.assertNotIn("rpc.example", text)

    # 1
    def test_sepolia_primary_verifies_a_sepolia_transaction(self):
        primary = FakeNode("sepolia", SEPOLIA)
        tx = _tx_hash()
        primary.add_payment(tx, self.sender, 10**16, signed_chain=SEPOLIA)
        with server(SEPOLIA), endpoints(primary) as requested:
            res = self._verify(SEPOLIA, tx)
        self.assertEqual(res["status"], "verified", res)
        self.assertEqual(res["chain_id"], SEPOLIA)
        self.assertEqual(res["network"], "sepolia")
        self.assertEqual(res["verification_source"], "rpc_primary")
        self.assertEqual(requested, [("primary",)])  # the fallback is not even built for Sepolia

    # 2
    def test_mainnet_primary_verifies_a_mainnet_transaction(self):
        primary, fallback = FakeNode("main1", MAINNET), FakeNode("main2", MAINNET)
        tx = _tx_hash()
        primary.add_payment(tx, self.sender, 10**16, block=990, signed_chain=MAINNET)  # head 1000: deep enough
        with server(MAINNET), endpoints(primary, fallback):
            res = self._verify(MAINNET, tx)
        self.assertEqual(res["status"], "verified", res)
        self.assertEqual(res["chain_id"], MAINNET)
        self.assertEqual(res["verification_source"], "rpc_primary")
        self.assertEqual(fallback.calls, [])  # a healthy primary costs no fallback request

    def test_mainnet_confirmations_still_required(self):
        primary = FakeNode("main1", MAINNET, head=1000)
        tx = _tx_hash()
        primary.add_payment(tx, self.sender, 10**16, block=1000)  # 1 confirmation, 3 needed
        with server(MAINNET), endpoints(primary):
            res = self._verify(MAINNET, tx)
        self.assertEqual(res["status"], "pending")
        self.assertIn("1/3", res["reason"])

    # 3
    def test_mainnet_primary_failure_activates_the_mainnet_fallback(self):
        cases = {
            "unreachable": FakeNode("main1", MAINNET, down=True),
            "connection error": FakeNode("main1", MAINNET, fail={"connect"}),
            "chain id unreadable": FakeNode("main1", MAINNET, fail={"chain"}),
            "timeout during the lookup": FakeNode("main1", MAINNET, fail={"query"}),
        }
        for label, primary in cases.items():
            with self.subTest(label):
                _reset_rpc_state()
                fallback = FakeNode("main2", MAINNET)
                tx = _tx_hash()
                primary.add_payment(tx, self.sender, 10**16)
                fallback.add_payment(tx, self.sender, 10**16)
                with server(MAINNET), endpoints(primary, fallback):
                    res = self._verify(MAINNET, tx)
                self.assertEqual(res["status"], "verified", res)
                self.assertEqual(res["verification_source"], "rpc_fallback")
                self.assertIn("eth_chainId", fallback.calls)  # the fallback was verified before use

    def test_a_failed_primary_is_tried_after_the_fallback_for_a_while(self):
        primary, fallback = FakeNode("main1", MAINNET, down=True), FakeNode("main2", MAINNET)
        tx = _tx_hash()
        fallback.add_payment(tx, self.sender, 10**16)
        with server(MAINNET), endpoints(primary, fallback):
            self.assertEqual(self._verify(MAINNET, tx)["verification_source"], "rpc_fallback")
            primary.calls.clear()
            self.assertEqual(self._verify(MAINNET, tx)["verification_source"], "rpc_fallback")
        self.assertEqual(primary.calls, [])  # no 10 s timeout on every payment while it is down

    # 4
    def test_mainnet_fallback_failure_returns_a_controlled_error(self):
        primary = FakeNode("main1", MAINNET, fail={"connect"})
        fallback = FakeNode("main2", MAINNET, fail={"query"})
        with server(MAINNET), endpoints(primary, fallback), \
                self.assertLogs("zyphra.eth_rpc", level="WARNING") as logs:
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError) as cm:
                self._verify(MAINNET, _tx_hash())
        msg = str(cm.exception)
        self.assertIn("RPC_URL not reachable", msg)
        self.assertIn("rpc_fallback query failed", msg)
        self._assert_no_secret(msg)
        self._assert_no_secret("\n".join(logs.output))

    def test_no_fallback_configured_returns_a_controlled_error(self):
        with server(MAINNET), endpoints(FakeNode("main1", MAINNET, down=True), None):
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError) as cm:
                self._verify(MAINNET, _tx_hash())
        self.assertIn("RPC_URL_FALLBACK not configured", str(cm.exception))

    # 5
    def test_sepolia_primary_failure_never_activates_the_mainnet_fallback(self):
        for primary in (FakeNode("sep", SEPOLIA, down=True), FakeNode("sep", SEPOLIA, fail={"query"})):
            with self.subTest(primary.down):
                _reset_rpc_state()
                # Even a fallback that (wrongly) serves Sepolia is never used on a Sepolia server.
                for fallback in (FakeNode("main2", MAINNET), FakeNode("sep2", SEPOLIA)):
                    with server(SEPOLIA), endpoints(primary, fallback) as requested:
                        with self.assertRaises(eth_rpc.EthereumRpcUnavailableError) as cm:
                            self._verify(SEPOLIA, _tx_hash())
                        if primary.down:
                            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError):
                                eth_rpc.get_w3_with_source()
                    self.assertEqual(fallback.calls, [])
                    self.assertTrue(all(names == ("primary",) for names in requested), requested)
                    self.assertNotIn("FALLBACK", str(cm.exception))
                    self._assert_no_secret(str(cm.exception))

    # 6
    def test_wrong_chain_primary_endpoint_is_rejected(self):
        # Mainnet server whose RPC_URL is (wrongly) a Sepolia endpoint: never used; the fallback is.
        primary, fallback = FakeNode("sep", SEPOLIA), FakeNode("main2", MAINNET)
        tx = _tx_hash()
        primary.add_payment(tx, self.sender, 10**16)  # a "payment" that only exists on Sepolia
        with server(MAINNET), endpoints(primary, fallback), \
                self.assertLogs("zyphra.eth_rpc", level="ERROR") as logs:
            res = self._verify(MAINNET, tx)
        self.assertEqual(res["status"], "pending")  # not found on the real Mainnet endpoint
        self.assertEqual(res["verification_source"], "rpc_fallback")
        self.assertNotIn("receipt", primary.calls)  # nothing was ever looked up on the wrong chain
        self.assertIn("RPC_URL", "\n".join(logs.output))
        self._assert_no_secret("\n".join(logs.output))

        # ... and with no fallback it fails closed.
        _reset_rpc_state()
        with server(MAINNET), endpoints(primary, None):
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError) as cm:
                self._verify(MAINNET, tx)
        self.assertIn("serves chain 11155111, not 1", str(cm.exception))

        # Sepolia server whose RPC_URL is a Mainnet endpoint: fails closed.
        _reset_rpc_state()
        main = FakeNode("main1", MAINNET)
        with server(SEPOLIA), endpoints(main, None):
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError) as cm:
                self._verify(SEPOLIA, tx)
        self.assertIn("serves chain 1, not 11155111", str(cm.exception))
        self.assertNotIn("receipt", main.calls)

    # 7
    def test_wrong_chain_fallback_endpoint_is_rejected(self):
        primary, fallback = FakeNode("main1", MAINNET, down=True), FakeNode("sep", SEPOLIA)
        tx = _tx_hash()
        fallback.add_payment(tx, self.sender, 10**16)
        with server(MAINNET), endpoints(primary, fallback), self.assertLogs("zyphra.eth_rpc", level="ERROR"):
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError) as cm:
                self._verify(MAINNET, tx)
        self.assertIn("RPC_URL_FALLBACK serves chain 11155111, not 1", str(cm.exception))
        self.assertNotIn("receipt", fallback.calls)

    # 8
    def test_mainnet_server_rejects_sepolia_transactions(self):
        primary = FakeNode("main1", MAINNET)
        with server(MAINNET), endpoints(primary):
            res = self._verify(SEPOLIA, _tx_hash())  # the browser claims Sepolia
            self.assertEqual(res["status"], "failed")
            self.assertIn("not this server's payment network", res["reason"])
            # Even if a caller widens allowed_chain_ids, the environment decides.
            res = eth_rpc.verify_onchain_payment_transaction(
                _tx_hash(), SEPOLIA, expected_sender=self.sender, expected_recipient=DEST,
                allowed_chain_ids=[MAINNET, SEPOLIA])
            self.assertEqual(res["status"], "failed")
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError):
                eth_rpc.get_w3_with_source(SEPOLIA)
            self.assertEqual(primary.calls, [])  # refused before any RPC request

            # A transaction signed for Sepolia (EIP-155) is refused even if an endpoint returned it.
            tx = _tx_hash()
            primary.add_payment(tx, self.sender, 10**16, signed_chain=SEPOLIA)
            res = self._verify(MAINNET, tx)
        self.assertEqual(res["status"], "failed")
        self.assertIn("signed for chain 11155111", res["reason"])

    # 9
    def test_sepolia_server_rejects_mainnet_transactions(self):
        primary = FakeNode("sep", SEPOLIA)
        with server(SEPOLIA), endpoints(primary, FakeNode("main2", MAINNET)):
            res = self._verify(MAINNET, _tx_hash())
            self.assertEqual(res["status"], "failed")
            self.assertIn("not this server's payment network", res["reason"])
            with self.assertRaises(eth_rpc.EthereumRpcUnavailableError):
                eth_rpc.get_w3_with_source(MAINNET)
            self.assertEqual(primary.calls, [])
            tx = _tx_hash()
            primary.add_payment(tx, self.sender, 10**16, signed_chain=MAINNET)
            res = self._verify(SEPOLIA, tx)
        self.assertEqual(res["status"], "failed")
        self.assertIn("signed for chain 1,", res["reason"])

    def test_other_checks_are_unchanged(self):
        """Sender, treasury destination and on-chain success are still enforced on the new endpoints."""
        node = FakeNode("main1", MAINNET)
        wrong_sender, wrong_dest, reverted = _tx_hash(), _tx_hash(), _tx_hash()
        node.add_payment(wrong_sender, Account.create().address, 10**16)
        node.add_payment(wrong_dest, self.sender, 10**16, to=Account.create().address)
        node.add_payment(reverted, self.sender, 10**16, status=0)
        with server(MAINNET), endpoints(node):
            self.assertIn("Sender mismatch", self._verify(MAINNET, wrong_sender)["reason"])
            self.assertIn("Recipient mismatch", self._verify(MAINNET, wrong_dest)["reason"])
            self.assertIn("reverted", self._verify(MAINNET, reverted)["reason"])
            with self.assertRaises(ValueError):  # no treasury address: fail closed
                eth_rpc.verify_onchain_payment_transaction(_tx_hash(), MAINNET, expected_recipient=None)


class RpcConfigurationTests(unittest.TestCase):
    def setUp(self):
        _reset_rpc_state()
        self.addCleanup(_reset_rpc_state)

    def test_only_rpc_url_and_rpc_url_fallback_are_read(self):
        env = {"RPC_URL": f"https://primary.rpc.example/{SECRET}", "RPC_URL_FALLBACK": "https://fallback.rpc.example/x",
               "RPC_URL_MAINNET": "https://old-mainnet.example", "RPC_URL_SEPOLIA": "https://old-sepolia.example",
               "RPC_URL_MAINNET_FALLBACK": "https://old-fallback.example"}
        with patch.dict(os.environ, env), patch.object(eth_rpc, "is_test_environment", return_value=False):
            provs = eth_rpc._providers()  # builds clients only, no request is sent
            self.assertEqual(set(provs), {"primary", "fallback"})
            self.assertEqual(provs["primary"].provider.endpoint_uri, env["RPC_URL"])
            self.assertEqual(provs["fallback"].provider.endpoint_uri, env["RPC_URL_FALLBACK"])
            with patch.dict(os.environ, {"RPC_URL": "", "RPC_URL_FALLBACK": ""}):
                self.assertEqual(eth_rpc._providers(), {"primary": None, "fallback": None})  # old names ignored

    def test_health_reports_the_network_without_urls(self):
        with server(MAINNET), endpoints(FakeNode("main1", MAINNET, down=True), FakeNode("main2", MAINNET)), \
                patch.object(eth_rpc, "is_test_environment", return_value=False):
            health = eth_rpc.get_rpc_health_status()
        self.assertEqual((health["network"], health["chain_id"]), ("mainnet", 1))
        self.assertFalse(health["primary"]["connected"])
        self.assertTrue(health["fallback"]["connected"])
        self.assertTrue(health["connected"])  # payments can still be verified (fallback)
        self._assert_no_url(health)

    def test_sepolia_health_never_probes_the_fallback(self):
        fallback = FakeNode("main2", MAINNET)
        with server(SEPOLIA), endpoints(FakeNode("sep", SEPOLIA), fallback), \
                patch.dict(os.environ, {"RPC_URL_FALLBACK": "https://main2.rpc.example/x"}), \
                patch.object(eth_rpc, "is_test_environment", return_value=False):
            health = eth_rpc.get_rpc_health_status()
        self.assertEqual((health["network"], health["chain_id"]), ("sepolia", SEPOLIA))
        self.assertTrue(health["connected"])
        self.assertFalse(health["fallback"]["enabled"])
        self.assertEqual(fallback.calls, [])
        self._assert_no_url(health)

    def _assert_no_url(self, value):
        self.assertNotIn("rpc.example", repr(value))
        self.assertNotIn(SECRET, repr(value))


# ---------------------------------------------------------------------------------------------------
# 10-12 and the payment route end to end (real app, real verifier, fake endpoint)
# ---------------------------------------------------------------------------------------------------
class _Fixtures(unittest.TestCase):
    __test__ = False


for _name in ("setUpClass", "tearDownClass", "setUp", "_siwe_login", "_set_price", "_make_admin"):
    setattr(_Fixtures, _name, _Base.__dict__[_name])
del _Base


class PaymentNetworkApiTests(_Fixtures):
    __test__ = True

    def setUp(self):
        super().setUp()  # payment destination set; the fixtures run as a Mainnet server
        _reset_rpc_state()
        self.addCleanup(_reset_rpc_state)
        self.addCleanup(lambda: platform_db.update_platform_settings({platform_db.MEMBERSHIP_PRICE_KEY: "0"}, "t"))

    def _as_server(self, chain):
        p = patch("eth_rpc.expected_chain_id", return_value=chain)
        p.start()
        self.addCleanup(p.stop)
        platform_db.auth_cache.invalidate_all()

    def _member(self, account=None, chain_id=None):
        acc = account or Account.create()
        body = {"wallet_address": acc.address}
        if chain_id is not None:
            body["chain_id"] = chain_id  # the network MetaMask is on when signing in
        c = self.client.post("/api/e2ee/auth/challenge", json=body)
        self.assertEqual(c.status_code, 200, c.text)
        signed = acc.sign_message(encode_defunct(text=c.json()["message"]))
        v = self.client.post("/api/e2ee/auth/verify", json={
            "challenge_id": c.json()["challenge_id"], "wallet_address": acc.address,
            "signature": signed.signature.hex()})
        self.assertEqual(v.status_code, 200, v.text)
        self.client.cookies.clear()
        d = v.json()
        return acc, d["user"]["user_id"], {"Authorization": f"Bearer {d['session_token']}"}

    def _pay(self, headers, tx_hash, chain_id):
        return self.client.post("/api/platform/payments/verify", headers=headers, json={
            "transaction_reference": tx_hash, "chain_id": chain_id, "purpose": "platform_entry",
            "billing_period": "monthly"})

    # 10
    def test_admin_cannot_change_the_active_payment_network(self):
        self._as_server(SEPOLIA)
        _, _, admin_h, _ = self._make_admin()
        self.client.cookies.clear()
        before = self.client.get("/api/platform/admin/settings", headers=admin_h).json()["settings"]
        self.assertNotIn("default_balance_chain_id", before)
        self.assertNotIn("allowed_payment_chain_ids", before)

        for body in ({"default_balance_chain_id": MAINNET},
                     {"default_balance_chain_id": SEPOLIA, "username_cooldown_hours": 7},
                     {"allowed_payment_chain_ids": [MAINNET]}):
            r = self.client.put("/api/platform/admin/settings", headers=admin_h, json=body)
            self.assertEqual(r.status_code, 422, r.text)
            self.assertIn("server environment", r.text)
        self.assertEqual(platform_db.get_allowed_payment_chain_ids(), [SEPOLIA])
        self.assertEqual(self.client.get("/api/platform/pricing").json()["allowed_payment_chain_ids"], [SEPOLIA])
        self.assertNotEqual(platform_db.get_platform_settings()["username_cooldown_hours"], 7)  # nothing applied

        # Every other setting still saves.
        r = self.client.put("/api/platform/admin/settings", headers=admin_h, json={"username_cooldown_hours": 7})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["settings"]["username_cooldown_hours"], 7)
        self.assertNotIn("default_balance_chain_id", r.json()["settings"])
        platform_db.update_platform_settings({"username_cooldown_hours": before.get("username_cooldown_hours", 24)}, "t")

    # 11
    def test_idempotency_and_replay_protection_with_the_real_verifier(self):
        self._as_server(SEPOLIA)
        self._set_price("0.002")
        acc, uid, h = self._member()
        node = FakeNode("sep", SEPOLIA)
        tx = _tx_hash()
        node.add_payment(tx, acc.address, Web3.to_wei("0.002", "ether"), signed_chain=SEPOLIA)
        with endpoints(node):
            r1 = self._pay(h, tx, SEPOLIA)
            self.assertEqual(r1.status_code, 200, r1.text)
            self.assertEqual(r1.json()["status"], "verified")
            paid_until = platform_db.get_subscription(uid, "platform", "platform", chain_id=SEPOLIA)["paid_until"]
            calls = len(node.calls)

            r2 = self._pay(h, tx, SEPOLIA)  # same member again: idempotent, no second credit, no RPC
            self.assertTrue(r2.json().get("already_verified"), r2.text)
            self.assertEqual(platform_db.get_subscription(uid, "platform", "platform", chain_id=SEPOLIA)["paid_until"],
                             paid_until)
            self.assertEqual(len(node.calls), calls)

            _, uid2, h2 = self._member()
            r3 = self._pay(h2, tx, SEPOLIA)  # someone else replays the hash
            self.assertEqual(r3.status_code, 409, r3.text)
            self.assertFalse(platform_db.has_user_paid_platform_entry(uid2, fresh=True))

            _, uid3, h3 = self._member()
            r4 = self._pay(h3, _tx_hash(), MAINNET)  # Mainnet claimed on a Sepolia server
            self.assertEqual(r4.status_code, 400, r4.text)
            self.assertFalse(platform_db.has_user_paid_platform_entry(uid3, fresh=True))
        self.assertIsNone(platform_db.get_subscription(uid, "platform", "platform", chain_id=MAINNET))

    def test_rpc_outage_is_a_controlled_retryable_error_without_urls(self):
        self._as_server(MAINNET)
        self._set_price("0.002")
        acc, uid, h = self._member()
        with endpoints(FakeNode("main1", MAINNET, fail={"connect"}), FakeNode("main2", MAINNET, down=True)):
            r = self._pay(h, _tx_hash(), MAINNET)
        self.assertEqual(r.status_code, 503, r.text)
        self.assertNotIn("rpc.example", r.text)
        self.assertNotIn(SECRET, r.text)
        self.assertFalse(platform_db.has_user_paid_platform_entry(uid, fresh=True))

    # 12
    def test_wallet_identity_is_unchanged_across_network_changes(self):
        acc = Account.create()
        self._as_server(SEPOLIA)
        _, uid_sep, h = self._member(acc, chain_id=SEPOLIA)
        dev = "dev_" + secrets.token_hex(6)
        bundle, _ = generate_signed_test_device(uid_sep, dev)
        self.assertEqual(self.client.post("/api/e2ee/devices/register", json=bundle, headers=h).status_code, 200)

        self._as_server(MAINNET)  # the same database behind a Mainnet deployment
        _, uid_main, h_main = self._member(acc, chain_id=MAINNET)
        _, uid_other_chain, _ = self._member(acc, chain_id=SEPOLIA)  # MetaMask still on Sepolia
        self.assertEqual(uid_main, uid_sep)
        self.assertEqual(uid_other_chain, uid_sep)
        me = self.client.get("/api/e2ee/me", headers=h_main).json()
        self.assertEqual(me["user"]["user_id"], uid_sep)
        self.assertEqual(me["user"]["primary_wallet"].lower(), acc.address.lower())
        self.assertIn(dev, [d["device_id"] for d in me["devices"]])
        _, created = e2ee_db.get_or_create_user_for_wallet(acc.address)
        self.assertFalse(created)  # no new account for a network change

class RpcNetworkDetectionTests(unittest.TestCase):
    """The network is what RPC_URL answers to eth_chainId (no patching of the decision itself)."""

    def setUp(self):
        _reset_rpc_state()
        self.addCleanup(_reset_rpc_state)

    def _prod(self, flag):
        env = {"RENDER": "true"}
        if flag:
            env["ALLOW_TESTNET_PAYMENTS"] = "true"
        p = patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        if not flag:
            os.environ.pop("ALLOW_TESTNET_PAYMENTS", None)

    def test_mainnet_rpc_with_testnet_flag_is_mainnet(self):
        self._prod(flag=True)
        with endpoints(primary=FakeNode("mainnet", MAINNET)):
            self.assertEqual(eth_rpc.detected_rpc_chain_id(wait=True), MAINNET)
            self.assertEqual(eth_rpc.expected_chain_id(), MAINNET)
            self.assertTrue(any("IGNORED" in w for w in eth_rpc.payment_network_problems()))

    def test_sepolia_rpc_with_flag_is_sepolia(self):
        self._prod(flag=True)
        with endpoints(primary=FakeNode("sepolia", SEPOLIA)):
            self.assertEqual(eth_rpc.detected_rpc_chain_id(wait=True), SEPOLIA)
            self.assertEqual(eth_rpc.expected_chain_id(), SEPOLIA)

    def test_sepolia_rpc_without_flag_on_production_is_refused(self):
        self._prod(flag=False)
        primary = FakeNode("sepolia", SEPOLIA)
        sender = Account.create().address
        tx = _tx_hash()
        primary.add_payment(tx, sender, 10**16, signed_chain=SEPOLIA)
        with endpoints(primary=primary, fallback=FakeNode("mainnet-fb", MAINNET)):
            eth_rpc.detected_rpc_chain_id(wait=True)
            self.assertEqual(eth_rpc.expected_chain_id(), MAINNET)
            res = eth_rpc.verify_onchain_payment_transaction(tx, SEPOLIA, expected_sender=sender,
                                                             expected_recipient=DEST)
            self.assertFalse(res["verified"])
            self.assertEqual(res["status"], "failed")
            # Even asked as Mainnet, the Sepolia endpoint is never used and the tx is not on Mainnet.
            res = eth_rpc.verify_onchain_payment_transaction(tx, MAINNET, expected_sender=sender,
                                                             expected_recipient=DEST)
            self.assertFalse(res["verified"])

    def test_unreachable_rpc_fails_closed_to_mainnet_and_never_blocks(self):
        self._prod(flag=True)
        with endpoints(primary=FakeNode("sepolia", SEPOLIA, fail=("chain",))):
            self.assertIsNone(eth_rpc.detected_rpc_chain_id(wait=True))
            self.assertEqual(eth_rpc.expected_chain_id(), MAINNET)

    def test_request_path_probes_in_the_background(self):
        self._prod(flag=True)
        with endpoints(primary=FakeNode("sepolia", SEPOLIA)):
            first = eth_rpc.detected_rpc_chain_id()  # non-blocking: unknown on the very first call
            self.assertIn(first, (None, SEPOLIA))
            for _ in range(200):
                if eth_rpc.detected_rpc_chain_id() == SEPOLIA:
                    break
                import time as _t
                _t.sleep(0.01)
            self.assertEqual(eth_rpc.expected_chain_id(), SEPOLIA)

    def test_changing_rpc_url_forgets_the_old_chain(self):
        self._prod(flag=True)
        with patch.dict(os.environ, {"RPC_URL": "https://a.example/K"}), \
                endpoints(primary=FakeNode("sepolia", SEPOLIA)):
            self.assertEqual(eth_rpc.detected_rpc_chain_id(wait=True), SEPOLIA)
        with patch.dict(os.environ, {"RPC_URL": "https://b.example/K"}), \
                endpoints(primary=FakeNode("mainnet", MAINNET)):
            self.assertEqual(eth_rpc.detected_rpc_chain_id(wait=True), MAINNET)
            self.assertEqual(eth_rpc.expected_chain_id(), MAINNET)


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    unittest.main()
