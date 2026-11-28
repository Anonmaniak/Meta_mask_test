"""Reliability, DB connection error recovery, and SIWE challenge preservation tests."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi.testclient import TestClient
from web3 import Web3

import chat_db
import e2ee_db
import platform_db
from app import app


class TestReliabilityFixes(unittest.TestCase):
    def setUp(self):
        chat_db._pg_pool = None
        chat_db._use_sqlite_fallback = True
        chat_db._sqlite_conn = None
        e2ee_db._e2ee_tables_initialized = False
        platform_db._platform_tables_initialized = False
        chat_db.init_chat_db()
        platform_db.ensure_platform_tables()
        platform_db.seed_default_settings()
        self.client = TestClient(app)

    def test_bad_signature_does_not_burn_siwe_challenge(self):
        wallet = Account.create()
        other = Account.create()
        addr = Web3.to_checksum_address(wallet.address)

        chal = self.client.post(
            "/api/e2ee/auth/challenge",
            json={"wallet_address": addr, "purpose": "login", "chain_id": 1},
        ).json()

        bad_sig = other.sign_message(encode_defunct(text=chal["message"])).signature.hex()
        bad_res = self.client.post(
            "/api/e2ee/auth/verify",
            json={"challenge_id": chal["challenge_id"], "wallet_address": addr, "signature": bad_sig},
        )
        self.assertEqual(bad_res.status_code, 401)

        # Valid signature with the same unconsumed challenge must still succeed.
        good_sig = wallet.sign_message(encode_defunct(text=chal["message"])).signature.hex()
        ok_res = self.client.post(
            "/api/e2ee/auth/verify",
            json={"challenge_id": chal["challenge_id"], "wallet_address": addr, "signature": good_sig},
        )
        self.assertEqual(ok_res.status_code, 200)
        self.assertTrue(ok_res.json()["success"])

        # Replaying the same challenge afterwards is still rejected.
        replay_res = self.client.post(
            "/api/e2ee/auth/verify",
            json={"challenge_id": chal["challenge_id"], "wallet_address": addr, "signature": good_sig},
        )
        self.assertEqual(replay_res.status_code, 401)

    def test_transient_db_drop_on_verify_returns_503_and_allows_retry(self):
        wallet = Account.create()
        addr = Web3.to_checksum_address(wallet.address)

        chal = self.client.post(
            "/api/e2ee/auth/challenge",
            json={"wallet_address": addr, "purpose": "login", "chain_id": 1},
        ).json()
        sig = wallet.sign_message(encode_defunct(text=chal["message"])).signature.hex()

        class FakeConnErr(Exception):
            pass

        with patch("e2ee_db.get_or_create_user_for_wallet", side_effect=FakeConnErr("SSL EOF")), \
             patch("chat_db.is_connection_error", side_effect=lambda e: isinstance(e, FakeConnErr)):
            res_503 = self.client.post(
                "/api/e2ee/auth/verify",
                json={"challenge_id": chal["challenge_id"], "wallet_address": addr, "signature": sig},
            )
        self.assertEqual(res_503.status_code, 503)
        self.assertEqual(res_503.headers.get("retry-after"), "1")
        self.assertTrue(res_503.json().get("retryable"))

        # Retry immediately after the 503 without re-signing in MetaMask must succeed.
        ok_res = self.client.post(
            "/api/e2ee/auth/verify",
            json={"challenge_id": chal["challenge_id"], "wallet_address": addr, "signature": sig},
        )
        self.assertEqual(ok_res.status_code, 200)
        self.assertTrue(ok_res.json()["success"])

    def test_public_chat_db_drop_surfaces_503_instead_of_500(self):
        wallet = Account.create()
        addr = Web3.to_checksum_address(wallet.address)
        chal = self.client.post(
            "/api/e2ee/auth/challenge",
            json={"wallet_address": addr, "purpose": "login", "chain_id": 1},
        ).json()
        sig = wallet.sign_message(encode_defunct(text=chal["message"])).signature.hex()
        login = self.client.post(
            "/api/e2ee/auth/verify",
            json={"challenge_id": chal["challenge_id"], "wallet_address": addr, "signature": sig},
        ).json()
        headers = {"Authorization": f"Bearer {login['session_token']}"}

        class FakeConnErr(Exception):
            pass

        with patch("platform_db.insert_public_chat_message", side_effect=FakeConnErr("SSL EOF")), \
             patch("chat_db.is_connection_error", side_effect=lambda e: isinstance(e, FakeConnErr)):
            res = self.client.post(
                "/api/platform/public-chat/messages",
                json={"content": "hello world"},
                headers=headers,
            )
        self.assertEqual(res.status_code, 503)
        self.assertEqual(res.headers.get("retry-after"), "1")
        self.assertTrue(res.json().get("retryable"))


if __name__ == "__main__":
    unittest.main()
