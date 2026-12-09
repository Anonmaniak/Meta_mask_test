"""
Chat history on every device: the wrapped history key (one key per member, wrapped per wallet) and
the member's own encrypted message copies (store, fetch, ownership, delete-for-everyone, disappearing).
"""
import base64
import os
import secrets
import sys
import unittest
from datetime import timedelta

os.environ["TESTING"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from eth_account import Account

import chat_features_db
import e2ee_db
import e2ee_routes
import history_backup_db
import platform_db
from test_paid_membership_and_groups import TestPaidMembershipAndGroups as _Base
from test_chat_features import TestChatFeatures as _Feat
from test_e2ee_security import generate_signed_test_device


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class _Fixtures(unittest.TestCase):
    __test__ = False


for _name in ("setUpClass", "tearDownClass", "setUp", "_enable_paywall", "_tx_result", "_siwe_login",
              "_make_admin", "_create_group"):
    setattr(_Fixtures, _name, _Base.__dict__[_name])
for _name in ("_group", "_gsend", "_dsend", "_sql"):
    setattr(_Fixtures, _name, _Feat.__dict__[_name])
del _Base, _Feat


def _key_body(wallet, key_id="hk_" + "a" * 24):
    return {"wallet_address": wallet, "key_id": key_id, "iv_b64": _b64(secrets.token_bytes(12)),
            "wrapped_key_b64": _b64(secrets.token_bytes(48))}


def _item(mid):
    return {"message_id": mid, "iv_b64": _b64(secrets.token_bytes(12)), "ciphertext_b64": _b64(secrets.token_bytes(64))}


class TestHistoryBackup(_Fixtures):
    __test__ = True

    def setUp(self):
        super().setUp()
        e2ee_routes._rate_buckets.clear()
        platform_db.auth_cache.invalidate_all()

    def _member(self, admin=False):
        if admin:
            acct_admin = None
            _, data, h, dev = self._make_admin()
            self.client.cookies.clear()
            wallet = data["user"]["wallets"][0]["wallet_address"] if data["user"].get("wallets") else None
            return {"uid": data["user"]["user_id"], "h": h, "dev": dev, "wallet": wallet or acct_admin}
        acct = Account.create()
        data = self._siwe_login(acct)
        self.client.cookies.clear()
        uid, h = data["user"]["user_id"], {"Authorization": f"Bearer {data['session_token']}"}
        dev = f"dev_m_{secrets.token_hex(5)}"
        bundle, _ = generate_signed_test_device(uid, dev)
        self.assertEqual(self.client.post("/api/e2ee/devices/register", json=bundle, headers=h).status_code, 200)
        return {"uid": uid, "h": h, "dev": dev, "wallet": acct.address}

    def _reg(self, m, kid):
        r = self.client.put("/api/e2ee/history/key", json=_key_body(m["wallet"], kid), headers=m["h"])
        self.assertEqual(r.status_code, 200, r.text)

    # ------------------------------------------------------------------ key
    def test_history_key_is_per_wallet_and_one_key_per_member(self):
        a, b = self._member(), self._member()
        r = self.client.get(f"/api/e2ee/history/key?wallet_address={a['wallet']}", headers=a["h"])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json(), {"key": None, "existing_key_id": None})

        body = _key_body(a["wallet"])
        self.assertEqual(self.client.put("/api/e2ee/history/key", json=body, headers=a["h"]).status_code, 200)
        got = self.client.get(f"/api/e2ee/history/key?wallet_address={a['wallet'].lower()}", headers=a["h"]).json()
        self.assertEqual(got["key"]["wrapped_key_b64"], body["wrapped_key_b64"])
        self.assertEqual(got["existing_key_id"], body["key_id"])

        # a second, different key for the same member is refused (409 names the existing one)
        r = self.client.put("/api/e2ee/history/key", json=_key_body(a["wallet"], "hk_" + "b" * 24), headers=a["h"])
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["detail"]["existing_key_id"], body["key_id"])

        # someone else's wallet: refused both ways
        self.assertEqual(self.client.get(f"/api/e2ee/history/key?wallet_address={b['wallet']}", headers=a["h"]).status_code, 403)
        self.assertEqual(self.client.put("/api/e2ee/history/key", json=_key_body(b["wallet"]), headers=a["h"]).status_code, 403)
        # b is unaffected by a's key
        self.assertIsNone(self.client.get(f"/api/e2ee/history/key?wallet_address={b['wallet']}", headers=b["h"]).json()["existing_key_id"])

    # ------------------------------------------------------------------ backups
    def test_dm_backups_are_private_to_each_member(self):
        a, b, c = self._member(), self._member(), self._member()
        mid = self._dsend(a, b).json()["message_id"]
        kid = "hk_" + "c" * 24
        for m in (a, b, c):
            self._reg(m, kid)

        r = self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid), _item("dm_not_a_real_one")]}, headers=a["h"])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json(), {"stored": [mid], "rejected": ["dm_not_a_real_one"]})
        # b may keep its own copy of the same message; c (not in the chat) may not
        self.assertEqual(self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid)]}, headers=b["h"]).json()["stored"], [mid])
        self.assertEqual(self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid)]}, headers=c["h"]).json()["rejected"], [mid])

        got_a = self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=a["h"]).json()["items"]
        got_b = self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=b["h"]).json()["items"]
        self.assertEqual(len(got_a), 1)
        self.assertNotEqual(got_a[0]["ciphertext_b64"], got_b[0]["ciphertext_b64"])  # each member's own copy
        self.assertEqual(self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=c["h"]).json()["items"], [])
        ids_only = self.client.post("/api/e2ee/history/get", json={"message_ids": [mid], "ids_only": True}, headers=a["h"]).json()["items"]
        self.assertEqual(ids_only, [{"message_id": mid}])

        # first copy wins (a re-upload does not overwrite)
        first = got_a[0]["ciphertext_b64"]
        self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid)]}, headers=a["h"])
        again = self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=a["h"]).json()["items"][0]
        self.assertEqual(again["ciphertext_b64"], first)

    def test_delete_for_everyone_removes_every_backup(self):
        a, b = self._member(), self._member()
        mid = self._dsend(a, b).json()["message_id"]
        kid = "hk_" + "d" * 24
        for m in (a, b):
            self._reg(m, kid)
            self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid)]}, headers=m["h"])
        self.assertEqual(self.client.post(f"/api/e2ee/dm/messages/{mid}/delete", headers=a["h"]).status_code, 200)
        for m in (a, b):
            self.assertEqual(self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=m["h"]).json()["items"], [])
        # and a deleted message can no longer be backed up
        self.assertEqual(self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid)]}, headers=b["h"]).json()["rejected"], [mid])

    def test_group_backups_members_only_and_group_delete(self):
        admin, m, outsider = self._member(), self._member(), self._member()
        gid = self._group(admin, m)
        mid = self._gsend(gid, admin).json()["message"]["message_id"]
        kid = "hk_" + "e" * 24
        for x in (m, outsider):
            self._reg(x, kid)
        self.assertEqual(self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid)]}, headers=m["h"]).json()["stored"], [mid])
        self.assertEqual(self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid)]}, headers=outsider["h"]).json()["rejected"], [mid])
        self.assertEqual(self.client.post(f"/api/e2ee/groups/{gid}/messages/{mid}/delete", headers=admin["h"]).status_code, 200)
        self.assertEqual(self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=m["h"]).json()["items"], [])

    def test_disappearing_messages_lose_their_backups(self):
        a, b = self._member(), self._member()
        mid = self._dsend(a, b).json()["message_id"]
        soon = (e2ee_db.now_utc() + timedelta(minutes=5)).isoformat()
        self._sql("UPDATE chat_dm_messages SET expires_at = ? WHERE message_id = ?", (soon, mid))
        kid = "hk_" + "f" * 24
        self._reg(a, kid)
        self.client.post("/api/e2ee/history/put", json={"key_id": kid, "items": [_item(mid)]}, headers=a["h"])
        self.assertEqual(len(self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=a["h"]).json()["items"]), 1)

        past = (e2ee_db.now_utc() - timedelta(minutes=1)).isoformat()
        self._sql("UPDATE chat_history_backup SET expires_at = ? WHERE message_id = ?", (past, mid))
        # hidden at once, removed by the purge
        self.assertEqual(self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=a["h"]).json()["items"], [])
        chat_features_db._last_purge = 0.0
        chat_features_db.purge_expired_if_due(min_interval_sec=0)
        with platform_db.chat_db._sqlite_lock:
            left = platform_db.chat_db._sqlite_conn.execute(
                "SELECT COUNT(*) FROM chat_history_backup WHERE message_id = ?", (mid,)).fetchone()[0]
        self.assertEqual(left, 0)

    def test_backups_must_use_the_registered_key_and_old_key_copies_are_replaced(self):
        a, b = self._member(), self._member()
        mid = self._dsend(a, b).json()["message_id"]
        good, stale = "hk_" + "g" * 24, "hk_" + "s" * 24
        # no key registered yet -> refused
        r = self.client.post("/api/e2ee/history/put", json={"key_id": good, "items": [_item(mid)]}, headers=a["h"])
        self.assertEqual(r.status_code, 409)
        self.assertIsNone(r.json()["detail"]["current_key_id"])
        self._reg(a, good)
        # a stale / unknown key -> refused, and says which key is current
        r = self.client.post("/api/e2ee/history/put", json={"key_id": stale, "items": [_item(mid)]}, headers=a["h"])
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["detail"]["current_key_id"], good)
        self.assertEqual(self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=a["h"]).json()["items"], [])

        # a copy left behind with an old key (e.g. from before a key reset) is replaced by a good one
        self._sql(
            "INSERT INTO chat_history_backup (user_id, message_id, key_id, iv_b64, ciphertext_b64, expires_at, created_bucket) "
            "VALUES (?, ?, ?, 'AAAAAAAAAAAAAAAA', 'b2xkb2xkb2xkb2xkb2xkb2xk', NULL, 'x')",
            (a["uid"], mid, stale),
        )
        item = _item(mid)
        self.assertEqual(self.client.post("/api/e2ee/history/put", json={"key_id": good, "items": [item]}, headers=a["h"]).json()["stored"], [mid])
        row = self.client.post("/api/e2ee/history/get", json={"message_ids": [mid]}, headers=a["h"]).json()["items"][0]
        self.assertEqual((row["key_id"], row["ciphertext_b64"]), (good, item["ciphertext_b64"]))

    def test_payload_shape_is_strict(self):
        a, b = self._member(), self._member()
        mid = self._dsend(a, b).json()["message_id"]
        bad = [
            {"key_id": "nope", "items": [_item(mid)]},
            {"key_id": "hk_" + "a" * 24, "items": []},
            {"key_id": "hk_" + "a" * 24, "items": [{**_item(mid), "text": "plain"}]},
            {"key_id": "hk_" + "a" * 24, "items": [_item(mid)] * 101},
        ]
        for body in bad:
            self.assertEqual(self.client.post("/api/e2ee/history/put", json=body, headers=a["h"]).status_code, 422)
        self.assertEqual(self.client.post("/api/e2ee/history/get", json={"message_ids": []}, headers=a["h"]).status_code, 422)
        self.assertEqual(self.client.get(f"/api/e2ee/history/key?wallet_address={a['wallet']}").status_code, 401)


if __name__ == "__main__":
    unittest.main()