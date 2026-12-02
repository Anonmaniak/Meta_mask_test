"""
Idempotent private (Olm) and group (MLS) message sends.

The app retries a send with the SAME message_id when it never saw the server's answer (lost response,
or a 503 after the row was already committed). These tests pin the contract:

* A normal send stores one row and sends its live events once.
* The same sender repeating the same message_id in the same private chat / group gets the stored
  original back (200, "replayed": true): no second row, nothing overwritten, no second live event,
  no second @mention notice, unread counts unchanged.
* This also works for a group retry whose epoch is no longer current.
* Reusing someone else's message_id, or an id from another private chat / group, is rejected (409,
  code "message_id_conflict"), and an id is never shared between private chats and groups.
"""

import base64
import json
import os
import secrets
import sys
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

import psycopg2
from fastapi.testclient import TestClient

import auth_cache
import chat_db
import e2ee_db
import e2ee_routes
from app import app
from test_e2ee_security import generate_signed_test_device


def _b64(n: int = 40) -> str:
    return base64.b64encode(secrets.token_bytes(n)).decode()


class _NotifyRecorder:
    """Stands in for e2ee_routes._schedule_ws_notify and remembers every live event."""

    def __init__(self, fail_first_with: Exception = None):
        self.events = []
        self._fail = fail_first_with

    def __call__(self, user_ids, event):
        if self._fail is not None:
            err, self._fail = self._fail, None
            raise err
        self.events.append((list(user_ids), dict(event)))

    def types(self):
        return [e["type"] for _, e in self.events]


class MessageIdempotencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def setUp(self):
        auth_cache.invalidate_all()
        e2ee_routes._rate_buckets.clear()

    # ------------------------------------------------------------------ helpers
    def _user(self):
        wallet = "0x" + secrets.token_hex(20)
        user, _ = e2ee_db.get_or_create_user_for_wallet(wallet)
        exp = (e2ee_db.now_utc() + timedelta(hours=1)).isoformat()
        token, _ = e2ee_db.create_auth_session(user["user_id"], wallet, exp)
        dev = "dev_" + secrets.token_hex(8)
        payload, _ = generate_signed_test_device(user["user_id"], dev)
        h = {"Authorization": f"Bearer {token}"}
        r = self.client.post("/api/e2ee/devices/register", json=payload, headers=h)
        self.assertIn(r.status_code, (200, 201), r.text)
        return {"id": user["user_id"], "h": h, "dev": dev}

    def _dm_body(self, sender, recipient, message_id, attachment_ids=None):
        return {
            "message_id": message_id,
            "recipient_user_id": recipient["id"],
            "sender_device_id": sender["dev"],
            "protocol": e2ee_routes.OLM_PROTOCOL_ID,
            "device_ciphertexts": {recipient["dev"]: {"message_type": 1, "ciphertext_b64": _b64()}},
            "attachment_ids": attachment_ids or [],
        }

    def _dm(self, sender, recipient, message_id, attachment_ids=None):
        return self.client.post(
            "/api/e2ee/dm/messages",
            headers=sender["h"],
            json=self._dm_body(sender, recipient, message_id, attachment_ids),
        )

    def _group(self, owner, *members):
        r = self.client.post("/api/e2ee/groups", headers=owner["h"], json={
            "name": "Retry Group",
            "mls_group_id_b64": _b64(32),
            "creator_device_id": owner["dev"],
            "ciphersuite": e2ee_routes.MLS_CIPHERSUITE_ID,
            "visibility": "public",
        })
        self.assertEqual(r.status_code, 200, r.text)
        gid = r.json()["group"]["group_id"]
        for m in members:
            self._add_member(owner, gid, m)
        return gid

    def _add_member(self, owner, gid, member):
        """A real add commit: moves the group to the next epoch."""
        r = self.client.post(f"/api/platform/groups/{gid}/join-request", headers=member["h"])
        self.assertEqual(r.status_code, 200, r.text)
        epoch = self._epoch(gid)
        r = self.client.post(f"/api/e2ee/groups/{gid}/commits", headers=owner["h"], json={
            "committer_device_id": owner["dev"], "expected_epoch": epoch, "commit_type": "add",
            "mls_commit_b64": _b64(96),
            "added_members": [{"user_id": member["id"], "device_id": member["dev"], "role": "member"}],
            "welcomes": [{"target_user_id": member["id"], "target_device_id": member["dev"],
                          "mls_welcome_b64": _b64(120)}],
        })
        self.assertEqual(r.status_code, 200, r.text)

    def _epoch(self, gid):
        auth_cache.invalidate_all()
        return int(e2ee_db.get_mls_group(gid)["current_epoch"])

    def _gmsg(self, sender, gid, message_id, epoch=None, mentions=None, ciphertext=None, attachment_ids=None):
        return self.client.post(f"/api/e2ee/groups/{gid}/messages", headers=sender["h"], json={
            "message_id": message_id,
            "sender_device_id": sender["dev"],
            "epoch": self._epoch(gid) if epoch is None else epoch,
            "mls_ciphertext_b64": ciphertext or _b64(),
            "mention_user_ids": mentions or [],
            "attachment_ids": attachment_ids or [],
        })

    @staticmethod
    def _rows(table, message_id):
        with chat_db._sqlite_lock:
            return [dict(r) for r in chat_db._sqlite_conn.execute(
                f"SELECT * FROM {table} WHERE message_id = ?", (message_id,)
            ).fetchall()]

    @staticmethod
    def _mid(prefix="emsg_"):
        return prefix + secrets.token_hex(12)

    # ------------------------------------------------------------------ normal sends
    def test_normal_dm_send_stores_one_row_and_notifies_once(self):
        a, b = self._user(), self._user()
        mid = self._mid()
        rec = _NotifyRecorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            r = self._dm(a, b, mid)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["replayed"])
        self.assertEqual(r.json()["message_id"], mid)
        self.assertEqual(len(self._rows("chat_dm_messages", mid)), 1)
        self.assertEqual(rec.types(), ["dm_ciphertext"])

    def test_normal_group_send_stores_one_row_and_notifies_once(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        mid = self._mid()
        rec = _NotifyRecorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            r = self._gmsg(a, gid, mid, mentions=[m["id"]])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["replayed"])
        self.assertEqual(r.json()["message"]["message_id"], mid)
        self.assertEqual(len(self._rows("chat_group_messages", mid)), 1)
        self.assertEqual(rec.types(), ["group_ciphertext", "mention"])

    # ------------------------------------------------------------------ same id twice
    def test_dm_same_id_twice_creates_one_row_and_returns_original(self):
        a, b = self._user(), self._user()
        mid = self._mid()
        first = self._dm(a, b, mid, attachment_ids=["att_original_1"])
        self.assertEqual(first.status_code, 200, first.text)
        row_before = self._rows("chat_dm_messages", mid)[0]

        # The retry is re-encrypted (different ciphertext) and even names different files: the stored
        # original must come back unchanged, never be overwritten.
        again = self._dm(a, b, mid, attachment_ids=["att_other"])
        self.assertEqual(again.status_code, 200, again.text)
        body = again.json()
        self.assertTrue(body["replayed"])
        for k in ("seq", "message_id", "conversation_id", "timestamp", "expires_at"):
            self.assertEqual(body[k], first.json()[k], k)
        rows = self._rows("chat_dm_messages", mid)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0], row_before)
        self.assertEqual(json.loads(rows[0]["attachment_ids_json"]), ["att_original_1"])

    def test_group_same_id_twice_creates_one_row_and_returns_original(self):
        a = self._user()
        gid = self._group(a)
        mid = self._mid()
        original_ct = _b64()
        first = self._gmsg(a, gid, mid, ciphertext=original_ct, attachment_ids=["att_g1"])
        self.assertEqual(first.status_code, 200, first.text)
        again = self._gmsg(a, gid, mid, ciphertext=_b64(), attachment_ids=["att_other"])
        self.assertEqual(again.status_code, 200, again.text)
        msg = again.json()["message"]
        self.assertTrue(again.json()["replayed"])
        self.assertEqual(msg["seq"], first.json()["message"]["seq"])
        self.assertEqual(msg["mls_ciphertext_b64"], original_ct)
        self.assertEqual(msg["attachment_ids"], ["att_g1"])
        rows = self._rows("chat_group_messages", mid)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["mls_ciphertext_b64"], original_ct)

    # ------------------------------------------------------------------ lost response
    def test_dm_retry_after_commit_with_lost_response_returns_original(self):
        """The row is committed, then the request dies on a dropped database connection: the app gets
        a 503 and retries with the same id. It must get the original, not a second message."""
        a, b = self._user(), self._user()
        mid = self._mid()
        failing = _NotifyRecorder(fail_first_with=psycopg2.OperationalError("server closed the connection"))
        with patch.object(e2ee_routes, "_schedule_ws_notify", failing):
            lost = self._dm(a, b, mid)
        self.assertEqual(lost.status_code, 503, lost.text)  # the answer the app saw
        stored = self._rows("chat_dm_messages", mid)
        self.assertEqual(len(stored), 1)  # ...but the message was saved

        rec = _NotifyRecorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            retry = self._dm(a, b, mid)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertTrue(retry.json()["replayed"])
        self.assertEqual(retry.json()["seq"], int(stored[0]["seq"]))
        self.assertEqual(len(self._rows("chat_dm_messages", mid)), 1)
        self.assertEqual(rec.events, [])

    def test_group_retry_after_commit_with_lost_response_returns_original(self):
        a = self._user()
        gid = self._group(a)
        mid = self._mid()
        failing = _NotifyRecorder(fail_first_with=psycopg2.OperationalError("server closed the connection"))
        with patch.object(e2ee_routes, "_schedule_ws_notify", failing):
            lost = self._gmsg(a, gid, mid)
        self.assertEqual(lost.status_code, 503, lost.text)
        stored = self._rows("chat_group_messages", mid)
        self.assertEqual(len(stored), 1)

        retry = self._gmsg(a, gid, mid)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertTrue(retry.json()["replayed"])
        self.assertEqual(retry.json()["message"]["seq"], int(stored[0]["seq"]))
        self.assertEqual(len(self._rows("chat_group_messages", mid)), 1)

    # ------------------------------------------------------------------ side effects
    def test_dm_retry_sends_no_second_notification_or_unread(self):
        a, b = self._user(), self._user()
        mid = self._mid()
        # Unread counting starts at a member's first check, so take that baseline first.
        self.assertEqual(self.client.get("/api/e2ee/unread", headers=b["h"]).status_code, 200)
        rec = _NotifyRecorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            self.assertEqual(self._dm(a, b, mid).status_code, 200)
            self.assertEqual(self._dm(a, b, mid).status_code, 200)
            self.assertEqual(self._dm(a, b, mid).status_code, 200)
        self.assertEqual(rec.types(), ["dm_ciphertext"])
        unread = self.client.get("/api/e2ee/unread", headers=b["h"])
        self.assertEqual(unread.status_code, 200, unread.text)
        from_a = [d for d in unread.json()["dm"] if d["peer_user_id"] == a["id"]]
        self.assertEqual([d["unread"] for d in from_a], [1])  # one message, not three

    def test_group_retry_sends_no_second_event_or_mention(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        mid = self._mid()
        rec = _NotifyRecorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            self.assertEqual(self._gmsg(a, gid, mid, mentions=[m["id"]]).status_code, 200)
            self.assertEqual(self._gmsg(a, gid, mid, mentions=[m["id"]]).status_code, 200)
        self.assertEqual(rec.types(), ["group_ciphertext", "mention"])

    # ------------------------------------------------------------------ id reuse that must fail
    def test_reusing_another_users_dm_id_is_rejected(self):
        a, b, eve = self._user(), self._user(), self._user()
        mid = self._mid()
        self.assertEqual(self._dm(a, b, mid).status_code, 200)
        before = self._rows("chat_dm_messages", mid)
        for attacker, target in ((eve, b), (b, a)):  # a stranger, and the other side of the same chat
            r = self._dm(attacker, target, mid)
            self.assertEqual(r.status_code, 409, r.text)
            self.assertEqual(r.json()["detail"]["code"], "message_id_conflict")
        self.assertEqual(self._rows("chat_dm_messages", mid), before)

    def test_reusing_another_users_group_id_is_rejected(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        mid = self._mid()
        self.assertEqual(self._gmsg(a, gid, mid).status_code, 200)
        before = self._rows("chat_group_messages", mid)
        r = self._gmsg(m, gid, mid)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertEqual(r.json()["detail"]["code"], "message_id_conflict")
        self.assertEqual(self._rows("chat_group_messages", mid), before)

    def test_reusing_an_id_in_another_private_chat_is_rejected(self):
        a, b, c = self._user(), self._user(), self._user()
        mid = self._mid()
        self.assertEqual(self._dm(a, b, mid).status_code, 200)
        r = self._dm(a, c, mid)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertEqual(r.json()["detail"]["code"], "message_id_conflict")
        self.assertEqual(len(self._rows("chat_dm_messages", mid)), 1)

    def test_reusing_an_id_in_another_group_is_rejected(self):
        a = self._user()
        g1, g2 = self._group(a), self._group(a)
        mid = self._mid()
        self.assertEqual(self._gmsg(a, g1, mid).status_code, 200)
        r = self._gmsg(a, g2, mid)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertEqual(r.json()["detail"]["code"], "message_id_conflict")
        rows = self._rows("chat_group_messages", mid)
        self.assertEqual([x["group_id"] for x in rows], [g1])

    def test_an_id_is_never_shared_between_private_chats_and_groups(self):
        a, b = self._user(), self._user()
        gid = self._group(a)
        dm_id, grp_id = self._mid(), self._mid()
        self.assertEqual(self._dm(a, b, dm_id).status_code, 200)
        self.assertEqual(self._gmsg(a, gid, grp_id).status_code, 200)

        r = self._gmsg(a, gid, dm_id)  # private-chat id sent into a group
        self.assertEqual(r.status_code, 409, r.text)
        self.assertEqual(r.json()["detail"]["code"], "message_id_conflict")
        r = self._dm(a, b, grp_id)  # group id sent as a private message
        self.assertEqual(r.status_code, 409, r.text)
        self.assertEqual(r.json()["detail"]["code"], "message_id_conflict")
        self.assertEqual(self._rows("chat_group_messages", dm_id), [])
        self.assertEqual(self._rows("chat_dm_messages", grp_id), [])

    # ------------------------------------------------------------------ outdated epoch
    def test_group_retry_after_the_epoch_moved_on_returns_original(self):
        a, m = self._user(), self._user()
        gid = self._group(a)
        old_epoch = self._epoch(gid)
        mid = self._mid()
        original_ct = _b64()
        first = self._gmsg(a, gid, mid, epoch=old_epoch, ciphertext=original_ct)
        self.assertEqual(first.status_code, 200, first.text)

        self._add_member(a, gid, m)  # a commit moves the group on
        self.assertEqual(self._epoch(gid), old_epoch + 1)

        rec = _NotifyRecorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            # the identical request again (old epoch), and a copy re-encrypted for the new epoch
            for epoch in (old_epoch, old_epoch + 1):
                r = self._gmsg(a, gid, mid, epoch=epoch, ciphertext=_b64())
                self.assertEqual(r.status_code, 200, r.text)
                self.assertTrue(r.json()["replayed"])
                self.assertEqual(r.json()["message"]["seq"], first.json()["message"]["seq"])
                self.assertEqual(r.json()["message"]["epoch"], old_epoch)
                self.assertEqual(r.json()["message"]["mls_ciphertext_b64"], original_ct)
        self.assertEqual(rec.events, [])
        self.assertEqual(len(self._rows("chat_group_messages", mid)), 1)

    def test_new_message_with_outdated_epoch_is_still_an_epoch_conflict(self):
        a, m = self._user(), self._user()
        gid = self._group(a)
        old_epoch = self._epoch(gid)
        self._add_member(a, gid, m)
        r = self._gmsg(a, gid, self._mid(), epoch=old_epoch)
        self.assertEqual(r.status_code, 409, r.text)
        detail = r.json()["detail"]
        self.assertEqual(detail["code"], "epoch_conflict")
        self.assertEqual(detail["current_epoch"], old_epoch + 1)

    def test_other_users_id_with_outdated_epoch_is_rejected_not_replayed(self):
        a, m, n = self._user(), self._user(), self._user()
        gid = self._group(a, m)
        epoch = self._epoch(gid)
        mid = self._mid()
        self.assertEqual(self._gmsg(a, gid, mid, epoch=epoch).status_code, 200)
        self._add_member(a, gid, n)
        r = self._gmsg(m, gid, mid, epoch=epoch)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertEqual(r.json()["detail"]["code"], "message_id_conflict")


if __name__ == "__main__":
    unittest.main()
