"""
A DM is stored only for real, ACTIVE devices of its two members (Phase 2D follow-up).

* Every key of device_ciphertexts must be an active device of the sender or the recipient, and the
  sending device an active device of the sender. Unknown ids, revoked devices and other users'
  devices are refused: the whole message, never just the bad entries (nothing is stored, no live
  event is sent). The answer is one 422 with code "invalid_device_ciphertexts" that does not say
  which of those reasons applies.
* The check is part of the same database statement as the insert (PostgreSQL) or runs under the same
  lock as the insert and revoke_device (SQLite). On PostgreSQL the device rows stay locked FOR SHARE
  until the message commits, so a send and a revocation are strictly ordered: a message is never
  stored for a device whose revocation was already committed.
* A retry of a message that is already stored still returns the original (Phase 2A), and a refused
  message can be sent again with the same id once the device lists are refreshed.

PostgresDeviceOwnershipTests repeats every case on a real PostgreSQL and adds the two concurrency
tests, when ZYPHRA_TEST_POSTGRES_URL points at a LOCAL server (a throwaway schema is used).
"""

import json
import os
import secrets
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

import e2ee_db
import e2ee_routes
from test_payload_limits import PG_URL, PostgresSchemaMixin, _AppCase, _b64, _dev

CODE = "invalid_device_ciphertexts"


class _Notify:
    def __init__(self):
        self.events = []

    def __call__(self, user_ids, event):
        self.events.append(event)


class _OwnershipCases:
    # ------------------------------------------------------------------ helpers
    def _cts(self, *device_ids):
        return {d: {"message_type": 1, "ciphertext_b64": _b64()} for d in device_ids}

    def _send(self, a, b, device_ids, mid=None):
        body = self._dm_body(a, b, mid or self._mid(), self._cts(*device_ids))
        notify = _Notify()
        with patch.object(e2ee_routes, "_schedule_ws_notify", notify):
            r = self._post("/api/e2ee/dm/messages", a, body)
        return r, body["message_id"], notify.events

    def _revoke(self, user, device_id):
        r = self.client.post(f"/api/e2ee/devices/{device_id}/revoke", headers=user["h"])
        self.assertEqual(r.status_code, 200, r.text)

    def _stored(self, mid):
        return self._count("chat_dm_messages", "message_id", mid)

    def _assert_refused(self, r, mid, events, invalid):
        self.assertEqual(r.status_code, 422, r.text[:400])
        detail = r.json()["detail"]
        self.assertEqual(detail["code"], CODE)
        self.assertEqual(detail["invalid_device_ids"], sorted(invalid))
        self.assertEqual(r.json()["status_code"], 422)
        self.assertEqual(self._stored(mid), 0, "nothing is stored")
        self.assertEqual(events, [], "no live event for a refused message")

    def _copies_seen_by(self, viewer, device_id, peer):
        r = self.client.get(f"/api/e2ee/dm/messages?peer_user_id={peer['id']}&device_id={device_id}",
                            headers=viewer["h"])
        self.assertEqual(r.status_code, 200, r.text)
        return {m["message_id"]: m for m in r.json()["messages"]}

    # ------------------------------------------------------------------ 1. valid devices of both members
    def test_devices_of_both_members_are_accepted(self):
        a, b = self._user(), self._user()
        r, mid, events = self._send(a, b, [a["dev"], b["dev"]])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self._stored(mid), 1)
        self.assertEqual([e["type"] for e in events], ["dm_ciphertext"])
        self.assertEqual(list(self._copies_seen_by(b, b["dev"], a)[mid]["device_ciphertexts"]), [b["dev"]])

    def test_recipient_devices_only_is_accepted(self):
        a, b = self._user(), self._user()
        r, mid, _ = self._send(a, b, [b["dev"]])
        self.assertEqual(r.status_code, 200, r.text)

    # ------------------------------------------------------------------ 5. legitimate multi-device DM
    def test_multi_device_dm_reaches_every_device(self):
        """What the app sends: its own device (self copy), its other devices and all of the peer's."""
        a, b = self._user(devices=3), self._user(devices=3)
        all_devs = a["devs"] + b["devs"]
        r, mid, _ = self._send(a, b, all_devs)
        self.assertEqual(r.status_code, 200, r.text)
        for user, peer in ((a, b), (b, a)):
            for d in user["devs"]:
                seen = self._copies_seen_by(user, d, peer)[mid]["device_ciphertexts"]
                self.assertEqual(list(seen), [d], f"device {d} gets exactly its own copy")

    def test_the_device_lists_the_app_fetches_are_accepted(self):
        a, b = self._user(devices=2), self._user(devices=4)
        self._revoke(b, b["devs"][3])  # a revoked device is not listed, so the app never encrypts to it
        peer = self.client.get(f"/api/e2ee/users/{b['id']}/devices", headers=a["h"]).json()["devices"]
        own = self.client.get(f"/api/e2ee/users/{a['id']}/devices", headers=a["h"]).json()["devices"]
        targets = [d["device_id"] for d in peer + own]
        self.assertEqual(sorted(targets), sorted(a["devs"] + b["devs"][:3]))
        r, mid, _ = self._send(a, b, targets)
        self.assertEqual(r.status_code, 200, r.text)

    # ------------------------------------------------------------------ 2. unknown device ids
    def test_unknown_device_is_refused(self):
        a, b = self._user(), self._user()
        ghost = _dev()  # well-formed, never registered
        r, mid, events = self._send(a, b, [b["dev"], ghost])
        self._assert_refused(r, mid, events, [ghost])

    # ------------------------------------------------------------------ 3. devices of unrelated users
    def test_unrelated_users_device_is_refused(self):
        a, b, c = self._user(), self._user(), self._user()
        r, mid, events = self._send(a, b, [b["dev"], c["dev"]])
        self._assert_refused(r, mid, events, [c["dev"]])

    def test_only_unrelated_devices_is_refused(self):
        a, b, c = self._user(), self._user(), self._user(devices=2)
        r, mid, events = self._send(a, b, c["devs"])
        self._assert_refused(r, mid, events, c["devs"])

    # ------------------------------------------------------------------ 4. revoked devices
    def test_revoked_recipient_device_is_refused(self):
        a, b = self._user(), self._user(devices=2)
        self._revoke(b, b["devs"][1])
        r, mid, events = self._send(a, b, b["devs"])
        self._assert_refused(r, mid, events, [b["devs"][1]])

    def test_revoked_own_other_device_is_refused(self):
        a, b = self._user(devices=2), self._user()
        self._revoke(a, a["devs"][1])
        r, mid, events = self._send(a, b, [a["dev"], a["devs"][1], b["dev"]])
        self._assert_refused(r, mid, events, [a["devs"][1]])

    def test_devices_revoked_by_a_lost_keys_reset_are_refused(self):
        a, b = self._user(), self._user()
        e2ee_db.reset_all_user_devices_lost_keys(b["id"])
        r, mid, events = self._send(a, b, [b["dev"]])
        self._assert_refused(r, mid, events, [b["dev"]])

    def test_revoked_sending_device_is_still_refused_with_403(self):
        a, b = self._user(devices=2), self._user()
        self._revoke(a, a["dev"])
        r, mid, _ = self._send(a, b, [b["dev"]])
        self.assertEqual(r.status_code, 403, r.text)
        self.assertEqual(self._stored(mid), 0)

    # ------------------------------------------------------------------ whole message, one answer
    def test_one_bad_entry_refuses_the_whole_message(self):
        a, b, c = self._user(), self._user(devices=3), self._user()
        self._revoke(b, b["devs"][2])
        ghost = _dev()
        r, mid, events = self._send(a, b, [a["dev"], b["devs"][0], b["devs"][1], b["devs"][2], c["dev"], ghost])
        self._assert_refused(r, mid, events, [b["devs"][2], c["dev"], ghost])

    def test_same_answer_for_unknown_revoked_and_other_users_devices(self):
        """The answer never says whether an id exists, belongs to someone else or was revoked."""
        a, b, c = self._user(), self._user(devices=2), self._user()
        self._revoke(b, b["devs"][1])
        answers = []
        for bad in (_dev(), c["dev"], b["devs"][1]):
            r, _, _ = self._send(a, b, [b["dev"], bad])
            body = r.json()
            answers.append((r.status_code, body["error"], body["detail"]["code"], body["detail"]["message"],
                            body["detail"]["invalid_device_ids"] == [bad]))
        self.assertEqual(len(set(answers)), 1, answers)

    def test_refusal_text_keeps_the_retry_button_of_older_app_versions(self):
        """App versions from before this check hide Retry when an error message mentions "key",
        "device" or "epoch" (they treat it as an encryption failure). Their Retry fetches fresh
        recipient lists, which is exactly what fixes this refusal, so the text must avoid those words."""
        a, b = self._user(), self._user()
        r, _, _ = self._send(a, b, [b["dev"], _dev()])
        text = r.json()["detail"]["message"].lower()
        self.assertFalse([w for w in ("key", "device", "epoch") if w in text], text)

    def test_malformed_ids_are_still_a_request_validation_error(self):
        a, b = self._user(), self._user()
        r = self._post("/api/e2ee/dm/messages", a, self._dm_body(a, b, cts=self._cts("not-a-device")))
        self.assertEqual(r.status_code, 422)
        self.assertEqual(r.json()["error"], "Validation Error")

    def test_the_database_layer_enforces_it_too(self):
        """insert_dm_ciphertext is the only writer of DM rows, so no other caller can bypass the check."""
        a, b = self._user(), self._user()
        mid = self._mid()
        with self.assertRaises(e2ee_db.InvalidDmDevicesError) as cm:
            e2ee_db.insert_dm_ciphertext(
                message_id=mid, sender_user_id=a["id"], sender_device_id=a["dev"],
                sender_curve25519_key=_b64(32), sender_ed25519_key=_b64(32), recipient_user_id=b["id"],
                protocol=e2ee_routes.OLM_PROTOCOL_ID, device_ciphertexts=self._cts(b["dev"], "dev_r"),
            )
        self.assertEqual(cm.exception.device_ids, ["dev_r"])
        self.assertEqual(self._stored(mid), 0)

    # ------------------------------------------------------------------ retries
    def test_refused_message_can_be_resent_with_the_same_id(self):
        a, b = self._user(), self._user(devices=2)
        self._revoke(b, b["devs"][1])
        mid = self._mid()
        r, _, _ = self._send(a, b, b["devs"], mid)
        self.assertEqual(r.status_code, 422)
        r, _, events = self._send(a, b, [b["devs"][0]], mid)  # the app's resend after refreshing the lists
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["replayed"])
        self.assertEqual(self._stored(mid), 1)
        self.assertEqual(len(events), 1)

    def test_retry_of_a_stored_message_returns_the_original_after_a_revocation(self):
        a, b = self._user(), self._user(devices=2)
        mid = self._mid()
        r, _, _ = self._send(a, b, b["devs"], mid)
        self.assertEqual(r.status_code, 200)
        self._revoke(b, b["devs"][1])
        r, _, events = self._send(a, b, b["devs"], mid)  # lost answer: same message sent again
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["replayed"])
        self.assertEqual(self._stored(mid), 1)
        self.assertEqual(events, [])

    # ------------------------------------------------------------------ 6. revocation during a send
    def _revoke_after_route_checks(self, user, device_id, recipient):
        """Revokes `device_id` while the route is running: after its own sender-device check and just
        before the insert (the route looks the recipient up in between)."""
        original = e2ee_db.get_user_by_id
        done = []

        def lookup(uid):
            if uid == recipient["id"] and not done:
                done.append(True)
                e2ee_db.revoke_device(user["id"], device_id)
            return original(uid)

        return patch.object(e2ee_db, "get_user_by_id", lookup)

    def test_recipient_device_revoked_during_send_is_refused(self):
        a, b = self._user(), self._user(devices=2)
        with self._revoke_after_route_checks(b, b["devs"][1], b):
            r, mid, events = self._send(a, b, b["devs"])
        self._assert_refused(r, mid, events, [b["devs"][1]])

    def test_sending_device_revoked_during_send_is_refused(self):
        a, b = self._user(devices=2), self._user()
        with self._revoke_after_route_checks(a, a["dev"], b):
            r, mid, events = self._send(a, b, [a["dev"], b["dev"]])
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("Sender device", r.json()["detail"])
        self.assertEqual(self._stored(mid), 0)
        self.assertEqual(events, [])


class SqliteDeviceOwnershipTests(_OwnershipCases, _AppCase):
    pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresDeviceOwnershipTests(PostgresSchemaMixin, _OwnershipCases, _AppCase):
    """Every case above on PostgreSQL, plus real concurrency between a send and a revocation."""

    def _raw_conn(self):
        import psycopg2

        conn = psycopg2.connect(PG_URL, **self.connect_kwargs)
        self.addCleanup(conn.close)
        return conn

    def _insert_in_thread(self, a, b, device_ids, mid):
        out = {}

        def run():
            try:
                out["result"] = e2ee_db.insert_dm_ciphertext(
                    message_id=mid, sender_user_id=a["id"], sender_device_id=a["dev"],
                    sender_curve25519_key=_b64(32), sender_ed25519_key=_b64(32), recipient_user_id=b["id"],
                    protocol=e2ee_routes.OLM_PROTOCOL_ID, device_ciphertexts=self._cts(*device_ids),
                )
            except Exception as exc:  # noqa: BLE001 - handed to the test thread
                out["error"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, out

    def test_send_waits_for_an_uncommitted_revocation_and_then_refuses(self):
        a, b = self._user(), self._user(devices=2)
        revoker = self._raw_conn()
        with revoker.cursor() as cur:  # a revocation in progress: row updated, not yet committed
            cur.execute("UPDATE chat_devices SET status = 'revoked' WHERE device_id = %s;", (b["devs"][1],))
        mid = self._mid()
        t, out = self._insert_in_thread(a, b, b["devs"], mid)
        time.sleep(0.5)
        self.assertTrue(t.is_alive(), "the send waits for the revocation to finish")
        revoker.commit()
        t.join(10)
        self.assertFalse(t.is_alive())
        self.assertIsInstance(out.get("error"), e2ee_db.InvalidDmDevicesError, out)
        self.assertEqual(out["error"].device_ids, [b["devs"][1]])
        self.assertEqual(self._stored(mid), 0)

    def test_send_goes_ahead_when_the_revocation_is_rolled_back(self):
        a, b = self._user(), self._user(devices=2)
        revoker = self._raw_conn()
        with revoker.cursor() as cur:
            cur.execute("UPDATE chat_devices SET status = 'revoked' WHERE device_id = %s;", (b["devs"][1],))
        mid = self._mid()
        t, out = self._insert_in_thread(a, b, b["devs"], mid)
        time.sleep(0.5)
        self.assertTrue(t.is_alive())
        revoker.rollback()
        t.join(10)
        self.assertNotIn("error", out)
        self.assertEqual(self._stored(mid), 1)

    def test_revocation_waits_for_an_uncommitted_send(self):
        """A send in progress keeps its device rows locked FOR SHARE until it commits: the revocation
        waits, so the message is ordered before it. Sends after the revocation are refused."""
        a, b = self._user(), self._user(devices=2)
        conv = e2ee_db.make_dm_conversation_id(a["id"], b["id"])
        mid = self._mid()
        sender = self._raw_conn()  # explicit transaction, left open
        with sender.cursor() as cur:
            cur.execute(e2ee_db._PG_DM_INSERT_SQL, (
                e2ee_db.seq_order_lock_key("dm", conv),
                mid, conv, a["id"], a["dev"], _b64(32), _b64(32), b["id"], e2ee_routes.OLM_PROTOCOL_ID,
                json.dumps({d: {"message_type": 1, "ciphertext_b64": _b64()} for d in b["devs"]}), "[]",
                e2ee_db.coarse_timestamp_iso(), "message", None, mid,
                sorted(b["devs"]), a["id"], b["id"], a["dev"], a["id"], 3,
                a["id"], b["id"], sorted(b["devs"]), a["dev"],
            ))
            self.assertIsNotNone(cur.fetchone(), "stored (not yet committed)")
        done = {}
        t = threading.Thread(target=lambda: done.update(r=e2ee_db.revoke_device(b["id"], b["devs"][1])), daemon=True)
        t.start()
        time.sleep(0.5)
        self.assertTrue(t.is_alive(), "the revocation waits for the send to commit")
        sender.commit()
        t.join(10)
        self.assertEqual(done["r"]["status"], "revoked")
        self.assertEqual(self._stored(mid), 1)
        r, mid2, events = self._send(a, b, b["devs"])
        self._assert_refused(r, mid2, events, [b["devs"][1]])

    # ------------------------------------------------------------------ lock order (Phase 2E)
    def _devices_in_reverse_physical_order(self, user, n=3):
        """n devices registered in DESCENDING id order, so a scan visits them in the reverse of their
        id order (as an index or sequential scan does after any mix of registrations and updates)."""
        devs = sorted(f"dev_x{i}{secrets.token_hex(6)}" for i in range(n))
        for d in reversed(devs):
            e2ee_db.upsert_device_and_keys(user["id"], d, "p", _b64(32), _b64(32), None, None, _b64(64), "{}", {}, [])
        c = self._raw_conn()
        with c.cursor() as cur:
            cur.execute("SELECT device_id FROM chat_devices WHERE device_id = ANY(%s) ORDER BY ctid;", (devs,))
            self.assertEqual([r[0] for r in cur.fetchall()], devs[::-1], "physical order is reverse id order")
        c.rollback()
        return devs

    def test_device_rows_are_locked_in_device_id_order_whatever_the_plan(self):
        a, b = self._user(), self._user(devices=2)
        sub = e2ee_db._PG_DM_INSERT_SQL.split("AND (SELECT COUNT(*) FROM (", 1)[1].split(") AS active_devices", 1)[0]
        self.assertIn("ORDER BY device_id", sub)
        c = self._raw_conn()
        for setting in ("", "SET LOCAL enable_bitmapscan = off; SET LOCAL enable_indexscan = off;",
                        "SET LOCAL enable_seqscan = off;"):
            with c.cursor() as cur:
                if setting:
                    cur.execute(setting)
                cur.execute("EXPLAIN " + sub, (b["devs"], a["id"], b["id"], a["dev"], a["id"]))
                plan = [r[0].strip() for r in cur.fetchall()]
            c.rollback()
            self.assertTrue(plan[0].startswith("LockRows"), plan)
            self.assertTrue(plan[1].startswith("->  Sort"), f"rows are sorted before they are locked: {plan}")

    def test_send_and_lost_keys_reset_cannot_deadlock(self):
        """Before Phase 2E the send and the reset each locked device rows in their own scan order,
        which depends on the plan and on where the rows sit physically. In opposite orders, with the
        send part way through its rows, each waited for the other and PostgreSQL aborted one of them
        (DeadlockDetected, an HTTP 500). Both now lock in device_id order. Here the rows sit in reverse
        id order and a third session holds the middle row: if either side locked in scan order, the
        two would deadlock."""
        import psycopg2

        a, b = self._user(), self._user()
        devs = self._devices_in_reverse_physical_order(b)
        holder = self._raw_conn()  # holds the middle device so both stop part way through their rows
        with holder.cursor() as cur:
            cur.execute("SELECT 1 FROM chat_devices WHERE device_id = %s FOR UPDATE;", (devs[1],))
        conv = e2ee_db.make_dm_conversation_id(a["id"], b["id"])
        mid = self._mid()
        out = {}

        def send():
            s = self._raw_conn()
            try:
                with s.cursor() as cur:
                    # a sequential scan visits rows in physical order: the order that used to deadlock
                    cur.execute("SET LOCAL enable_bitmapscan = off; SET LOCAL enable_indexscan = off;")
                    cur.execute(e2ee_db._PG_DM_INSERT_SQL, (
                        e2ee_db.seq_order_lock_key("dm", conv), mid, conv, a["id"], a["dev"], _b64(32), _b64(32),
                        b["id"], e2ee_routes.OLM_PROTOCOL_ID, "{}", "[]", e2ee_db.coarse_timestamp_iso(), "message",
                        None, mid, sorted(devs + [b["dev"]]), a["id"], b["id"], a["dev"], a["id"], len(devs) + 2,
                        a["id"], b["id"], sorted(devs + [b["dev"]]), a["dev"]))
                    out["send"] = "stored" if cur.fetchone() else "not stored"
                s.commit()
            except psycopg2.Error as e:
                out["send"] = type(e).__name__
                s.rollback()

        def reset():
            try:
                e2ee_db.reset_all_user_devices_lost_keys(b["id"])
                out["reset"] = "done"
            except psycopg2.Error as e:
                out["reset"] = type(e).__name__

        ts = threading.Thread(target=send, daemon=True)
        ts.start()
        time.sleep(0.4)
        tr = threading.Thread(target=reset, daemon=True)
        tr.start()
        time.sleep(0.4)
        holder.commit()
        ts.join(15)
        tr.join(15)
        self.assertEqual(out, {"send": "stored", "reset": "done"})
        self.assertEqual(self._stored(mid), 1)
        r, mid2, events = self._send(a, b, devs)
        self._assert_refused(r, mid2, events, devs)  # and every device is revoked afterwards


if __name__ == "__main__":
    unittest.main()
