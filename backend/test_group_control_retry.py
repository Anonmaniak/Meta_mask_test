"""
Group reactions, edits and poll votes ("control" events) across an epoch change (Phase 2F, task 2).

The app now sends them through the same path as group messages: an epoch conflict (someone was added or
removed meanwhile) makes it sync the commits and re-encrypt once with the SAME message id. These tests
pin the server behaviour that path relies on, for control events specifically:
* a control event at a stale epoch is refused with 409 code "epoch_conflict" and nothing is stored;
* the re-encrypted retry at the current epoch is stored once, with event_kind "control";
* a repeat of a stored control event (lost answer, or a retry racing the first attempt) is answered
  with the original ("replayed": true) even if the epoch moved on since, never stored twice and never
  announced twice;
* control events never send @mention notices.

PostgresGroupControlRetryTests repeats every case on a real PostgreSQL when ZYPHRA_TEST_POSTGRES_URL
points at a LOCAL server (a throwaway schema is used).
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

import e2ee_routes
import threading

from test_integration_concurrency import _Recorder
from test_payload_limits import PG_URL, PostgresSchemaMixin, _AppCase


class _ControlCases:
    BURST = 8

    def _burst(self, fn, n=None):
        """Runs fn() in n threads released at the same moment; returns their results in order."""
        n = n or self.BURST
        gate = threading.Barrier(n)
        results = [None] * n

        def run(i):
            gate.wait()
            try:
                results[i] = fn()
            except Exception as exc:  # noqa: BLE001 - reported by the test
                results[i] = exc

        threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(n)]
        [t.start() for t in threads]
        [t.join(30) for t in threads]
        self.assertFalse(any(t.is_alive() for t in threads), "a request hung")
        return results

    def _control(self, sender, gid, epoch=None, mid=None, mentions=()):
        body = self._gmsg_body(sender, gid, mid=mid)
        body["event_kind"] = "control"
        body["mention_user_ids"] = list(mentions)
        if epoch is not None:
            body["epoch"] = epoch
        return body

    def _post_group(self, sender, gid, body):
        rec = _Recorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            r = self._post(f"/api/e2ee/groups/{gid}/messages", sender, body)
        return r, rec

    def _stored(self, mid):
        return self._count("chat_group_messages", "message_id", mid)

    def test_control_event_without_conflict(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        body = self._control(m, gid, mentions=[a["id"]])
        r, rec = self._post_group(m, gid, body)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["message"]["event_kind"], "control")
        self.assertFalse(r.json()["replayed"])
        self.assertEqual(len(rec.of("group_ciphertext", body["message_id"])), 1)
        self.assertEqual(rec.of("mention", body["message_id"]), [], "a reaction never notifies as a mention")

    def test_stale_epoch_conflict_then_retry_with_the_same_id(self):
        a, m, c = self._user(), self._user(), self._user()
        gid = self._group(a, m)
        stale = self._epoch(gid)
        self.assertEqual(self._add(a, gid, c).status_code, 200)       # membership changes meanwhile
        body = self._control(m, gid, epoch=stale)
        r, rec = self._post_group(m, gid, body)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertEqual(r.json()["detail"]["code"], "epoch_conflict")
        self.assertEqual(r.json()["detail"]["current_epoch"], stale + 1)
        self.assertEqual(self._stored(body["message_id"]), 0)
        self.assertEqual(rec.events, [])
        body["epoch"] = self._epoch(gid)                                # resynced + re-encrypted, same id
        r, rec = self._post_group(m, gid, body)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["replayed"])
        self.assertEqual(self._stored(body["message_id"]), 1)
        self.assertEqual(len(rec.of("group_ciphertext", body["message_id"])), 1)

    def test_repeated_conflicts_store_nothing(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        body = self._control(m, gid)
        for _ in range(2):  # the app tries twice at most; each time another commit landed first
            self.assertEqual(self._add(a, gid, self._user()).status_code, 200)
            r, _ = self._post_group(m, gid, body)
            self.assertEqual(r.status_code, 409)
            body["epoch"] = self._epoch(gid) - 1
        self.assertEqual(self._stored(body["message_id"]), 0)

    def test_lost_answer_then_retry_after_the_epoch_moved_is_a_replay(self):
        a, m, c = self._user(), self._user(), self._user()
        gid = self._group(a, m)
        body = self._control(m, gid)
        r, _ = self._post_group(m, gid, body)                           # stored; the answer is lost
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self._add(a, gid, c).status_code, 200)        # epoch moves on
        r, rec = self._post_group(m, gid, body)                         # the same event again (old epoch)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["replayed"])
        self.assertEqual(rec.events, [])
        self.assertEqual(self._stored(body["message_id"]), 1)

    def test_concurrent_duplicates_of_a_control_event(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        body = self._control(m, gid)
        rec = _Recorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            results = self._burst(lambda: self._post(f"/api/e2ee/groups/{gid}/messages", m, body))
        self.assertTrue(all(getattr(r, "status_code", None) == 200 for r in results), results)
        self.assertEqual(sorted(r.json()["replayed"] for r in results), [False] + [True] * (self.BURST - 1))
        self.assertEqual(self._stored(body["message_id"]), 1)
        self.assertEqual(len(rec.of("group_ciphertext", body["message_id"])), 1)

    def test_control_event_racing_a_membership_change(self):
        """A commit and control events from another member at the same moment: each event is either
        stored once at the epoch it was encrypted for, or refused with epoch_conflict (then retried)."""
        for _ in range(3):
            a, m, c = self._user(), self._user(), self._user()
            gid = self._group(a, m)
            epoch = self._epoch(gid)
            bodies = [self._control(m, gid, epoch=epoch) for _ in range(4)]
            i = iter(range(100))

            def act():
                k = next(i)
                if k == 2:
                    return ("commit", self._add(a, gid, c))
                return ("send", bodies[k if k < 2 else k - 1], self._post(f"/api/e2ee/groups/{gid}/messages", m, bodies[k if k < 2 else k - 1]))

            results = self._burst(act, n=5)
            commit = [r for r in results if r[0] == "commit"][0][1]
            self.assertEqual(commit.status_code, 200, commit.text)
            for kind, body, r in [x for x in results if x[0] == "send"]:
                self.assertIn(r.status_code, (200, 409), r.text)
                stored = self._stored(body["message_id"])
                if r.status_code == 200:
                    self.assertEqual(stored, 1)
                else:
                    self.assertEqual(r.json()["detail"]["code"], "epoch_conflict")
                    self.assertEqual(stored, 0)
                    body["epoch"] = self._epoch(gid)                    # the app's one retry
                    r2 = self._post(f"/api/e2ee/groups/{gid}/messages", m, body)
                    self.assertEqual(r2.status_code, 200, r2.text)
                    self.assertEqual(self._stored(body["message_id"]), 1)


class SqliteGroupControlRetryTests(_ControlCases, _AppCase):
    pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresGroupControlRetryTests(PostgresSchemaMixin, _ControlCases, _AppCase):
    pass


if __name__ == "__main__":
    unittest.main()
