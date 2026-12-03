"""
Phase 2E integration: Phases 2A-2D under concurrency.

* 2A + 2B: the same message submitted many times at once (a retry racing the original) is stored once,
  gets one seq, and produces exactly one live event (and one @mention notice), however the requests
  interleave. The others get the original back with "replayed": true.
* 2A + 2D: a duplicate burst racing a revocation of one of the message's devices either stores the
  message once (before the revocation) or not at all, never twice, never partly.
* 2B + 2D: a refused send (device check failing) never takes the per-chat lock, so it cannot hold up
  other sends in that chat; a valid send waits for the lock as before.
* 2D: sends, single revocations, registrations and a lost-keys reset running together finish without
  deadlocks or errors, leave no advisory lock behind, and no message is ever stored for a device whose
  revocation had already completed when the send started.

Every case runs on SQLite; PostgresIntegrationConcurrencyTests repeats them on a real PostgreSQL (plus the
lock test) when ZYPHRA_TEST_POSTGRES_URL points at a LOCAL server (a throwaway schema is used).
"""

import os
import random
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


class _Recorder:
    """Thread-safe stand-in for _schedule_ws_notify."""

    def __init__(self):
        self.lock = threading.Lock()
        self.events = []

    def __call__(self, user_ids, event):
        with self.lock:
            self.events.append(dict(event))

    def of(self, kind, message_id):
        return [e for e in self.events if e.get("type") == kind and e.get("message_id") == message_id]


class _ConcurrencyCases:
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

    def _insert(self, a, b, device_ids, mid=None):
        return e2ee_db.insert_dm_ciphertext(
            message_id=mid or self._mid(), sender_user_id=a["id"], sender_device_id=a["dev"],
            sender_curve25519_key=_b64(32), sender_ed25519_key=_b64(32), recipient_user_id=b["id"],
            protocol=e2ee_routes.OLM_PROTOCOL_ID,
            device_ciphertexts={d: {"message_type": 1, "ciphertext_b64": _b64()} for d in device_ids},
        )

    # ------------------------------------------------------------------ 2A + 2B: duplicate bursts
    def test_concurrent_duplicates_of_a_dm_store_one_message_and_one_event(self):
        a, b = self._user(), self._user(devices=2)
        body = self._dm_body(a, b, cts={d: {"message_type": 1, "ciphertext_b64": _b64()} for d in b["devs"]})
        rec = _Recorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            results = self._burst(lambda: self._post("/api/e2ee/dm/messages", a, body))
        self.assertTrue(all(getattr(r, "status_code", None) == 200 for r in results), results)
        data = [r.json() for r in results]
        self.assertEqual(sorted(d["replayed"] for d in data), [False] + [True] * (self.BURST - 1))
        self.assertEqual(len({d["seq"] for d in data}), 1, "every answer names the same stored message")
        self.assertEqual(self._count("chat_dm_messages", "message_id", body["message_id"]), 1)
        self.assertEqual(len(rec.of("dm_ciphertext", body["message_id"])), 1, "one live event")

    def test_concurrent_duplicates_of_a_group_message_store_one_message_one_event_one_mention(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        body = self._gmsg_body(a, gid)
        body["mention_user_ids"] = [m["id"]]
        rec = _Recorder()
        with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
            results = self._burst(lambda: self._post(f"/api/e2ee/groups/{gid}/messages", a, body))
        self.assertTrue(all(getattr(r, "status_code", None) == 200 for r in results), results)
        data = [r.json() for r in results]
        self.assertEqual(sorted(d["replayed"] for d in data), [False] + [True] * (self.BURST - 1))
        self.assertEqual(len({d["message"]["seq"] for d in data}), 1)
        self.assertEqual(self._count("chat_group_messages", "message_id", body["message_id"]), 1)
        self.assertEqual(len(rec.of("group_ciphertext", body["message_id"])), 1)
        self.assertEqual(len(rec.of("mention", body["message_id"])), 1)

    # ------------------------------------------------------------------ 2A + 2D: duplicates vs revocation
    def test_duplicate_burst_racing_a_revocation_is_stored_once_or_not_at_all(self):
        for _ in range(4):
            a, b = self._user(), self._user(devices=2)
            body = self._dm_body(a, b, cts={d: {"message_type": 1, "ciphertext_b64": _b64()} for d in b["devs"]})
            rec = _Recorder()

            def act(i=[0]):
                i[0] += 1
                if i[0] == 3:  # one of the threads revokes instead of sending
                    e2ee_db.revoke_device(b["id"], b["devs"][1])
                    return "revoked"
                return self._post("/api/e2ee/dm/messages", a, body)

            with patch.object(e2ee_routes, "_schedule_ws_notify", rec):
                results = self._burst(act)
            answers = [r for r in results if r != "revoked"]
            codes = sorted(r.status_code for r in answers)
            stored = self._count("chat_dm_messages", "message_id", body["message_id"])
            self.assertIn(stored, (0, 1))
            if stored:
                # stored before the revocation: later duplicates get the original back, or the refusal
                # if they ran after it and before... never: a stored id is always answered with the original
                self.assertTrue(all(c == 200 for c in codes), codes)
                self.assertEqual(sum(1 for r in answers if r.json()["replayed"] is False), 1)
                self.assertEqual(len(rec.of("dm_ciphertext", body["message_id"])), 1)
            else:
                self.assertTrue(all(c == 422 for c in codes), codes)
                self.assertEqual(rec.events, [])

    # ------------------------------------------------------------------ 2D: device churn while sending
    def test_sends_revocations_registrations_and_a_reset_together(self):
        a, b = self._user(), self._user(devices=4)
        senders = [self._user() for _ in range(4)]
        state_lock = threading.Lock()
        active = list(b["devs"])
        revoked_done = {}          # device -> monotonic time its revocation had completed
        sends = []                 # (start time, device ids, outcome)
        errors = []
        stop = threading.Event()

        def sender(u):
            while not stop.is_set():
                with state_lock:
                    devs = list(active)
                if not devs:
                    time.sleep(0.005)
                    continue
                started = time.monotonic()
                try:
                    self._insert(u, b, devs)
                    sends.append((started, devs, "stored"))
                except e2ee_db.InvalidDmDevicesError:
                    sends.append((started, devs, "refused"))
                except Exception as exc:  # noqa: BLE001
                    errors.append(repr(exc)[:200])

        def churn():
            rng = random.Random(7)
            for step in range(24):
                time.sleep(0.01)
                try:
                    if step == 12:
                        e2ee_db.reset_all_user_devices_lost_keys(b["id"])
                        done = time.monotonic()
                        with state_lock:
                            for d in active:
                                revoked_done[d] = done
                            active.clear()
                    elif active and rng.random() < 0.5:
                        with state_lock:
                            d = rng.choice(active)
                        e2ee_db.revoke_device(b["id"], d)
                        done = time.monotonic()
                        with state_lock:
                            revoked_done[d] = done
                            if d in active:
                                active.remove(d)
                    else:
                        d = _dev()
                        e2ee_db.upsert_device_and_keys(b["id"], d, "new", _b64(32), _b64(32), None, None,
                                                       _b64(64), "{}", {}, [])
                        with state_lock:
                            active.append(d)
                except Exception as exc:  # noqa: BLE001
                    errors.append("churn: " + repr(exc)[:200])

        threads = [threading.Thread(target=sender, args=(u,), daemon=True) for u in senders]
        [t.start() for t in threads]
        churn()
        stop.set()
        [t.join(30) for t in threads]

        self.assertEqual(errors, [], "no deadlocks, no unexpected errors")
        self.assertGreater(sum(1 for s in sends if s[2] == "stored"), 0)
        for started, devs, outcome in sends:
            if outcome != "stored":
                continue
            late = [d for d in devs if d in revoked_done and revoked_done[d] < started]
            self.assertEqual(late, [], "stored for a device revoked before the send began")


class SqliteIntegrationConcurrencyTests(_ConcurrencyCases, _AppCase):
    pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresIntegrationConcurrencyTests(PostgresSchemaMixin, _ConcurrencyCases, _AppCase):
    def _raw_conn(self):
        import psycopg2

        conn = psycopg2.connect(PG_URL, **self.connect_kwargs)
        conn.autocommit = True
        self.addCleanup(conn.close)
        return conn

    def _advisory_locks(self):
        with self._raw_conn().cursor() as cur:
            cur.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory';")
            return cur.fetchone()[0]

    def test_refused_send_does_not_take_the_chat_lock(self):
        a, b = self._user(), self._user(devices=2)
        e2ee_db.revoke_device(b["id"], b["devs"][1])
        key = e2ee_db.seq_order_lock_key("dm", e2ee_db.make_dm_conversation_id(a["id"], b["id"]))
        holder = self._raw_conn()
        with holder.cursor() as cur:  # someone else is inside this chat's lock
            cur.execute("SELECT pg_advisory_lock(hashtext(%s));", (key,))

        started = time.monotonic()
        with self.assertRaises(e2ee_db.InvalidDmDevicesError):
            self._insert(a, b, b["devs"])  # includes the revoked device
        self.assertLess(time.monotonic() - started, 1.0, "refused at once, without waiting for the lock")

        out = {}
        t = threading.Thread(target=lambda: out.update(r=self._insert(a, b, [b["devs"][0]])), daemon=True)
        t.start()
        time.sleep(0.5)
        self.assertTrue(t.is_alive(), "a valid send waits for the chat lock")
        with holder.cursor() as cur:
            cur.execute("SELECT pg_advisory_unlock(hashtext(%s));", (key,))
        t.join(10)
        self.assertFalse(out["r"]["replayed"])
        self.assertEqual(self._advisory_locks(), 0)

    def test_sends_revocations_registrations_and_a_reset_together(self):
        super().test_sends_revocations_registrations_and_a_reset_together()
        time.sleep(0.2)
        self.assertEqual(self._advisory_locks(), 0, "no chat lock is left behind")


if __name__ == "__main__":
    unittest.main()
