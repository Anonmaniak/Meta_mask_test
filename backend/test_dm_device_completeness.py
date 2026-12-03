"""
A DM must reach every active device of its two members that can be encrypted to (Phase 2F, task 1).

Before: the app caches device lists for 20 s, so a device registered in that window was left out of
messages sent meanwhile, and the server stored them anyway: the new device never got them.
Now the DM insert also checks completeness, in the same statement as the device-ownership check: a
message that leaves out an active device of the sender or the recipient that has a fallback key or an
unused one-time key is refused with the same answer as a revoked device (422,
"invalid_device_ciphertexts"), listing it under "missing_device_ids". The app already refreshes its
lists once on that answer, re-encrypts and resends with the same id, so the new device gets the message
without waiting for the cache to expire, and without fetching the lists for every message.

Not required: a device that cannot be encrypted to (no fallback key and no unused one-time key), so it
can never block messages, and a device registered after the send was stored.

PostgresDeviceCompletenessTests repeats every case on a real PostgreSQL when ZYPHRA_TEST_POSTGRES_URL
points at a LOCAL server (a throwaway schema is used).
"""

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
from test_dm_device_ownership import CODE, _Notify
from test_e2ee_security import generate_signed_test_device
from test_payload_limits import PG_URL, PostgresSchemaMixin, _AppCase, _b64, _dev


class _CompletenessCases:
    # ------------------------------------------------------------------ helpers
    def _api_device(self, user):
        """Registers one more device for `user` through the API, with real-format keys (fallback key +
        one-time keys), as the app does."""
        dev = _dev()
        payload, _ = generate_signed_test_device(user["id"], dev)
        r = self.client.post("/api/e2ee/devices/register", json=payload, headers=user["h"])
        self.assertIn(r.status_code, (200, 201), r.text)
        user["devs"].append(dev)
        return dev

    def _send(self, a, b, device_ids, mid=None):
        body = self._dm_body(a, b, mid or self._mid(), {d: {"message_type": 1, "ciphertext_b64": _b64()} for d in device_ids})
        notify = _Notify()
        with patch.object(e2ee_routes, "_schedule_ws_notify", notify):
            r = self._post("/api/e2ee/dm/messages", a, body)
        return r, body["message_id"], notify.events

    def _stored(self, mid):
        return self._count("chat_dm_messages", "message_id", mid)

    def _refused(self, r, mid, invalid=(), missing=()):
        self.assertEqual(r.status_code, 422, r.text[:400])
        detail = r.json()["detail"]
        self.assertEqual(detail["code"], CODE)
        self.assertEqual(detail["invalid_device_ids"], sorted(invalid))
        self.assertEqual(detail["missing_device_ids"], sorted(missing))
        self.assertEqual(self._stored(mid), 0)

    def _all(self, *users):
        return [d for u in users for d in u["devs"]]

    # ------------------------------------------------------------------ 1. new device, then a DM at once
    def test_new_device_then_immediate_dm_is_refused_then_reaches_it(self):
        a, b = self._user(), self._user()
        cached = self._all(a, b)                 # the sender's list, fetched a moment ago
        new_dev = self._api_device(b)            # Bob signs in on a new device
        r, mid, events = self._send(a, b, cached)
        self._refused(r, mid, missing=[new_dev])
        self.assertEqual(events, [])
        r, _, events = self._send(a, b, self._all(a, b), mid)   # the app: fresh lists, same id
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["replayed"])
        self.assertEqual(len(events), 1)
        feed = self.client.get(f"/api/e2ee/dm/messages?peer_user_id={a['id']}&device_id={new_dev}", headers=b["h"]).json()
        self.assertEqual([m["message_id"] for m in feed["messages"]], [mid])
        self.assertEqual(list(feed["messages"][0]["device_ciphertexts"]), [new_dev])

    def test_senders_own_new_device_is_required_too(self):
        a, b = self._user(), self._user()
        cached = self._all(a, b)
        sibling = self._api_device(a)
        r, mid, _ = self._send(a, b, cached)
        self._refused(r, mid, missing=[sibling])
        r, _, _ = self._send(a, b, self._all(a, b), mid)
        self.assertEqual(r.status_code, 200, r.text)

    # ------------------------------------------------------------------ 2. several devices register at once
    def test_devices_registering_concurrently(self):
        a, b = self._user(), self._user()
        cached = self._all(a, b)
        gate = threading.Barrier(4)
        new, errors = [], []

        def register():
            gate.wait()
            try:
                dev = _dev()
                payload, _ = generate_signed_test_device(b["id"], dev)
                r = self.client.post("/api/e2ee/devices/register", json=payload, headers=b["h"])
                (new if r.status_code in (200, 201) else errors).append(dev if r.status_code in (200, 201) else r.text)
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))

        threads = [threading.Thread(target=register, daemon=True) for _ in range(4)]
        [t.start() for t in threads]
        [t.join(20) for t in threads]
        self.assertEqual(errors, [])
        r, mid, _ = self._send(a, b, cached)
        self._refused(r, mid, missing=new)
        r, _, _ = self._send(a, b, cached + new, mid)
        self.assertEqual(r.status_code, 200, r.text)

    def test_sends_racing_registrations_never_leave_out_a_finished_one(self):
        """Every stored message names every device whose registration had finished before the send began."""
        a, b = self._user(), self._user()
        lock = threading.Lock()
        known = list(self._all(a, b))
        registered_at = {}
        sends, errors = [], []
        stop = threading.Event()

        def sender():
            while not stop.is_set():
                with lock:
                    devs = list(known)
                started = time.monotonic()
                try:
                    stored = e2ee_db.insert_dm_ciphertext(
                        message_id=self._mid(), sender_user_id=a["id"], sender_device_id=a["dev"],
                        sender_curve25519_key=_b64(32), sender_ed25519_key=_b64(32), recipient_user_id=b["id"],
                        protocol=e2ee_routes.OLM_PROTOCOL_ID,
                        device_ciphertexts={d: {"message_type": 1, "ciphertext_b64": _b64()} for d in devs})
                    sends.append((started, devs, stored["seq"]))
                except e2ee_db.InvalidDmDevicesError:
                    pass
                except Exception as exc:  # noqa: BLE001
                    errors.append(repr(exc)[:200])

        threads = [threading.Thread(target=sender, daemon=True) for _ in range(3)]
        [t.start() for t in threads]
        for _ in range(6):
            time.sleep(0.02)
            dev = _dev()
            payload, _ = generate_signed_test_device(b["id"], dev)
            e2ee_db.upsert_device_and_keys(b["id"], dev, payload["device_label"], payload["ed25519_identity_key"],
                                           payload["curve25519_identity_key"], payload.get("fallback_key_id"),
                                           payload.get("fallback_public_key"), payload["bundle_signature"],
                                           "{}", payload.get("one_time_keys") or {}, [])
            done = time.monotonic()
            with lock:
                registered_at[dev] = done
                known.append(dev)
        time.sleep(0.05)
        stop.set()
        [t.join(20) for t in threads]
        self.assertEqual(errors, [])
        self.assertTrue(sends)
        for started, devs, _ in sends:
            late = [d for d, t in registered_at.items() if t < started and d not in devs]
            self.assertEqual(late, [], "stored without a device that was already registered")

    # ------------------------------------------------------------------ 3. revocation, then a DM at once
    def test_revocation_then_immediate_dm(self):
        a, b = self._user(), self._user(devices=2)
        cached = self._all(a, b)
        e2ee_db.revoke_device(b["id"], b["devs"][1])
        r, mid, _ = self._send(a, b, cached)
        self._refused(r, mid, invalid=[b["devs"][1]])
        r, _, _ = self._send(a, b, [a["dev"], b["devs"][0]], mid)
        self.assertEqual(r.status_code, 200, r.text)

    # ------------------------------------------------------------------ 4. stale cache: one refusal names all
    def test_stale_list_with_a_revoked_and_a_new_device_is_refused_once_with_both(self):
        a, b = self._user(), self._user(devices=2)
        cached = self._all(a, b)
        e2ee_db.revoke_device(b["id"], b["devs"][1])
        new_dev = self._api_device(b)
        r, mid, _ = self._send(a, b, cached)
        self._refused(r, mid, invalid=[b["devs"][1]], missing=[new_dev])
        fresh = [a["dev"], b["devs"][0], new_dev]
        r, _, _ = self._send(a, b, fresh, mid)
        self.assertEqual(r.status_code, 200, r.text)

    # ------------------------------------------------------------------ 5. offline sender, back after a registration
    def test_sender_back_online_after_a_registration_reaches_the_new_device(self):
        """The sender's lists were fetched before it went offline; meanwhile the recipient registered a
        device. Its first send after reconnecting is refused once and reaches the device on the resend."""
        a, b = self._user(), self._user()
        r, _, _ = self._send(a, b, self._all(a, b))
        self.assertEqual(r.status_code, 200)
        cached = self._all(a, b)                  # ... sender goes offline here
        new_dev = self._api_device(b)
        r, mid, _ = self._send(a, b, cached)      # ... and is back
        self._refused(r, mid, missing=[new_dev])
        r, _, _ = self._send(a, b, self._all(a, b), mid)
        self.assertEqual(r.status_code, 200, r.text)

    # ------------------------------------------------------------------ what completeness does not require
    def test_device_that_cannot_be_encrypted_to_never_blocks_messages(self):
        """No fallback key and no unused one-time key: the app cannot build a session for it, so it is
        not required (otherwise every message to its owner would fail)."""
        a, b = self._user(), self._user()
        keyless = _dev()
        e2ee_db.upsert_device_and_keys(b["id"], keyless, "no keys", _b64(32), _b64(32), None, None, _b64(64), "{}", {}, [])
        r, mid, _ = self._send(a, b, self._all(a, b))
        self.assertEqual(r.status_code, 200, r.text)
        # it may still be named (it is active): a sender that does have a session with it
        r, _, _ = self._send(a, b, self._all(a, b) + [keyless])
        self.assertEqual(r.status_code, 200, r.text)

    def test_device_with_only_a_fallback_key_left_is_required(self):
        a, b = self._user(), self._user(devices=2)
        cached = [a["dev"], b["devs"][0]]
        for _ in range(4):  # use up every one-time key of the second device: its fallback key remains
            e2ee_db.claim_one_time_prekey_for_device(b["devs"][1])
        r, mid, _ = self._send(a, b, cached)
        self._refused(r, mid, missing=[b["devs"][1]])

    def test_retry_of_a_stored_message_still_replays_after_a_new_registration(self):
        a, b = self._user(), self._user()
        r, mid, _ = self._send(a, b, self._all(a, b))
        self.assertEqual(r.status_code, 200)
        self._api_device(b)
        r, _, events = self._send(a, b, [a["dev"], b["devs"][0]], mid)   # lost answer: same message again
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["replayed"])
        self.assertEqual(events, [])

    def test_unchanged_device_sets_are_accepted_on_the_first_try(self):
        a, b = self._user(devices=2), self._user(devices=3)
        for _ in range(3):
            r, _, _ = self._send(a, b, self._all(a, b))
            self.assertEqual(r.status_code, 200, r.text)


class SqliteDeviceCompletenessTests(_CompletenessCases, _AppCase):
    pass


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresDeviceCompletenessTests(PostgresSchemaMixin, _CompletenessCases, _AppCase):
    pass


if __name__ == "__main__":
    unittest.main()
