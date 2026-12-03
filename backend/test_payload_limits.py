"""
Request-body size limits and encrypted-payload validation (Phase 2D).

* RequestBodyLimitMiddleware (app.py) rejects a body above its route's limit with 413 before the app
  reads it: no JSON parsing, no sign-in check, no database work. Limits: 8 MiB for the two file
  uploads, 4 MiB for DM sends, group message sends and group commits, 1 MiB for everything else.
  Bytes are counted as they arrive, so a chunked body (no Content-Length) is limited too.
* A DM's device_ciphertexts holds at most MAX_DM_DEVICE_CIPHERTEXTS entries, every key is a
  well-formed device id, and each entry has strictly typed fields (no "1" for 1, no true for 1).
* Legitimate large messages, multi-device DMs, big group commits and 5 MiB files still go through.

The PostgresPayloadTests class repeats the database-facing cases on a real PostgreSQL when
ZYPHRA_TEST_POSTGRES_URL points at a LOCAL server (a throwaway schema is created and dropped), e.g.
    ZYPHRA_TEST_POSTGRES_URL="postgresql://postgres@localhost:5432/postgres" python -m unittest test_payload_limits
"""

import asyncio
import base64
import hashlib
import json
import os
import secrets
import socket
import sys
import threading
import time
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from fastapi.testclient import TestClient

import auth_cache
import chat_db
import e2ee_db
import e2ee_routes
import platform_db
import public_attachments_db
from app import (
    MAX_BODY_BYTES_DEFAULT,
    MAX_BODY_BYTES_ENCRYPTED_SEND,
    MAX_BODY_BYTES_FILE_UPLOAD,
    RequestBodyLimitMiddleware,
    app,
    max_body_bytes_for,
)
from test_e2ee_security import generate_signed_test_device

MiB = 1024 * 1024
PG_URL = os.getenv("ZYPHRA_TEST_POSTGRES_URL", "").strip()


def _b64(n: int = 40) -> str:
    return base64.b64encode(secrets.token_bytes(n)).decode()


def _b64_chars(chars: int) -> str:
    """Valid base64 text of exactly `chars` characters (chars must be a multiple of 4)."""
    assert chars % 4 == 0
    return _b64(chars // 4 * 3)


def _exact(body: dict, size: int) -> bytes:
    """`body` as JSON, padded with trailing whitespace (still valid JSON) to exactly `size` bytes."""
    raw = json.dumps(body).encode()
    assert len(raw) <= size, (len(raw), size)
    return raw + b" " * (size - len(raw))


def _dev() -> str:
    return "dev_" + secrets.token_hex(8)


# ============================================================================
# 1. The middleware on its own (raw ASGI): what it reads and what it passes on
# ============================================================================
class _SpyApp:
    """An inner ASGI app that reads the whole body and records it."""

    def __init__(self):
        self.calls = 0
        self.body = None
        self.extra_receive = None

    async def __call__(self, scope, receive, send):
        self.calls += 1
        if scope["type"] == "http":
            chunks = []
            while True:
                m = await receive()
                chunks.append(m.get("body", b""))
                if not m.get("more_body"):
                    break
            self.body = b"".join(chunks)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})


def _scope(path="/api/e2ee/auth/challenge", headers=None, kind="http"):
    return {
        "type": kind, "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
        "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
        "root_path": "", "headers": headers or [], "client": ("127.0.0.1", 1), "server": ("testserver", 80),
    }


def _drive(scope, chunks, inner=None, then=None):
    """Runs the middleware. `chunks` are the body pieces the client sends; `then` is what receive()
    returns after them. Returns (inner app, sent messages, number of receive() calls)."""
    inner = inner or _SpyApp()
    mw = RequestBodyLimitMiddleware(inner)
    queue = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)]
    sent, calls = [], [0]

    async def receive():
        calls[0] += 1
        if queue:
            return queue.pop(0)
        return then or {"type": "http.disconnect"}

    async def send(m):
        sent.append(m)

    asyncio.run(mw(scope, receive, send))
    return inner, sent, calls[0]


def _status(sent):
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


def _json_body(sent):
    return json.loads(b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body"))


class LimitTableTests(unittest.TestCase):
    def test_route_limits(self):
        self.assertEqual(MAX_BODY_BYTES_DEFAULT, 1 * MiB)
        self.assertEqual(MAX_BODY_BYTES_ENCRYPTED_SEND, 4 * MiB)
        self.assertEqual(MAX_BODY_BYTES_FILE_UPLOAD, 8 * MiB)
        cases = {
            "/api/e2ee/attachments": 8 * MiB,
            "/api/e2ee/attachments/": 8 * MiB,
            "/api/platform/public-chat/attachments": 8 * MiB,
            "/api/e2ee/dm/messages": 4 * MiB,
            "/api/e2ee/dm/messages/": 4 * MiB,
            "/api/e2ee/groups/grp_abc123/messages": 4 * MiB,
            "/api/e2ee/groups/grp_abc123/commits": 4 * MiB,
            # Everything else, including look-alikes, gets the default.
            "/api/e2ee/groups/grp_abc123/messages/extra": 1 * MiB,
            "/api/e2ee/groups//messages": 1 * MiB,
            "/api/e2ee/attachments/att_123": 1 * MiB,
            "/api/e2ee/devices/register": 1 * MiB,
            "/api/platform/public-chat/messages": 1 * MiB,
            "/api/chat/send": 1 * MiB,
            "/": 1 * MiB,
            "": 1 * MiB,
        }
        for path, limit in cases.items():
            self.assertEqual(max_body_bytes_for(path), limit, path)


class BodyLimitAsgiTests(unittest.TestCase):
    LIMIT = MAX_BODY_BYTES_DEFAULT

    def test_content_length_at_limit_passes_body_through_untouched(self):
        body = secrets.token_bytes(self.LIMIT)
        inner, sent, _ = _drive(_scope(headers=[(b"content-length", str(self.LIMIT).encode())]), [body])
        self.assertEqual(inner.calls, 1)
        self.assertEqual(inner.body, body)
        self.assertEqual(_status(sent), 200)

    def test_content_length_over_limit_is_rejected_without_reading_the_body(self):
        inner, sent, receive_calls = _drive(
            _scope(headers=[(b"content-length", str(self.LIMIT + 1).encode())]), [b"x" * (self.LIMIT + 1)]
        )
        self.assertEqual(inner.calls, 0, "the app must not run")
        self.assertEqual(receive_calls, 0, "not one byte of the body is read")
        self.assertEqual(_status(sent), 413)
        data = _json_body(sent)
        self.assertEqual(data["error"], "Payload Too Large")
        self.assertEqual(data["status_code"], 413)
        self.assertEqual(data["max_bytes"], self.LIMIT)
        self.assertEqual(data["path"], "/api/e2ee/auth/challenge")
        self.assertIn("1 MiB", data["detail"])
        self.assertIn("timestamp", data)
        headers = dict(next(m for m in sent if m["type"] == "http.response.start")["headers"])
        self.assertEqual(headers[b"connection"], b"close")
        self.assertEqual(headers[b"content-type"], b"application/json")
        self.assertEqual(headers[b"x-content-type-options"], b"nosniff")

    def test_huge_declared_content_length_is_rejected(self):
        inner, sent, _ = _drive(_scope(headers=[(b"content-length", b"99999999999999999999")]), [b""])
        self.assertEqual((inner.calls, _status(sent)), (0, 413))

    def test_malformed_content_length_is_400(self):
        for bad in (b"abc", b"-1", b"1e3", b"", b"12 34", b"0x10", b"+5"):
            inner, sent, calls = _drive(_scope(headers=[(b"content-length", bad)]), [b"{}"])
            self.assertEqual((inner.calls, calls, _status(sent)), (0, 0, 400), bad)
            data = _json_body(sent)
            self.assertEqual((data["error"], data["status_code"]), ("Bad Request", 400))

    def test_chunked_body_within_limit_is_replayed_in_full(self):
        pieces = [secrets.token_bytes(300_000) for _ in range(3)] + [secrets.token_bytes(self.LIMIT - 900_000)]
        inner, sent, _ = _drive(_scope(), pieces)
        self.assertEqual(inner.calls, 1)
        self.assertEqual(inner.body, b"".join(pieces))
        self.assertEqual(len(inner.body), self.LIMIT)
        self.assertEqual(_status(sent), 200)

    def test_chunked_body_over_limit_is_rejected_as_soon_as_it_crosses(self):
        pieces = [b"x" * (MiB // 2)] * 10  # 5 MiB sent in 512 KiB pieces
        inner, sent, receive_calls = _drive(_scope(), pieces)
        self.assertEqual(inner.calls, 0)
        self.assertEqual(_status(sent), 413)
        self.assertEqual(receive_calls, 3, "reading stops at the first piece that crosses 1 MiB")

    def test_chunked_one_byte_over_is_rejected(self):
        inner, sent, _ = _drive(_scope(), [b"x" * self.LIMIT, b"y"])
        self.assertEqual((inner.calls, _status(sent)), (0, 413))

    def test_after_the_replayed_body_receive_goes_to_the_client(self):
        class _ReadTwice(_SpyApp):
            async def __call__(self, scope, receive, send):
                await super().__call__(scope, receive, send)
                self.extra_receive = await receive()

        inner, _, _ = _drive(_scope(), [b"{}"], inner=_ReadTwice())
        self.assertEqual(inner.body, b"{}")
        self.assertEqual(inner.extra_receive, {"type": "http.disconnect"})

    def test_client_disconnect_while_buffering_ends_quietly(self):
        inner = _SpyApp()
        mw = RequestBodyLimitMiddleware(inner)
        sent = []
        msgs = [{"type": "http.request", "body": b"x" * 10, "more_body": True}, {"type": "http.disconnect"}]

        async def receive():
            return msgs.pop(0)

        async def send(m):
            sent.append(m)

        asyncio.run(mw(_scope(), receive, send))
        self.assertEqual((inner.calls, sent), (0, []))

    def test_websocket_and_lifespan_pass_straight_through(self):
        for kind in ("websocket", "lifespan"):
            seen = []

            async def inner(scope, receive, send):
                seen.append(scope["type"])

            asyncio.run(RequestBodyLimitMiddleware(inner)(_scope(kind=kind), None, None))
            self.assertEqual(seen, [kind])

    def test_limit_depends_on_route(self):
        for path, limit in (("/api/e2ee/dm/messages", 4 * MiB), ("/api/e2ee/attachments", 8 * MiB)):
            inner, sent, _ = _drive(_scope(path, [(b"content-length", str(limit).encode())]), [b"x" * limit])
            self.assertEqual((inner.calls, _status(sent)), (1, 200), path)
            inner, sent, _ = _drive(_scope(path, [(b"content-length", str(limit + 1).encode())]), [b""])
            self.assertEqual((inner.calls, _status(sent)), (0, 413), path)
            self.assertEqual(_json_body(sent)["max_bytes"], limit)


# ============================================================================
# 2. Through the whole app, with real routes and a database
# ============================================================================
class _AppCase(unittest.TestCase):
    """Users, devices, groups and row counts through the real API (SQLite unless a subclass swaps it)."""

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
        platform_db.update_platform_settings(
            {"platform_entry_fee_usd": 0, "use_live_eth_price": False, "eth_usd_price": 2500.0},
            actor_user_id="test_setup",
        )

    # ------------------------------------------------------------------ helpers
    def _user(self, devices=1):
        wallet = "0x" + secrets.token_hex(20)
        user, _ = e2ee_db.get_or_create_user_for_wallet(wallet)
        exp = (e2ee_db.now_utc() + timedelta(hours=1)).isoformat()
        token, _ = e2ee_db.create_auth_session(user["user_id"], wallet, exp)
        h = {"Authorization": f"Bearer {token}"}
        devs = []
        for _ in range(devices):
            dev = _dev()
            payload, _ = generate_signed_test_device(user["user_id"], dev)
            r = self.client.post("/api/e2ee/devices/register", json=payload, headers=h)
            self.assertIn(r.status_code, (200, 201), r.text)
            devs.append(dev)
        return {"id": user["user_id"], "h": h, "dev": devs[0], "devs": devs}

    @staticmethod
    def _mid():
        return "emsg_" + secrets.token_hex(12)

    @staticmethod
    def _extra_device(user):
        """Registers one more active device for `user` straight in the database (fast; the API path is
        covered by _user)."""
        dev = _dev()
        e2ee_db.upsert_device_and_keys(user["id"], dev, "extra", _b64(32), _b64(32), None, None, _b64(64), "{}", {}, [])
        return dev

    def _dm_body(self, a, b, mid=None, cts=None):
        return {
            "message_id": mid or self._mid(),
            "recipient_user_id": b["id"],
            "sender_device_id": a["dev"],
            "protocol": e2ee_routes.OLM_PROTOCOL_ID,
            "device_ciphertexts": cts if cts is not None else {b["dev"]: {"message_type": 1, "ciphertext_b64": _b64()}},
            "attachment_ids": [],
        }

    def _post(self, path, user, body=None, raw=None, headers=None):
        h = dict(user["h"]) if user else {}
        h.update(headers or {})
        if raw is not None:
            h.setdefault("Content-Type", "application/json")
            return self.client.post(path, content=raw, headers=h)
        return self.client.post(path, json=body, headers=h)

    def _group(self, owner, *members):
        r = self._post("/api/e2ee/groups", owner, {
            "name": "Limits Group", "mls_group_id_b64": _b64(32), "creator_device_id": owner["dev"],
            "ciphersuite": e2ee_routes.MLS_CIPHERSUITE_ID, "visibility": "public",
        })
        self.assertEqual(r.status_code, 200, r.text)
        gid = r.json()["group"]["group_id"]
        for m in members:
            r = self._add(owner, gid, m)
            self.assertEqual(r.status_code, 200, r.text)
        return gid

    def _add(self, owner, gid, member, welcome_chars=160, tree_chars=0):
        """A real add commit for every device of `member`, with Welcome / ratchet tree of the given size."""
        r = self._post(f"/api/platform/groups/{gid}/join-request", member)
        self.assertEqual(r.status_code, 200, r.text)
        body = {
            "committer_device_id": owner["dev"], "expected_epoch": self._epoch(gid), "commit_type": "add",
            "mls_commit_b64": _b64(96),
            "added_members": [{"user_id": member["id"], "device_id": d, "role": "member"} for d in member["devs"]],
            "welcomes": [
                {"target_user_id": member["id"], "target_device_id": d, "mls_welcome_b64": _b64_chars(welcome_chars),
                 **({"ratchet_tree_b64": _b64_chars(tree_chars)} if tree_chars else {})}
                for d in member["devs"]
            ],
        }
        return self._post(f"/api/e2ee/groups/{gid}/commits", owner, body)

    def _epoch(self, gid):
        auth_cache.invalidate_all()
        return int(e2ee_db.get_mls_group(gid)["current_epoch"])

    def _gmsg_body(self, sender, gid, ciphertext=None, mid=None):
        return {
            "message_id": mid or self._mid(), "sender_device_id": sender["dev"], "epoch": self._epoch(gid),
            "mls_ciphertext_b64": ciphertext or _b64(), "mention_user_ids": [], "attachment_ids": [],
        }

    @staticmethod
    def _count(table, where_col=None, value=None):
        sql = f"SELECT COUNT(*) FROM {table}" + (f" WHERE {where_col} = %s" if where_col else "")
        args = (value,) if where_col else ()
        if e2ee_db._is_pg():
            conn = chat_db._pg_pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.execute(sql, args)
                    n = cur.fetchone()[0]
                conn.commit()
            finally:
                chat_db._pg_pool.putconn(conn)
            return int(n)
        with chat_db._sqlite_lock:
            return int(chat_db._sqlite_conn.execute(sql.replace("%s", "?"), args).fetchone()[0])

    def _assert_413(self, r, limit, path):
        self.assertEqual(r.status_code, 413, r.text[:300])
        data = r.json()
        self.assertEqual(data["error"], "Payload Too Large")
        self.assertEqual(data["status_code"], 413)
        self.assertEqual(data["max_bytes"], limit)
        self.assertEqual(data["path"], path)

    def _assert_422(self, r, *loc_parts):
        self.assertEqual(r.status_code, 422, r.text[:500])
        data = r.json()
        self.assertEqual(data["error"], "Validation Error")
        self.assertEqual(data["status_code"], 422)
        if loc_parts:
            locs = [[str(p) for p in d["loc"]] for d in data["detail"]]
            self.assertTrue(any(all(str(p) in loc for p in loc_parts) for loc in locs), (loc_parts, locs))


class _PayloadCases:
    """Database-facing cases, run on SQLite and (when configured) on PostgreSQL."""

    # ------------------------------------------------------------------ body-size boundaries on real routes
    def test_default_route_exactly_at_and_just_over_1_mib(self):
        uid = self._user()
        dev = _dev()
        payload, _ = generate_signed_test_device(uid["id"], dev)
        r = self._post("/api/e2ee/devices/register", uid, raw=_exact(payload, MAX_BODY_BYTES_DEFAULT))
        self.assertIn(r.status_code, (200, 201), r.text[:300])
        dev2 = _dev()
        payload2, _ = generate_signed_test_device(uid["id"], dev2)
        r = self._post("/api/e2ee/devices/register", uid, raw=_exact(payload2, MAX_BODY_BYTES_DEFAULT + 1))
        self._assert_413(r, MAX_BODY_BYTES_DEFAULT, "/api/e2ee/devices/register")
        self.assertEqual(self._count("chat_devices", "device_id", dev2), 0)

    def test_dm_exactly_at_4_mib_is_stored_and_one_byte_more_is_413(self):
        a, b = self._user(), self._user()
        mid = self._mid()
        body = self._dm_body(a, b, mid, {b["dev"]: {"message_type": 1, "ciphertext_b64": _b64_chars(65536)}})
        r = self._post("/api/e2ee/dm/messages", a, raw=_exact(body, MAX_BODY_BYTES_ENCRYPTED_SEND))
        self.assertEqual(r.status_code, 200, r.text[:300])
        self.assertEqual(self._count("chat_dm_messages", "message_id", mid), 1)

        mid2 = self._mid()
        body["message_id"] = mid2
        with patch.object(e2ee_db, "insert_dm_ciphertext", wraps=e2ee_db.insert_dm_ciphertext) as ins:
            r = self._post("/api/e2ee/dm/messages", a, raw=_exact(body, MAX_BODY_BYTES_ENCRYPTED_SEND + 1))
            r_chunked = self._post("/api/e2ee/dm/messages", a,
                                   raw=iter([_exact(body, MAX_BODY_BYTES_ENCRYPTED_SEND + 1)]))
        self._assert_413(r, MAX_BODY_BYTES_ENCRYPTED_SEND, "/api/e2ee/dm/messages")
        self._assert_413(r_chunked, MAX_BODY_BYTES_ENCRYPTED_SEND, "/api/e2ee/dm/messages")
        ins.assert_not_called()
        self.assertEqual(self._count("chat_dm_messages", "message_id", mid2), 0)

    def test_oversized_dm_is_rejected_before_sign_in_but_sign_in_is_still_required(self):
        a, b = self._user(), self._user()
        body = self._dm_body(a, b)
        r = self._post("/api/e2ee/dm/messages", None, raw=_exact(body, MAX_BODY_BYTES_ENCRYPTED_SEND + 1))
        self._assert_413(r, MAX_BODY_BYTES_ENCRYPTED_SEND, "/api/e2ee/dm/messages")
        r = self._post("/api/e2ee/dm/messages", None, raw=_exact(body, MAX_BODY_BYTES_ENCRYPTED_SEND))
        self.assertIn(r.status_code, (401, 403), r.text[:300])
        self.assertEqual(self._count("chat_dm_messages", "message_id", body["message_id"]), 0)

    def test_group_message_at_and_over_4_mib(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        body = self._gmsg_body(a, gid, ciphertext=_b64_chars(131072))  # the model's largest ciphertext
        r = self._post(f"/api/e2ee/groups/{gid}/messages", a, raw=_exact(body, MAX_BODY_BYTES_ENCRYPTED_SEND))
        self.assertEqual(r.status_code, 200, r.text[:300])
        self.assertEqual(self._count("chat_group_messages", "message_id", body["message_id"]), 1)

        body2 = self._gmsg_body(a, gid, ciphertext=_b64_chars(131072))
        path = f"/api/e2ee/groups/{gid}/messages"
        r = self._post(path, a, raw=_exact(body2, MAX_BODY_BYTES_ENCRYPTED_SEND + 1))
        self._assert_413(r, MAX_BODY_BYTES_ENCRYPTED_SEND, path)
        self.assertEqual(self._count("chat_group_messages", "message_id", body2["message_id"]), 0)

    def test_group_ciphertext_over_model_limit_is_422(self):
        a, m = self._user(), self._user()
        gid = self._group(a, m)
        body = self._gmsg_body(a, gid, ciphertext=_b64_chars(131072 + 4))
        r = self._post(f"/api/e2ee/groups/{gid}/messages", a, body)
        self._assert_422(r, "mls_ciphertext_b64")
        self.assertEqual(self._count("chat_group_messages", "message_id", body["message_id"]), 0)

    def test_large_multi_device_group_commit_goes_through(self):
        """Adding a 3-device member with 200 KB Welcomes and ratchet trees: ~1.2 MB, more than the
        1 MiB default, which is why commits get the 4 MiB limit."""
        a, m = self._user(), self._user(devices=3)
        gid = self._group(a)
        epoch = self._epoch(gid)
        r = self._add(a, gid, m, welcome_chars=200_000, tree_chars=200_000)
        self.assertEqual(r.status_code, 200, r.text[:300])
        self.assertEqual(self._epoch(gid), epoch + 1)

    def test_oversized_group_commit_is_413_and_epoch_unchanged(self):
        a, m = self._user(), self._user(devices=3)
        gid = self._group(a)
        epoch = self._epoch(gid)
        self.assertEqual(self._post(f"/api/platform/groups/{gid}/join-request", m).status_code, 200)
        body = {
            "committer_device_id": a["dev"], "expected_epoch": epoch, "commit_type": "add",
            "mls_commit_b64": _b64(96),
            "added_members": [{"user_id": m["id"], "device_id": d, "role": "member"} for d in m["devs"]],
            "welcomes": [{"target_user_id": m["id"], "target_device_id": d, "mls_welcome_b64": _b64_chars(262144),
                          "ratchet_tree_b64": _b64_chars(262144)} for d in m["devs"]] * 3,
        }
        path = f"/api/e2ee/groups/{gid}/commits"
        r = self._post(path, a, raw=json.dumps(body).encode())
        self.assertGreater(len(json.dumps(body)), MAX_BODY_BYTES_ENCRYPTED_SEND)
        self._assert_413(r, MAX_BODY_BYTES_ENCRYPTED_SEND, path)
        self.assertEqual(self._epoch(gid), epoch)

    # ------------------------------------------------------------------ device_ciphertexts
    def test_dm_to_every_device_of_both_users(self):
        a, b = self._user(devices=3), self._user(devices=4)
        cts = {d: {"message_type": 0, "ciphertext_b64": _b64_chars(17_000 // 4 * 4)} for d in a["devs"][1:] + b["devs"]}
        mid = self._mid()
        r = self._post("/api/e2ee/dm/messages", a, self._dm_body(a, b, mid, cts))
        self.assertEqual(r.status_code, 200, r.text[:300])
        self.assertEqual(self._count("chat_dm_messages", "message_id", mid), 1)

    def test_256_device_entries_are_accepted_257_are_not(self):
        a, b = self._user(), self._user()
        limit = e2ee_routes.MAX_DM_DEVICE_CIPHERTEXTS
        self.assertEqual(limit, 256)
        # Entries must be all active devices of the two members: a's sending device + b's 255.
        devices = [a["dev"], b["dev"]] + [self._extra_device(b) for _ in range(limit - 2)]
        # 256 entries of 12 KB: ~3.1 MB, inside the 4 MiB body limit.
        cts = {d: {"message_type": 1, "ciphertext_b64": _b64_chars(12_000)} for d in devices}
        mid = self._mid()
        r = self._post("/api/e2ee/dm/messages", a, self._dm_body(a, b, mid, cts))
        self.assertEqual(r.status_code, 200, r.text[:300])
        self.assertEqual(self._count("chat_dm_messages", "message_id", mid), 1)

        cts[self._extra_device(b)] = {"message_type": 1, "ciphertext_b64": _b64()}  # a real 257th
        mid2 = self._mid()
        r = self._post("/api/e2ee/dm/messages", a, self._dm_body(a, b, mid2, cts))
        self._assert_422(r, "device_ciphertexts")
        self.assertEqual(self._count("chat_dm_messages", "message_id", mid2), 0)

    def test_thousands_of_tiny_entries_are_rejected(self):
        a, b = self._user(), self._user()
        cts = {_dev(): {"message_type": 1, "ciphertext_b64": _b64(18)} for _ in range(5000)}  # ~0.4 MB
        body = self._dm_body(a, b, cts=cts)
        r = self._post("/api/e2ee/dm/messages", a, body)
        self._assert_422(r, "device_ciphertexts")
        self.assertEqual(self._count("chat_dm_messages", "message_id", body["message_id"]), 0)

    def test_entry_ciphertext_at_and_over_its_limit(self):
        a, b = self._user(), self._user()
        ok = self._dm_body(a, b, cts={b["dev"]: {"message_type": 1, "ciphertext_b64": _b64_chars(65536)}})
        self.assertEqual(self._post("/api/e2ee/dm/messages", a, ok).status_code, 200)
        for chars in (65537, 65540, 200_000):
            text = (_b64_chars(chars // 4 * 4) + "AAAA")[:chars]
            body = self._dm_body(a, b, cts={b["dev"]: {"message_type": 1, "ciphertext_b64": text}})
            r = self._post("/api/e2ee/dm/messages", a, body)
            self._assert_422(r, "device_ciphertexts", "ciphertext_b64")
            self.assertEqual(self._count("chat_dm_messages", "message_id", body["message_id"]), 0)
        short = self._dm_body(a, b, cts={b["dev"]: {"message_type": 1, "ciphertext_b64": "QUJD"}})
        self._assert_422(self._post("/api/e2ee/dm/messages", a, short), "ciphertext_b64")

    def test_bad_device_id_keys_are_rejected(self):
        a, b = self._user(), self._user()
        bad_keys = [
            "", "dev_", "dev_short", "device_abcdefgh", "DEV_abcdefgh", "dev_" + "a" * 49,
            "dev_abcdefgh\n", "dev_abc defgh", "dev_abcdefgh;", "dev_абвгдежз", "../dev_abcdefgh",
        ]
        for key in bad_keys:
            body = self._dm_body(a, b, cts={key: {"message_type": 1, "ciphertext_b64": _b64()}})
            r = self._post("/api/e2ee/dm/messages", a, body)
            self._assert_422(r, "device_ciphertexts")
            self.assertEqual(self._count("chat_dm_messages", "message_id", body["message_id"]), 0, repr(key))
        # One bad key among good ones still rejects the whole message.
        cts = {b["dev"]: {"message_type": 1, "ciphertext_b64": _b64()}, "nope": {"message_type": 1, "ciphertext_b64": _b64()}}
        self._assert_422(self._post("/api/e2ee/dm/messages", a, self._dm_body(a, b, cts=cts)), "device_ciphertexts")

    def test_wrong_types_are_rejected(self):
        a, b = self._user(), self._user()
        good_ct = _b64()
        bad_entries = [
            {"message_type": "1", "ciphertext_b64": good_ct},
            {"message_type": 1.0, "ciphertext_b64": good_ct},
            {"message_type": True, "ciphertext_b64": good_ct},
            {"message_type": None, "ciphertext_b64": good_ct},
            {"message_type": 2, "ciphertext_b64": good_ct},
            {"message_type": -1, "ciphertext_b64": good_ct},
            {"message_type": 1, "ciphertext_b64": 12345678901234567890123456},
            {"message_type": 1, "ciphertext_b64": [good_ct]},
            {"message_type": 1, "ciphertext_b64": None},
            {"message_type": 1, "ciphertext_b64": {"b64": good_ct}},
            {"message_type": 1},
            {"ciphertext_b64": good_ct},
            {"message_type": 1, "ciphertext_b64": good_ct, "extra": "x"},
            good_ct,
            [1, good_ct],
            None,
        ]
        for entry in bad_entries:
            body = self._dm_body(a, b, cts={b["dev"]: entry})
            r = self._post("/api/e2ee/dm/messages", a, body)
            self._assert_422(r, "device_ciphertexts")
            self.assertEqual(self._count("chat_dm_messages", "message_id", body["message_id"]), 0, repr(entry))
        for cts in ([], [{"message_type": 1, "ciphertext_b64": good_ct}], "x", 5, None):
            body = self._dm_body(a, b)
            body["device_ciphertexts"] = cts
            self._assert_422(self._post("/api/e2ee/dm/messages", a, body), "device_ciphertexts")
        body = self._dm_body(a, b)
        del body["device_ciphertexts"]
        self._assert_422(self._post("/api/e2ee/dm/messages", a, body), "device_ciphertexts")

    def test_empty_device_ciphertexts_keeps_its_existing_400(self):
        a, b = self._user(), self._user()
        r = self._post("/api/e2ee/dm/messages", a, self._dm_body(a, b, cts={}))
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("cannot be empty", r.json()["detail"])

    def test_malformed_base64_entries_are_422_not_stored(self):
        """Before Phase 2D: stray characters were silently dropped by the decoder (junk stored) and
        undecodable text raised an unhandled error (500)."""
        a, b = self._user(), self._user()
        bad = [
            "!" * 40,                                  # nothing but non-base64 characters
            "QUJD QUJD QUJD QUJD QUJD QUJD",           # spaces
            "QUJD\nQUJDQUJDQUJDQUJDQUJD",              # newline
            "QUJDQUJDQUJDQUJDQUJDQUJD====",            # too much padding
            "QUJD=QUJDQUJDQUJDQUJDQUJD",               # padding in the middle
            "A" * 25,                                  # cannot be decoded (was a 500)
            "QUJDQUJDQUJDQUJDQUJDQUJD\u00e9",           # non-ASCII
        ]
        for ct in bad:
            body = self._dm_body(a, b, cts={b["dev"]: {"message_type": 1, "ciphertext_b64": ct}})
            r = self._post("/api/e2ee/dm/messages", a, body)
            self._assert_422(r, "device_ciphertexts", "ciphertext_b64")
            self.assertEqual(self._count("chat_dm_messages", "message_id", body["message_id"]), 0, repr(ct))

    def test_base64_forms_the_apps_send_are_accepted(self):
        a, b = self._user(), self._user()
        good = [
            base64.b64encode(secrets.token_bytes(41)).decode(),             # padded "=" (what the app sends)
            base64.b64encode(secrets.token_bytes(40)).decode(),             # padded "=="
            base64.b64encode(secrets.token_bytes(40)).decode().rstrip("="), # unpadded
            base64.urlsafe_b64encode(b"\xfb\xff" * 30).decode(),             # base64url
        ]
        for ct in good:
            body = self._dm_body(a, b, cts={b["dev"]: {"message_type": 0, "ciphertext_b64": ct}})
            r = self._post("/api/e2ee/dm/messages", a, body)
            self.assertEqual(r.status_code, 200, (ct, r.text[:300]))

    def test_malformed_json_and_non_object_bodies(self):
        a, b = self._user(), self._user()
        for raw in (b"{not json", b'{"message_id": ', b"[]", b'"text"', b"null", b'{"a": 1} trailing'):
            r = self._post("/api/e2ee/dm/messages", a, raw=raw)
            self.assertEqual(r.status_code, 422, (raw, r.text[:300]))
            self.assertEqual(r.json()["error"], "Validation Error")
        # Bytes that are not text at all: FastAPI's 400, in the app's usual error shape.
        r = self._post("/api/e2ee/dm/messages", a, raw=b"\xff\xfe\x00")
        self.assertEqual(r.status_code, 400, r.text[:300])
        self.assertEqual((r.json()["status_code"], r.json()["path"]), (400, "/api/e2ee/dm/messages"))

    # ------------------------------------------------------------------ files
    def test_5_mib_encrypted_file_uploads_and_over_8_mib_body_is_413(self):
        a, b = self._user(), self._user()
        for size in (e2ee_routes.MAX_ATTACHMENT_BYTES - 1024 + 28, e2ee_routes.MAX_ATTACHMENT_BYTES):
            ct = secrets.token_bytes(size)
            r = self._post("/api/e2ee/attachments", a, {
                "scope_type": "dm", "scope_id": b["id"], "uploader_device_id": a["dev"],
                "ciphertext_b64": base64.b64encode(ct).decode(), "ciphertext_sha256": hashlib.sha256(ct).hexdigest(),
            })
            self.assertEqual(r.status_code, 200, r.text[:300])
        before = self._count("chat_encrypted_attachments")
        ct = secrets.token_bytes(6_400_000)  # ~8.5 MB as base64
        body = {"scope_type": "dm", "scope_id": b["id"], "uploader_device_id": a["dev"],
                "ciphertext_b64": base64.b64encode(ct).decode(), "ciphertext_sha256": hashlib.sha256(ct).hexdigest()}
        r = self._post("/api/e2ee/attachments", a, body)
        self._assert_413(r, MAX_BODY_BYTES_FILE_UPLOAD, "/api/e2ee/attachments")
        self.assertEqual(self._count("chat_encrypted_attachments"), before)

    def test_file_upload_body_exactly_at_and_over_8_mib(self):
        a, b = self._user(), self._user()
        ct = secrets.token_bytes(e2ee_routes.MAX_ATTACHMENT_BYTES)
        body = {"scope_type": "dm", "scope_id": b["id"], "uploader_device_id": a["dev"],
                "ciphertext_b64": base64.b64encode(ct).decode(), "ciphertext_sha256": hashlib.sha256(ct).hexdigest()}
        r = self._post("/api/e2ee/attachments", a, raw=_exact(body, MAX_BODY_BYTES_FILE_UPLOAD))
        self.assertEqual(r.status_code, 200, r.text[:300])
        r = self._post("/api/e2ee/attachments", a, raw=_exact(body, MAX_BODY_BYTES_FILE_UPLOAD + 1))
        self._assert_413(r, MAX_BODY_BYTES_FILE_UPLOAD, "/api/e2ee/attachments")

    def test_5_mb_members_room_file_uploads(self):
        a = self._user()
        data = secrets.token_bytes(public_attachments_db.MAX_FILE_BYTES)
        body = {"file_name": "big.bin", "mime_type": "application/octet-stream", "data_b64": base64.b64encode(data).decode()}
        r = self._post("/api/platform/public-chat/attachments", a, body)
        self.assertEqual(r.status_code, 200, r.text[:300])
        aid = r.json()["attachment"]["attachment_id"]
        self.assertEqual(self._count("public_chat_attachments", "attachment_id", aid), 1)
        r = self._post("/api/platform/public-chat/attachments", a,
                       raw=_exact(body, MAX_BODY_BYTES_FILE_UPLOAD + 1))
        self._assert_413(r, MAX_BODY_BYTES_FILE_UPLOAD, "/api/platform/public-chat/attachments")

    def test_room_message_route_keeps_the_1_mib_limit(self):
        a = self._user()
        path = "/api/platform/public-chat/messages"
        r = self._post(path, a, raw=_exact({"content": "hi"}, MAX_BODY_BYTES_DEFAULT + 1))
        self._assert_413(r, MAX_BODY_BYTES_DEFAULT, path)


class SqlitePayloadTests(_PayloadCases, _AppCase):
    def test_413_carries_cors_and_security_headers(self):
        origin = "http://localhost:5173"
        r = self.client.post("/api/e2ee/auth/challenge", content=b"{" + b" " * MAX_BODY_BYTES_DEFAULT + b"}",
                             headers={"Content-Type": "application/json", "Origin": origin})
        self._assert_413(r, MAX_BODY_BYTES_DEFAULT, "/api/e2ee/auth/challenge")
        self.assertEqual(r.headers.get("access-control-allow-origin"), origin)
        self.assertEqual(r.headers.get("x-content-type-options"), "nosniff")

    def test_bodyless_requests_are_unaffected(self):
        self.assertEqual(self.client.get("/health").status_code, 200)

    def test_old_dead_chat_check_is_gone(self):
        import inspect

        import app as app_module

        src = inspect.getsource(app_module.detailed_request_logger)
        self.assertNotIn("131072", src)
        self.assertNotIn('startswith("/api/chat/")', src)


# ============================================================================
# 3. The same cases on a real PostgreSQL (local only, throwaway schema)
# ============================================================================
def _local_only(url):
    import psycopg2.extensions

    host = (psycopg2.extensions.parse_dsn(url).get("host") or "localhost").strip()
    if host.startswith("/") or host in ("localhost", "127.0.0.1", "::1"):
        return host
    raise unittest.SkipTest(f"ZYPHRA_TEST_POSTGRES_URL must be a local database, not {host!r}")


class PostgresSchemaMixin:
    """Runs an _AppCase on a throwaway schema of the local PostgreSQL in ZYPHRA_TEST_POSTGRES_URL, set
    up through the production start-up path (tables, every migration, sequence check)."""

    @classmethod
    def setUpClass(cls):
        import glob

        import psycopg2

        _local_only(PG_URL)
        super().setUpClass()  # app start-up first: under tests it selects SQLite, so swap afterwards
        cls.schema = "zyphra_payload_test_" + secrets.token_hex(6)
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"CREATE SCHEMA {cls.schema};")
        admin.close()
        kwargs = {"options": f"-c search_path={cls.schema}"}
        cls.connect_kwargs = kwargs

        cls._saved = (chat_db._pg_pool, chat_db._use_sqlite_fallback, e2ee_db._e2ee_tables_initialized,
                      platform_db._platform_tables_initialized)
        cls.pool = chat_db.ResilientConnectionPool(1, 24, PG_URL, **kwargs)
        cls._no_reinit = patch.object(chat_db, "_ensure_initialized", lambda: None)
        cls._no_reinit.start()
        chat_db._pg_pool = cls.pool
        chat_db._use_sqlite_fallback = False
        e2ee_db._e2ee_tables_initialized = False
        platform_db._platform_tables_initialized = False
        auth_cache.invalidate_all()
        # The production start-up path: tables, then every migration, then the sequence check.
        e2ee_db.ensure_e2ee_tables()
        platform_db.ensure_platform_tables()
        conn = cls.pool.getconn()
        try:
            with conn.cursor() as cur:
                for f in sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "migrations", "*.sql"))):
                    with open(f, encoding="utf-8") as fh:
                        cur.execute(fh.read())
            conn.commit()
        finally:
            cls.pool.putconn(conn)
        e2ee_db.ensure_message_seq_cache_one()
        # Modules that create their tables on first use: create them now, as on a live database that
        # has already served requests (otherwise the first concurrent requests of a test race to
        # CREATE TABLE on an empty schema, which production databases never see).
        import chat_features_db, public_attachments_db, read_markers_db, support_db

        for module in (chat_features_db, public_attachments_db, read_markers_db, support_db):
            module._ensure_schema()

    @classmethod
    def tearDownClass(cls):
        import psycopg2

        (chat_db._pg_pool, chat_db._use_sqlite_fallback, e2ee_db._e2ee_tables_initialized,
         platform_db._platform_tables_initialized) = cls._saved
        cls._no_reinit.stop()
        auth_cache.invalidate_all()
        cls.pool.closeall()
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"DROP SCHEMA IF EXISTS {cls.schema} CASCADE;")
        admin.close()
        super().tearDownClass()

    def setUp(self):
        self.assertTrue(e2ee_db._is_pg(), "these tests must run on PostgreSQL")
        super().setUp()


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresPayloadTests(PostgresSchemaMixin, _PayloadCases, _AppCase):
    pass


# ============================================================================
# 4. A real uvicorn server and raw sockets: what a real client sees on the wire
# ============================================================================
class RealServerBodyLimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import uvicorn

        cls.client = TestClient(app)
        cls.client.__enter__()  # app start-up (database) once, through the normal path
        cls.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, lifespan="off", log_level="critical"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        deadline = time.monotonic() + 10
        while not cls.server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        cls.port = cls.server.servers[0].sockets[0].getsockname()[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(10)
        cls.client.__exit__(None, None, None)

    def _sock(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(s.close)
        return s

    @staticmethod
    def _read_response(s):
        """Reads until the server closes the connection or a full response with Content-Length arrives."""
        data = b""
        while True:
            try:
                chunk = s.recv(65536)
            except (ConnectionResetError, socket.timeout):
                break
            if not chunk:
                break
            data += chunk
            head, sep, rest = data.partition(b"\r\n\r\n")
            if sep:
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:") and len(rest) >= int(line.split(b":")[1]):
                        return data
        return data

    @staticmethod
    def _status_and_json(resp):
        head, _, body = resp.partition(b"\r\n\r\n")
        return int(head.split(b" ")[1]), head.lower(), json.loads(body)

    def _head(self, path, extra):
        return (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{extra}\r\n").encode()

    def test_declared_oversize_gets_413_without_sending_the_body_and_connection_closes(self):
        s = self._sock()
        s.sendall(self._head("/api/e2ee/dm/messages", f"Content-Length: {50 * MiB}\r\n"))
        started = time.monotonic()
        resp = self._read_response(s)
        code, head, data = self._status_and_json(resp)
        self.assertEqual(code, 413)
        self.assertEqual(data["max_bytes"], MAX_BODY_BYTES_ENCRYPTED_SEND)
        self.assertIn(b"connection: close", head)
        self.assertLess(time.monotonic() - started, 5)
        s.settimeout(5)
        self.assertEqual(s.recv(1), b"", "server closes the connection after the 413")

    def test_chunked_oversize_gets_413(self):
        s = self._sock()
        s.sendall(self._head("/api/e2ee/auth/challenge", "Transfer-Encoding: chunked\r\n"))
        piece = b"x" * 65536
        try:
            for _ in range(40):  # 2.5 MiB in 64 KiB chunks, never finished
                s.sendall(b"%x\r\n" % len(piece) + piece + b"\r\n")
        except (BrokenPipeError, ConnectionResetError):
            pass
        code, _, data = self._status_and_json(self._read_response(s))
        self.assertEqual(code, 413)
        self.assertEqual(data["max_bytes"], MAX_BODY_BYTES_DEFAULT)

    def test_chunked_body_within_limit_reaches_the_route(self):
        s = self._sock()
        s.sendall(self._head("/api/e2ee/auth/challenge", "Transfer-Encoding: chunked\r\n"))
        body = json.dumps({"wallet_address": "not-a-wallet"}).encode() + b" " * 500_000
        for i in range(0, len(body), 100_000):
            part = body[i:i + 100_000]
            s.sendall(b"%x\r\n" % len(part) + part + b"\r\n")
        s.sendall(b"0\r\n\r\n")
        code, _, data = self._status_and_json(self._read_response(s))
        self.assertEqual(code, 422)
        self.assertEqual(data["error"], "Validation Error")

    def test_bad_content_length_is_rejected(self):
        s = self._sock()
        s.sendall(self._head("/api/e2ee/auth/challenge", "Content-Length: 12abc\r\n") + b"{}")
        resp = self._read_response(s)
        self.assertEqual(int(resp.split(b" ")[1]), 400)  # uvicorn itself refuses it before the app


if __name__ == "__main__":
    unittest.main()
