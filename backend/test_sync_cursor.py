"""
Message sync cursor: an app that syncs with `seq > last seq I have` must never skip a stored message.

These tests run on SQLite (the default test database). The PostgreSQL-only part, where two transactions
really can commit out of order, is in test_sync_cursor_postgres.py.

`client_sync` below mirrors the app's sync loop in Chat.tsx (loadActiveChannelMessages): fetch
`after_seq = cursor` in pages of 100 while pages are full, show a record only if its message_id is
not shown yet, and move the cursor to the highest seq received.
"""

import base64
import os
import secrets
import sys
import threading
import time
import unittest
from datetime import timedelta
from typing import Callable, Dict, List, Set

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from fastapi.testclient import TestClient

import auth_cache
import chat_db
import e2ee_db
import e2ee_routes
from app import app
from test_e2ee_security import generate_signed_test_device

PAGE = 100  # the app's page size (and the server's maximum)


def _b64(n: int = 32) -> str:
    return base64.b64encode(secrets.token_bytes(n)).decode()


class SyncedClient:
    """The app's view of one conversation: cursor + messages shown (by message_id, in arrival order)."""

    def __init__(self, fetch_page: Callable[[int, int], List[Dict]]):
        self.fetch_page = fetch_page
        self.cursor = 0
        self.shown: List[str] = []
        self._ids: Set[str] = set()
        self.records_received = 0

    def sync(self) -> None:
        current = self.cursor
        max_seq = self.cursor
        while True:
            page = self.fetch_page(current, PAGE)
            if not page:
                break
            self.records_received += len(page)
            for rec in page:
                max_seq = max(max_seq, int(rec["seq"]))
                if rec["message_id"] not in self._ids:  # same de-duplication as Chat.tsx
                    self._ids.add(rec["message_id"])
                    self.shown.append(rec["message_id"])
            last = int(page[-1]["seq"])
            if last <= current:
                break
            current = last
            if len(page) < PAGE:
                break
        self.cursor = max_seq


def dm_page_fetcher(viewer_id: str, peer_id: str) -> Callable[[int, int], List[Dict]]:
    return lambda after, limit: e2ee_db.list_dm_ciphertexts(viewer_id, peer_id, after_seq=after, limit=limit)


def group_page_fetcher(group_id: str, viewer_id: str) -> Callable[[int, int], List[Dict]]:
    return lambda after, limit: e2ee_db.list_group_ciphertexts(group_id, viewer_id, after_seq=after, limit=limit)


def device_of(user_id: str) -> str:
    """The device a test DM uses for `user_id`: its own active device when it has one (users made
    through the API do), otherwise a test device registered the first time it is needed. A DM is only
    stored for active devices of its two members, and must not leave out any of them."""
    dev = "dev_" + user_id[-12:]
    if e2ee_db.get_device(dev) is not None:
        return dev
    existing = e2ee_db.list_user_devices(user_id, include_revoked=False)
    if existing:
        return existing[0]["device_id"]
    e2ee_db.upsert_device_and_keys(user_id, dev, "sync test", _b64(32), _b64(32), None, None, _b64(64), "{}", {}, [])
    return dev


def insert_dm(sender: str, recipient: str, mid: str = None) -> Dict:
    return e2ee_db.insert_dm_ciphertext(
        message_id=mid or "emsg_" + secrets.token_hex(12),
        sender_user_id=sender,
        sender_device_id=device_of(sender),
        sender_curve25519_key=_b64(),
        sender_ed25519_key=_b64(),
        recipient_user_id=recipient,
        protocol=e2ee_routes.OLM_PROTOCOL_ID,
        device_ciphertexts={device_of(recipient): {"message_type": 1, "ciphertext_b64": _b64(48)}},
    )


def insert_group(group: Dict, mid: str = None) -> Dict:
    return e2ee_db.insert_group_ciphertext(
        message_id=mid or "emsg_" + secrets.token_hex(12),
        group_id=group["group_id"],
        epoch=0,
        sender_user_id=group["owner"],
        sender_device_id=group["device"],
        mls_ciphertext_b64=_b64(48),
    )


def make_user() -> str:
    user, _ = e2ee_db.get_or_create_user_for_wallet("0x" + secrets.token_hex(20))
    device_of(user["user_id"])  # registered up front, so writer threads only read it
    return user["user_id"]


def make_group() -> Dict:
    owner = make_user()
    device = "dev_" + secrets.token_hex(8)
    grp = e2ee_db.create_mls_group(
        mls_group_id_b64=_b64(32), name="Sync", creator_user_id=owner,
        creator_device_id=device, ciphersuite=e2ee_routes.MLS_CIPHERSUITE_ID,
    )
    return {"group_id": grp["group_id"], "owner": owner, "device": device}


def run_writers_and_poller(write_one: Callable[[int, int], str], writers: int, per_writer: int,
                           client: SyncedClient, poll_interval: float = 0.0) -> List[str]:
    """`writers` threads each store `per_writer` messages while the client keeps syncing; returns ids."""
    stored: List[str] = []
    lock = threading.Lock()
    done = threading.Event()

    def writer(w: int) -> None:
        for i in range(per_writer):
            mid = write_one(w, i)
            with lock:
                stored.append(mid)

    threads = [threading.Thread(target=writer, args=(w,)) for w in range(writers)]
    for t in threads:
        t.start()

    def poll() -> None:
        while not done.is_set():
            client.sync()
            if poll_interval:
                time.sleep(poll_interval)

    poller = threading.Thread(target=poll)
    poller.start()
    for t in threads:
        t.join()
    done.set()
    poller.join()
    client.sync()  # one last sync after everyone finished (the app's next poll / live event)
    return stored


class SyncCursorTests(unittest.TestCase):
    """Database layer and API, on SQLite."""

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

    # ------------------------------------------------------------------ helpers (API)
    def _api_user(self):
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

    def _api_dm_pages(self, viewer, peer):
        def fetch(after, limit):
            r = self.client.get("/api/e2ee/dm/messages", headers=viewer["h"], params={
                "peer_user_id": peer["id"], "device_id": viewer["dev"], "after_seq": after, "limit": limit})
            self.assertEqual(r.status_code, 200, r.text)
            return r.json()["messages"]
        return fetch

    def _api_group_pages(self, gid, viewer):
        def fetch(after, limit):
            r = self.client.get(f"/api/e2ee/groups/{gid}/messages", headers=viewer["h"],
                                params={"after_seq": after, "limit": limit})
            self.assertEqual(r.status_code, 200, r.text)
            return r.json()["messages"]
        return fetch

    # ------------------------------------------------------------------ SQLite commit order
    def test_sqlite_assigns_seq_only_while_holding_the_commit_lock(self):
        """On SQLite an insert gets its seq and commits inside chat_db._sqlite_lock, so a lower seq can
        never become visible after a higher one: while another writer holds the lock, nothing is stored."""
        a, b = make_user(), make_user()
        result: Dict = {}
        with chat_db._sqlite_lock:
            t = threading.Thread(target=lambda: result.update(insert_dm(a, b)))
            t.start()
            time.sleep(0.3)
            self.assertTrue(t.is_alive(), "insert must wait for the lock before taking a seq")
            self.assertEqual(result, {})
        t.join(5)
        self.assertGreater(result["seq"], 0)

    # ------------------------------------------------------------------ pagination
    def test_dm_pagination_across_several_pages_via_api(self):
        a, b = self._api_user(), self._api_user()
        sent = [insert_dm(a["id"], b["id"])["message_id"] for _ in range(250)]
        pages: List[int] = []
        fetch = self._api_dm_pages(b, a)
        client = SyncedClient(lambda after, limit: pages.append(after) or fetch(after, limit))
        client.sync()
        self.assertEqual(client.shown, sent)  # every message, in send order, once
        self.assertEqual(len(pages), 3)  # 100 + 100 + 50
        client.sync()
        self.assertEqual(client.shown, sent)  # nothing new, nothing repeated

    def test_group_pagination_across_several_pages_via_api(self):
        a = self._api_user()
        r = self.client.post("/api/e2ee/groups", headers=a["h"], json={
            "name": "Pages", "mls_group_id_b64": _b64(32), "creator_device_id": a["dev"],
            "ciphersuite": e2ee_routes.MLS_CIPHERSUITE_ID})
        self.assertEqual(r.status_code, 200, r.text)
        gid = r.json()["group"]["group_id"]
        grp = {"group_id": gid, "owner": a["id"], "device": a["dev"]}
        sent = [insert_group(grp)["message_id"] for _ in range(230)]
        client = SyncedClient(self._api_group_pages(gid, a))
        client.sync()
        self.assertEqual(client.shown, sent)
        seqs = [m["seq"] for m in self._api_group_pages(gid, a)(0, PAGE)]
        self.assertEqual(seqs, sorted(seqs))

    def test_messages_arriving_between_syncs_are_picked_up(self):
        a, b = make_user(), make_user()
        client = SyncedClient(dm_page_fetcher(b, a))
        expected: List[str] = []
        for burst in (3, 120, 1, 0, 101):
            expected += [insert_dm(a, b)["message_id"] for _ in range(burst)]
            client.sync()
            self.assertEqual(client.shown, expected)

    # ------------------------------------------------------------------ duplicate responses
    def test_duplicate_sync_responses_do_not_duplicate_messages(self):
        a, b = self._api_user(), self._api_user()
        sent = [insert_dm(a["id"], b["id"])["message_id"] for _ in range(5)]
        fetch = self._api_dm_pages(b, a)
        first, again = fetch(0, PAGE), fetch(0, PAGE)
        self.assertEqual([m["message_id"] for m in first], [m["message_id"] for m in again])

        # The same page delivered twice (a retried request, or a poll racing a live-event sync).
        client = SyncedClient(lambda after, limit: first if after == 0 else fetch(after, limit))
        client.sync()
        client.cursor = 0  # e.g. a second sync started before the first one stored its cursor
        client.sync()
        self.assertEqual(client.shown, sent)
        self.assertEqual(client.records_received, 10)

    # ------------------------------------------------------------------ concurrency
    def test_concurrent_senders_in_one_dm_are_all_received(self):
        a, b = make_user(), make_user()
        client = SyncedClient(dm_page_fetcher(b, a))
        stored = run_writers_and_poller(
            lambda w, i: insert_dm(a if w % 2 else b, b if w % 2 else a)["message_id"], 4, 40, client)
        self.assertEqual(sorted(client.shown), sorted(stored))
        self.assertEqual(len(client.shown), len(set(client.shown)))

    def test_concurrent_senders_in_one_group_are_all_received(self):
        grp = make_group()
        client = SyncedClient(group_page_fetcher(grp["group_id"], grp["owner"]))
        stored = run_writers_and_poller(lambda w, i: insert_group(grp)["message_id"], 4, 40, client)
        self.assertEqual(sorted(client.shown), sorted(stored))
        self.assertEqual(len(client.shown), len(set(client.shown)))

    def test_concurrent_inserts_into_different_conversations_stay_separate(self):
        a = make_user()
        peers = [make_user() for _ in range(4)]
        groups = [make_group() for _ in range(2)]
        dm_sent: Dict[str, List[str]] = {p: [] for p in peers}
        grp_sent: Dict[str, List[str]] = {g["group_id"]: [] for g in groups}
        lock = threading.Lock()

        def writer(k: int) -> None:
            for i in range(30):
                if k < len(peers):
                    mid = insert_dm(a, peers[k])["message_id"]
                    with lock:
                        dm_sent[peers[k]].append(mid)
                else:
                    g = groups[k - len(peers)]
                    mid = insert_group(g)["message_id"]
                    with lock:
                        grp_sent[g["group_id"]].append(mid)

        threads = [threading.Thread(target=writer, args=(k,)) for k in range(len(peers) + len(groups))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        for p in peers:
            c = SyncedClient(dm_page_fetcher(p, a))
            c.sync()
            self.assertEqual(c.shown, dm_sent[p])  # only its own chat, all of it, in order
        for g in groups:
            c = SyncedClient(group_page_fetcher(g["group_id"], g["owner"]))
            c.sync()
            self.assertEqual(c.shown, grp_sent[g["group_id"]])


class SeqOrderingSafeguardTests(unittest.TestCase):
    """Always-on checks (no PostgreSQL needed) that keep the commit-order guarantee from being broken
    by a later edit. The PostgreSQL behaviour itself is tested in test_sync_cursor_postgres.py."""

    BACKEND = os.path.dirname(os.path.abspath(__file__))

    def _source_files(self):
        import glob

        files = glob.glob(os.path.join(self.BACKEND, "*.py")) + glob.glob(
            os.path.join(self.BACKEND, "migrations", "*.sql"))
        return [f for f in files if not os.path.basename(f).startswith("test_")]

    def test_no_code_or_migration_sets_a_sequence_cache_other_than_1(self):
        import re

        offenders = []
        for path in self._source_files():
            text = open(path, encoding="utf-8").read()
            for m in re.finditer(r"\bCACHE\s+(\d+)", text, flags=re.IGNORECASE):
                if m.group(1) != "1":
                    offenders.append(f"{os.path.basename(path)}: {m.group(0)}")
        self.assertEqual(
            offenders, [],
            "Message sync needs the DM/group seq sequences at CACHE 1 (see e2ee_db.ensure_message_seq_cache_one).",
        )

    def test_insert_statements_number_rows_only_after_taking_the_chat_lock(self):
        import re

        for name, table, other in (("_PG_DM_INSERT_SQL", "chat_dm_messages", "chat_group_messages"),
                                   ("_PG_GROUP_INSERT_SQL", "chat_group_messages", "chat_dm_messages")):
            sql = " ".join(getattr(e2ee_db, name).split())
            self.assertTrue(sql.startswith("WITH seq_order AS (SELECT pg_advisory_xact_lock(hashtext(%s))) "
                                           f"INSERT INTO {table} ("), name)
            # The rows come FROM the lock CTE (so nextval() for seq runs after the lock), and nothing else
            # is selected from: no row can be numbered without passing through the lock.
            select_part = sql.split(") SELECT ", 1)[1]
            # A DM is stored only for active devices of its two members (checked in the same statement;
            # the device rows stay locked FOR SHARE until commit, taken in device_id order), and must not
            # leave out an active device of theirs that can be encrypted to (the NOT EXISTS). The check is a WHERE condition, not a
            # source of rows: the rows still come only FROM seq_order.
            device_check = (r" AND \(SELECT COUNT\(\*\) FROM \( SELECT 1 FROM chat_devices WHERE status = 'active' "
                            r"AND \(\(device_id = ANY\(%s::text\[\]\) AND user_id IN \(%s, %s\)\) "
                            r"OR \(device_id = %s AND user_id = %s\)\) ORDER BY device_id FOR SHARE \) AS active_devices\) = %s"
                            + r" AND NOT EXISTS \( SELECT 1 FROM chat_devices m WHERE m.status = 'active' AND m.user_id IN \(%s, %s\)"
                            r" AND NOT \(m.device_id = ANY\(%s::text\[\]\) OR m.device_id = %s\)"
                            r" AND \(m.fallback_public_key IS NOT NULL OR EXISTS \(SELECT 1 FROM chat_one_time_prekeys k"
                            r" WHERE k.device_id = m.device_id AND k.consumed = FALSE\)\)\)"
                            if table == "chat_dm_messages" else "")
            self.assertTrue(re.match(r"(%s, )*%s FROM seq_order WHERE NOT EXISTS \(SELECT 1 FROM "
                                     + other + r" WHERE message_id = %s\)" + device_check
                                     + r" ON CONFLICT \(message_id\) DO NOTHING RETURNING seq;$", select_part),
                            f"{name}: {select_part}")
            self.assertNotIn("NOT MATERIALIZED", sql.upper())  # would let PostgreSQL inline the lock CTE

    def test_the_insert_functions_use_these_statements(self):
        import inspect

        self.assertIn("_PG_DM_INSERT_SQL,", inspect.getsource(e2ee_db.insert_dm_ciphertext))
        self.assertIn('seq_order_lock_key("dm", conv_id)', inspect.getsource(e2ee_db.insert_dm_ciphertext))
        self.assertIn("_PG_GROUP_INSERT_SQL,", inspect.getsource(e2ee_db.insert_group_ciphertext))
        self.assertIn('seq_order_lock_key("group", group_id)', inspect.getsource(e2ee_db.insert_group_ciphertext))

    def test_no_other_code_writes_message_rows(self):
        import re

        writers = []
        for path in self._source_files():
            for line in open(path, encoding="utf-8"):
                if re.search(r"INSERT\s+(OR\s+\w+\s+)?INTO\s+chat_(dm|group)_messages\b", line, re.IGNORECASE):
                    writers.append(os.path.basename(path))
        # e2ee_db: the two PostgreSQL statements above + the two SQLite inserts (ordered by _sqlite_lock).
        self.assertEqual(sorted(writers), ["e2ee_db.py"] * 4)

    def test_startup_checks_the_cache_after_the_migrations(self):
        import inspect

        import run_migrations

        src = inspect.getsource(run_migrations.run_all_migrations)
        self.assertIn("e2ee_db.ensure_message_seq_cache_one()", src)
        self.assertGreater(src.index("e2ee_db.ensure_message_seq_cache_one()"),
                           src.index("for filepath in sql_files"))

    def test_cache_check_does_nothing_on_sqlite(self):
        self.assertFalse(e2ee_db._is_pg())
        self.assertEqual(e2ee_db.ensure_message_seq_cache_one(), {})


if __name__ == "__main__":
    unittest.main()
