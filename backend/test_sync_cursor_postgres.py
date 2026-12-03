"""
Message sync cursor on a REAL PostgreSQL: the case SQLite cannot show, where two transactions commit
in a different order from the seq numbers they were given.

Runs only when ZYPHRA_TEST_POSTGRES_URL points at a LOCAL PostgreSQL (localhost / 127.0.0.1 / ::1 /
a unix socket), for example:

    ZYPHRA_TEST_POSTGRES_URL="postgresql://postgres@localhost:5432/postgres" \
        TESTING=1 python -m pytest backend/test_sync_cursor_postgres.py -q

Everything happens inside a new, randomly named schema that is dropped afterwards; no existing table is
read or changed. Without the variable the tests are skipped, so the normal test run is unaffected.
"""

import json
import os
import secrets
import sys
import threading
import time
import unittest
from typing import Dict, List
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

import auth_cache
import chat_db
import e2ee_db
import e2ee_routes
from test_sync_cursor import (
    PAGE,
    SyncedClient,
    _b64,
    device_of,
    dm_page_fetcher,
    group_page_fetcher,
    insert_dm,
    insert_group,
    make_group,
    make_user,
    run_writers_and_poller,
)

PG_URL = os.getenv("ZYPHRA_TEST_POSTGRES_URL", "").strip()


def _local_only(url: str) -> str:
    """The host of `url` if it is this machine; refuses anything else (never a hosted database)."""
    import psycopg2.extensions

    host = (psycopg2.extensions.parse_dsn(url).get("host") or "localhost").strip()
    if host.startswith("/") or host in ("localhost", "127.0.0.1", "::1"):
        return host
    raise unittest.SkipTest(f"ZYPHRA_TEST_POSTGRES_URL must be a local database, not {host!r}")


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresSyncCursorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg2

        _local_only(PG_URL)
        cls.schema = "zyphra_sync_test_" + secrets.token_hex(6)
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"CREATE SCHEMA {cls.schema};")
        admin.close()
        cls.connect_kwargs = {"options": f"-c search_path={cls.schema}"}

        # Point the app's database layer at the throwaway schema for the duration of this class.
        cls._saved = (chat_db._pg_pool, chat_db._use_sqlite_fallback, e2ee_db._e2ee_tables_initialized)
        cls.pool = chat_db.ResilientConnectionPool(1, 24, PG_URL, **cls.connect_kwargs)
        cls._no_reinit = patch.object(chat_db, "_ensure_initialized", lambda: None)
        cls._no_reinit.start()
        chat_db._pg_pool = cls.pool
        chat_db._use_sqlite_fallback = False
        e2ee_db._e2ee_tables_initialized = False
        auth_cache.invalidate_all()
        e2ee_db.ensure_e2ee_tables()

    @classmethod
    def tearDownClass(cls):
        import psycopg2

        chat_db._pg_pool, chat_db._use_sqlite_fallback, e2ee_db._e2ee_tables_initialized = cls._saved
        cls._no_reinit.stop()
        auth_cache.invalidate_all()
        cls.pool.closeall()
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"DROP SCHEMA IF EXISTS {cls.schema} CASCADE;")
        admin.close()

    def setUp(self):
        auth_cache.invalidate_all()
        self.assertTrue(e2ee_db._is_pg(), "these tests must run on PostgreSQL")

    # ------------------------------------------------------------------ helpers
    def _conn(self):
        import psycopg2

        conn = psycopg2.connect(PG_URL, **self.connect_kwargs)
        self.addCleanup(conn.close)
        return conn

    @staticmethod
    def _dm_params(sender: str, recipient: str, mid: str):
        conv = e2ee_db.make_dm_conversation_id(sender, recipient)
        s_dev, r_dev = device_of(sender), device_of(recipient)
        return (
            e2ee_db.seq_order_lock_key("dm", conv),
            mid, conv, sender, s_dev, _b64(), _b64(), recipient,
            e2ee_routes.OLM_PROTOCOL_ID,
            json.dumps({r_dev: {"message_type": 1, "ciphertext_b64": _b64(48)}}), "[]",
            e2ee_db.coarse_timestamp_iso(), "message", None, mid,
            [r_dev], sender, recipient, s_dev, sender, 2,  # device check: both devices active
            sender, recipient, [r_dev], s_dev,             # ... and none of theirs left out
        )

    @staticmethod
    def _group_params(grp: Dict, mid: str):
        return (
            e2ee_db.seq_order_lock_key("group", grp["group_id"]),
            mid, grp["group_id"], 0, grp["owner"], grp["device"], _b64(48), "[]",
            e2ee_db.coarse_timestamp_iso(), "message", None, mid,
        )

    def _start(self, fn) -> Dict:
        """Runs fn() in a thread; the returned dict gets 'result' (or 'error') when it finishes."""
        box: Dict = {}

        def run():
            try:
                box["result"] = fn()
            except Exception as exc:  # pragma: no cover - surfaced by the assertions
                box["error"] = exc

        box["thread"] = threading.Thread(target=run, daemon=True)
        box["thread"].start()
        return box

    def _sequence_last_value(self, table: str) -> int:
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT last_value FROM pg_sequences WHERE schemaname = %s AND sequencename = %s;",
                        (self.schema, f"{table}_seq_seq"))
            return int(cur.fetchone()[0] or 0)

    def _assert_in_flight_lower_seq_blocks_the_next(self, table, sql, params_a, start_b, client):
        """Transaction A runs the PRODUCTION insert statement and stays uncommitted (a slow send). B is a
        second send into the same conversation through the normal code path. B must not even get a seq
        until A has committed, so no client can ever see B's (higher) seq while A's is still invisible."""
        conn_a = self._conn()
        with conn_a.cursor() as cur:
            cur.execute(sql, params_a)
            seq_a = int(cur.fetchone()[0])

        b = start_b()
        time.sleep(0.6)
        self.assertTrue(b["thread"].is_alive(), "B must wait for A's conversation lock")
        self.assertEqual(self._sequence_last_value(table), seq_a, "B must not have taken a seq yet")
        client.sync()  # a sync in the middle of it all: nothing is visible yet, the cursor stays put
        self.assertEqual((client.shown, client.cursor), ([], 0))

        conn_a.commit()
        b["thread"].join(10)
        self.assertNotIn("error", b)
        seq_b = int(b["result"]["seq"])
        self.assertGreater(seq_b, seq_a)

        client.sync()
        self.assertEqual(client.shown, [params_a[1], b["result"]["message_id"]])  # both, in order
        self.assertEqual(client.cursor, seq_b)
        client.sync()
        self.assertEqual(len(client.shown), 2)

    # ------------------------------------------------------------------ the race itself
    def test_control_without_the_lock_a_lower_seq_committing_last_is_skipped(self):
        """Documents the bug the lock prevents: a plain INSERT (the old statement) lets seq 1 commit after
        seq 2, and a cursor-based sync then never returns seq 1."""
        with self._conn() as setup, setup.cursor() as cur:
            cur.execute("CREATE TABLE race_control (seq BIGSERIAL PRIMARY KEY, conv TEXT, mid TEXT UNIQUE);")
        conn_a, conn_b, reader = self._conn(), self._conn(), self._conn()
        reader.autocommit = True
        ins = "INSERT INTO race_control (conv, mid) VALUES ('c', %s) RETURNING seq;"
        with conn_a.cursor() as ca, conn_b.cursor() as cb, reader.cursor() as cr:
            ca.execute(ins, ("A",))
            cb.execute(ins, ("B",))  # A got the lower seq...
            conn_b.commit()  # ...but B commits first
            cr.execute("SELECT seq, mid FROM race_control WHERE seq > 0 ORDER BY seq;")
            first = cr.fetchall()
            cursor = max(s for s, _ in first)
            conn_a.commit()
            cr.execute("SELECT seq, mid FROM race_control WHERE seq > %s ORDER BY seq;", (cursor,))
            later = cr.fetchall()
        self.assertEqual([m for _, m in first + later], ["B"])  # A was skipped for good

    def test_dm_lower_seq_can_never_commit_after_a_higher_one(self):
        a, b = make_user(), make_user()
        mid_a = "emsg_" + secrets.token_hex(12)
        self._assert_in_flight_lower_seq_blocks_the_next(
            "chat_dm_messages", e2ee_db._PG_DM_INSERT_SQL, self._dm_params(a, b, mid_a),
            lambda: self._start(lambda: insert_dm(b, a)),
            SyncedClient(dm_page_fetcher(b, a)),
        )

    def test_group_lower_seq_can_never_commit_after_a_higher_one(self):
        grp = make_group()
        mid_a = "emsg_" + secrets.token_hex(12)
        self._assert_in_flight_lower_seq_blocks_the_next(
            "chat_group_messages", e2ee_db._PG_GROUP_INSERT_SQL, self._group_params(grp, mid_a),
            lambda: self._start(lambda: insert_group(grp)),
            SyncedClient(group_page_fetcher(grp["group_id"], grp["owner"])),
        )

    def test_a_slow_send_does_not_hold_up_other_conversations(self):
        a, b, c = make_user(), make_user(), make_user()
        grp, other_grp = make_group(), make_group()
        holder = self._conn()
        with holder.cursor() as cur:  # an uncommitted send in a<->b and in grp
            cur.execute(e2ee_db._PG_DM_INSERT_SQL, self._dm_params(a, b, "emsg_" + secrets.token_hex(12)))
            cur.execute(e2ee_db._PG_GROUP_INSERT_SQL, self._group_params(grp, "emsg_" + secrets.token_hex(12)))
        started = time.monotonic()
        other_dm = self._start(lambda: insert_dm(a, c))  # same sender, another chat
        other_group = self._start(lambda: insert_group(other_grp))
        other_dm["thread"].join(5)
        other_group["thread"].join(5)
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertIn("result", other_dm)
        self.assertIn("result", other_group)
        holder.rollback()

    # ------------------------------------------------------------------ the app keeps up under load
    def test_concurrent_senders_in_one_dm_are_all_received(self):
        a, b = make_user(), make_user()
        client = SyncedClient(dm_page_fetcher(b, a))
        stored = run_writers_and_poller(
            lambda w, i: insert_dm(a if w % 2 else b, b if w % 2 else a)["message_id"], 8, 40, client)
        self.assertEqual(len(stored), 320)
        self.assertEqual(sorted(client.shown), sorted(stored))
        self.assertEqual(len(client.shown), len(set(client.shown)))

    def test_concurrent_senders_in_one_group_are_all_received(self):
        grp = make_group()
        client = SyncedClient(group_page_fetcher(grp["group_id"], grp["owner"]))
        stored = run_writers_and_poller(lambda w, i: insert_group(grp)["message_id"], 8, 40, client)
        self.assertEqual(sorted(client.shown), sorted(stored))
        self.assertEqual(len(client.shown), len(set(client.shown)))

    def test_concurrent_inserts_into_different_conversations_stay_separate(self):
        a = make_user()
        peers = [make_user() for _ in range(4)]
        grp = make_group()
        sent: Dict[str, List[str]] = {p: [] for p in peers + [grp["group_id"]]}
        lock = threading.Lock()

        def writer(k: int) -> None:
            for _ in range(40):
                if k < len(peers):
                    key, mid = peers[k], insert_dm(a, peers[k])["message_id"]
                else:
                    key, mid = grp["group_id"], insert_group(grp)["message_id"]
                with lock:
                    sent[key].append(mid)

        threads = [threading.Thread(target=writer, args=(k,)) for k in range(len(peers) + 1)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for p in peers:
            c = SyncedClient(dm_page_fetcher(p, a))
            c.sync()
            self.assertEqual(c.shown, sent[p])
        c = SyncedClient(group_page_fetcher(grp["group_id"], grp["owner"]))
        c.sync()
        self.assertEqual(c.shown, sent[grp["group_id"]])

    def test_pagination_across_several_pages(self):
        a, b = make_user(), make_user()
        sent = [insert_dm(a, b)["message_id"] for _ in range(2 * PAGE + 37)]
        client = SyncedClient(dm_page_fetcher(b, a))
        client.sync()
        self.assertEqual(client.shown, sent)
        before = client.records_received
        client.sync()
        self.assertEqual((client.shown, client.records_received), (sent, before))

    def test_duplicate_sync_responses_do_not_duplicate_messages(self):
        a, b = make_user(), make_user()
        sent = [insert_dm(a, b)["message_id"] for _ in range(7)]
        fetch = dm_page_fetcher(b, a)
        page = fetch(0, PAGE)
        self.assertEqual([m["message_id"] for m in page], [m["message_id"] for m in fetch(0, PAGE)])
        client = SyncedClient(lambda after, limit: page if after == 0 else fetch(after, limit))
        client.sync()
        client.cursor = 0
        client.sync()
        self.assertEqual(client.shown, sent)

    # ------------------------------------------------------------------ the lock: plan and lifetime
    def test_plan_reads_rows_from_the_lock_cte_so_nextval_comes_after_the_lock(self):
        grp = make_group()
        for sql, params in ((e2ee_db._PG_DM_INSERT_SQL, self._dm_params(make_user(), make_user(), "emsg_plan")),
                            (e2ee_db._PG_GROUP_INSERT_SQL, self._group_params(grp, "emsg_plan_g"))):
            with self._conn() as conn, conn.cursor() as cur:
                cur.execute("EXPLAIN (VERBOSE, COSTS OFF) " + sql, params)
                plan = [line for (line,) in cur.fetchall()]
            text = "\n".join(plan)
            self.assertIn("CTE seq_order", text)  # kept as its own step, never inlined away
            self.assertRegex(text, r"pg_advisory_xact_lock\('-?\d+'::bigint\)")
            def indent(line: str) -> int:
                return len(line) - len(line.lstrip())

            numbering = next(i for i, line in enumerate(plan) if "nextval(" in line)
            owner = max(i for i in range(numbering) if plan[i].lstrip().startswith("->"))  # node computing nextval
            child = next(i for i in range(numbering + 1, len(plan)) if plan[i].lstrip().startswith("->"))
            # The only input of the step that computes nextval() is the scan of the lock CTE: no row (and so
            # no number) can exist before the lock has been taken.
            self.assertIn("CTE Scan on seq_order", plan[child], text)
            self.assertGreater(indent(plan[child]), indent(plan[owner]), text)
            self.assertFalse(any(line.lstrip().startswith("->") and indent(line) > indent(plan[owner])
                                 for line in plan[child + 1:]), text)

    def test_the_lock_lasts_until_commit_in_an_explicit_transaction(self):
        a, b = make_user(), make_user()
        grp = make_group()
        for table, sql, params in (
            ("chat_dm_messages", e2ee_db._PG_DM_INSERT_SQL, self._dm_params(a, b, "emsg_" + secrets.token_hex(8))),
            ("chat_group_messages", e2ee_db._PG_GROUP_INSERT_SQL, self._group_params(grp, "emsg_" + secrets.token_hex(8))),
        ):
            tx, watcher = self._conn(), self._conn()
            watcher.autocommit = True
            with tx.cursor() as c, watcher.cursor() as w:
                c.execute("SELECT pg_backend_pid();")
                pid = c.fetchone()[0]
                c.execute(sql, params)
                w.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND pid = %s;", (pid,))
                self.assertEqual(w.fetchone()[0], 1, "held after the statement")
                w.execute(f"SELECT count(*) FROM {table} WHERE message_id = %s;", (params[1],))
                self.assertEqual(w.fetchone()[0], 0, "row not visible yet")
                tx.commit()
                w.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = %s;", (pid,))
                self.assertEqual(w.fetchone()[0], 0, "released by COMMIT")
                w.execute(f"SELECT count(*) FROM {table} WHERE message_id = %s;", (params[1],))
                self.assertEqual(w.fetchone()[0], 1, "visible with the same COMMIT")

    def test_the_insert_functions_commit_and_release_the_lock_before_returning(self):
        """Production mode (autocommit, one statement): once the call returns, the message is committed and
        the lock is gone, and no pooled connection is left inside a transaction."""
        a, b = make_user(), make_user()
        grp = make_group()
        stored = [insert_dm(a, b), insert_group(grp)]
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory';")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                        "AND state LIKE 'idle in transaction%%';")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT count(*) FROM chat_dm_messages WHERE message_id = %s;", (stored[0]["message_id"],))
            self.assertEqual(cur.fetchone()[0], 1)
            cur.execute("SELECT count(*) FROM chat_group_messages WHERE message_id = %s;", (stored[1]["message_id"],))
            self.assertEqual(cur.fetchone()[0], 1)

    # ------------------------------------------------------------------ sequences must stay at CACHE 1
    def _seq_cache(self, table: str) -> int:
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT seqcache FROM pg_sequence WHERE seqrelid = pg_get_serial_sequence(%s, 'seq')::regclass;",
                        (table,))
            return int(cur.fetchone()[0])

    def _set_seq_cache(self, table: str, cache: int) -> None:
        conn = self._conn()
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute("SELECT pg_get_serial_sequence(%s, 'seq');", (table,))
            cur.execute(f"ALTER SEQUENCE {cur.fetchone()[0]} CACHE {int(cache)};")

    def test_message_sequences_use_cache_1(self):
        for table in e2ee_db.MESSAGE_SEQ_TABLES:
            self.assertEqual(self._seq_cache(table), 1, table)
        self.assertEqual(e2ee_db.ensure_message_seq_cache_one(), {t: 1 for t in e2ee_db.MESSAGE_SEQ_TABLES})

    def test_startup_check_restores_cache_1_and_reports_it(self):
        try:
            for table in e2ee_db.MESSAGE_SEQ_TABLES:
                self._set_seq_cache(table, 20)
            with self.assertLogs("e2ee_db", level="ERROR") as logs:
                result = e2ee_db.ensure_message_seq_cache_one()
            self.assertEqual(result, {t: 1 for t in e2ee_db.MESSAGE_SEQ_TABLES})
            for table in e2ee_db.MESSAGE_SEQ_TABLES:
                self.assertEqual(self._seq_cache(table), 1, table)
            self.assertEqual(len(logs.records), 2)
            self.assertIn("CACHE 20", logs.output[0])
        finally:
            for table in e2ee_db.MESSAGE_SEQ_TABLES:
                self._set_seq_cache(table, 1)

    def test_control_with_cache_above_1_a_cursor_skips_even_with_the_lock(self):
        """Why CACHE 1 matters: with CACHE 20 each connection pre-allocates its own block of numbers, so the
        per-chat lock no longer keeps seq order = commit order, and a cursor-based sync skips a message."""
        a, b = make_user(), make_user()
        conv_client = SyncedClient(dm_page_fetcher(b, a))
        try:
            self._set_seq_cache("chat_dm_messages", 20)
            x, y = self._conn(), self._conn()
            x.autocommit = y.autocommit = True
            mids = ["emsg_" + secrets.token_hex(8) for _ in range(3)]
            with x.cursor() as cx, y.cursor() as cy:
                cx.execute(e2ee_db._PG_DM_INSERT_SQL, self._dm_params(a, b, mids[0]))  # x reserves a block
                cy.execute(e2ee_db._PG_DM_INSERT_SQL, self._dm_params(a, b, mids[1]))  # y gets a higher block
                conv_client.sync()  # app sees both, cursor = y's high number
                cx.execute(e2ee_db._PG_DM_INSERT_SQL, self._dm_params(a, b, mids[2]))  # next from x's block: LOWER
                low = cx.fetchone()[0]
            self.assertLess(low, conv_client.cursor)
            conv_client.sync()
            self.assertNotIn(mids[2], conv_client.shown)  # committed, but skipped for good
        finally:
            self._set_seq_cache("chat_dm_messages", 1)

    def test_retry_of_a_stored_message_still_returns_the_original(self):
        """Phase 2A behaviour is unchanged by the lock: same id again -> the original, one row."""
        a, b = make_user(), make_user()
        mid = "emsg_" + secrets.token_hex(12)
        first = insert_dm(a, b, mid)
        again = insert_dm(a, b, mid)
        self.assertFalse(first["replayed"])
        self.assertTrue(again["replayed"])
        self.assertEqual(again["seq"], first["seq"])
        grp = make_group()
        g1 = insert_group(grp, mid + "g")
        g2 = insert_group(grp, mid + "g")
        self.assertEqual((g1["replayed"], g2["replayed"], g2["seq"]), (False, True, g1["seq"]))


if __name__ == "__main__":
    unittest.main()
