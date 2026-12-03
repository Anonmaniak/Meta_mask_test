"""
Table creation on a genuinely fresh PostgreSQL database (Phase 2F, task 3).

Before: chat_features_db and read_markers_db created their PostgreSQL tables on the first request that
needed them, so on a fresh database a burst of simultaneous first requests raced to CREATE the same
tables and some failed (DuplicateTable, or a unique violation on pg_type: an HTTP 500).
Now:
* startup (run_migrations.run_all_migrations) creates those tables before the app serves anything;
* every table-creating step takes chat_db's schema-initialization lock in its own transaction, so even
  first-use creation (development, tests, or a startup that failed part way) cannot race;
* starting two app instances at once applies each migration once;
* an existing database keeps working and keeps its data.

Each test creates its own fresh DATABASE (CREATE DATABASE), not just a schema, and drops it afterwards.
They run when ZYPHRA_TEST_POSTGRES_URL points at a LOCAL server; SqliteStartupTablesTests runs always.
"""

import os
import secrets
import sqlite3
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

import chat_db
import chat_features_db
import e2ee_db
import platform_db
import public_attachments_db
import read_markers_db
import run_migrations
import support_db
from test_payload_limits import PG_URL, _local_only

LAZY_MODULES = (chat_features_db, read_markers_db, public_attachments_db, support_db)
# tables that used to be created on first use (on PostgreSQL)
FIRST_USE_TABLES = ("chat_message_pins", "chat_read_markers")


def _module_flags():
    return {
        chat_features_db: "_ready_for",
        read_markers_db: "_schema_ready_for",
        public_attachments_db: "_sqlite_schema_conn",
        support_db: "_sqlite_schema_ready_for",
    }


class _FreshDatabase:
    """A fresh PostgreSQL database with chat_db's pool pointed at it (restored afterwards)."""

    def setUp(self):
        import psycopg2
        import psycopg2.extensions

        _local_only(PG_URL)
        self.db = "zyphra_fresh_" + secrets.token_hex(6)
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"CREATE DATABASE {self.db};")
        admin.close()
        dsn = psycopg2.extensions.parse_dsn(PG_URL)
        dsn["dbname"] = self.db
        self.url = psycopg2.extensions.make_dsn(**dsn)
        self._saved = (chat_db._pg_pool, chat_db._use_sqlite_fallback, e2ee_db._e2ee_tables_initialized,
                       platform_db._platform_tables_initialized,
                       {m: getattr(m, f) for m, f in _module_flags().items()})
        self.pool = chat_db.ResilientConnectionPool(1, 40, self.url)
        self._patches = [patch.object(chat_db, "_ensure_initialized", lambda: None),
                         patch.object(chat_db, "init_chat_db", lambda: None)]
        for p in self._patches:
            p.start()
        chat_db._pg_pool, chat_db._use_sqlite_fallback = self.pool, False
        e2ee_db._e2ee_tables_initialized = platform_db._platform_tables_initialized = False

    def tearDown(self):
        import psycopg2

        for p in self._patches:
            p.stop()
        (chat_db._pg_pool, chat_db._use_sqlite_fallback, e2ee_db._e2ee_tables_initialized,
         platform_db._platform_tables_initialized, flags) = self._saved
        for m, value in flags.items():
            setattr(m, _module_flags()[m], value)
        self.pool.closeall()
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS {self.db} WITH (FORCE);")
        admin.close()

    def _tables(self):
        conn = self.pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public';")
                names = {r[0] for r in cur.fetchall()}
            conn.rollback()
            return names
        finally:
            self.pool.putconn(conn)

    def _burst_first_requests(self, n=24):
        """n simultaneous first requests that each need a first-use table."""
        gate = threading.Barrier(n)
        errors = []
        run = secrets.token_hex(4)  # fresh keys: the modules cache answers in memory, these must reach the database

        def first(i):
            gate.wait()
            try:
                if i % 3 == 0:
                    chat_features_db.get_disappearing_ttl(f"dm:{run}:{i}")
                elif i % 3 == 1:
                    read_markers_db.unread_counts(f"usr_{run}_{i}")
                else:
                    chat_features_db.list_pins(f"dm:{run}:{i}")
            except Exception as exc:  # noqa: BLE001 - reported by the test
                errors.append(f"{type(exc).__name__}: {str(exc).splitlines()[0][:120]}")

        threads = [threading.Thread(target=first, args=(i,), daemon=True) for i in range(n)]
        [t.start() for t in threads]
        [t.join(60) for t in threads]
        return errors


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class FreshPostgresDatabaseTests(_FreshDatabase, unittest.TestCase):
    def test_startup_creates_every_table_before_any_request(self):
        self.assertFalse(set(FIRST_USE_TABLES) & self._tables())
        run_migrations.run_all_migrations()
        self.assertTrue(set(FIRST_USE_TABLES) <= self._tables())
        # ... and the modules know it, so no request runs CREATE TABLE
        with patch.object(chat_db, "lock_schema_init", side_effect=AssertionError("DDL during a request")):
            self.assertEqual(self._burst_first_requests(), [])

    def test_concurrent_first_requests_after_startup(self):
        run_migrations.run_all_migrations()
        self.assertEqual(self._burst_first_requests(), [])

    def test_concurrent_first_use_is_race_free_even_without_the_startup_step(self):
        """As if startup only got as far as the core tables (the app's fallback when migrations fail):
        the first-use tables are created by the requests themselves, all at once, without an error."""
        for _ in range(3):
            e2ee_db.ensure_e2ee_tables()
            platform_db.ensure_platform_tables()
            for m, flag in _module_flags().items():
                setattr(m, flag, None)
            self.assertEqual(self._burst_first_requests(32), [])
            self.assertTrue(set(FIRST_USE_TABLES) <= self._tables(), set(FIRST_USE_TABLES) - self._tables())
            # next round on another fresh database
            self.tearDown()
            self.setUp()

    def test_two_instances_starting_at_once(self):
        gate = threading.Barrier(2)
        errors = []

        def start():
            gate.wait()
            try:
                run_migrations.run_all_migrations()
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc)[:200])

        threads = [threading.Thread(target=start, daemon=True) for _ in range(2)]
        [t.start() for t in threads]
        [t.join(120) for t in threads]
        self.assertEqual(errors, [])
        conn = self.pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT version, count(*) FROM schema_migrations GROUP BY version HAVING count(*) > 1;")
                self.assertEqual(cur.fetchall(), [], "each migration applied once")
                cur.execute("SELECT count(*) FROM schema_migrations;")
                applied = cur.fetchone()[0]
            conn.rollback()
        finally:
            self.pool.putconn(conn)
        self.assertGreater(applied, 0)
        self.assertTrue(set(FIRST_USE_TABLES) <= self._tables())

    def test_existing_database_keeps_working_and_keeps_its_data(self):
        run_migrations.run_all_migrations()
        chat_features_db.set_pin("dm:keep", "emsg_keep", "usr_keep", True)
        for m, flag in _module_flags().items():
            setattr(m, flag, None)     # a restart: the app starts again on the same database
        run_migrations.run_all_migrations()
        self.assertEqual([p["message_id"] for p in chat_features_db.list_pins("dm:keep")], ["emsg_keep"])
        self.assertEqual(self._burst_first_requests(), [])

    def test_schema_lock_is_never_left_behind(self):
        run_migrations.run_all_migrations()
        for m, flag in _module_flags().items():
            setattr(m, flag, None)
        self._burst_first_requests()
        conn = self.pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory';")
                self.assertEqual(cur.fetchone()[0], 0)
            conn.rollback()
        finally:
            self.pool.putconn(conn)


class SqliteStartupTablesTests(unittest.TestCase):
    """SQLite (development): startup also creates the first-use tables."""

    def test_startup_creates_the_module_tables(self):
        saved_conn = chat_db._sqlite_conn
        saved = (e2ee_db._e2ee_tables_initialized, platform_db._platform_tables_initialized,
                 {m: getattr(m, f) for m, f in _module_flags().items()})
        fresh = sqlite3.connect(":memory:", check_same_thread=False)
        fresh.row_factory = sqlite3.Row
        try:
            chat_db._sqlite_conn = fresh
            e2ee_db._e2ee_tables_initialized = platform_db._platform_tables_initialized = False
            for m, flag in _module_flags().items():
                setattr(m, flag, None)
            with patch.object(chat_db, "init_chat_db", lambda: None):
                if not e2ee_db._is_pg():
                    run_migrations.run_all_migrations()
            names = {r[0] for r in fresh.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            self.assertTrue({"chat_message_pins", "chat_read_markers"} <= names, names)
        finally:
            chat_db._sqlite_conn = saved_conn
            e2ee_db._e2ee_tables_initialized, platform_db._platform_tables_initialized, flags = saved
            for m, value in flags.items():
                setattr(m, _module_flags()[m], value)
            fresh.close()


if __name__ == "__main__":
    unittest.main()
