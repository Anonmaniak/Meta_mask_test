"""
Several app instances starting at once against one fresh PostgreSQL database (Phase 2G).

test_fresh_database_init.test_two_instances_starting_at_once runs two THREADS in one Python process:
independent database connections, but shared module state (pool, flags). This test starts separate
operating-system PROCESSES, each running the production startup path (run_migrations.run_all_migrations,
which opens its own connection pool from NEON_DATABASE_URL), released at the same moment. It checks:
* every process starts without an error, on PostgreSQL (never the SQLite fallback);
* each migration is recorded exactly once;
* the resulting schema (tables, columns, defaults, indexes, constraints, sequences) is identical to
  the schema a single process creates on its own.

Runs only when ZYPHRA_TEST_POSTGRES_URL points at a LOCAL PostgreSQL. Every database it uses is created
for the test (CREATE DATABASE) and dropped afterwards. It never touches a remote database.
"""

import glob
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from test_payload_limits import PG_URL, _local_only

BACKEND = os.path.dirname(os.path.abspath(__file__))
PROCESSES = 3

_CHILD = r'''
import os, sys, time
backend, url, go = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, backend)
os.environ.pop("TESTING", None)
os.environ["NEON_DATABASE_URL"] = url         # set before any import: a local .env never overrides it
import chat_db, run_migrations                 # import first, so the processes race on the database only
while not os.path.exists(go):
    time.sleep(0.002)
run_migrations.run_all_migrations()
on_pg = chat_db._pg_pool is not None and not chat_db._use_sqlite_fallback
print("STARTED_ON", "postgresql" if on_pg else "sqlite")
'''

_FINGERPRINT = [
    ("columns", """SELECT table_name, column_name, data_type, is_nullable,
                          regexp_replace(coalesce(column_default, ''), '_seq[0-9]*''', '_seq''')
                   FROM information_schema.columns WHERE table_schema = 'public'"""),
    ("indexes", "SELECT tablename, indexname, indexdef FROM pg_indexes WHERE schemaname = 'public'"),
    ("constraints", """SELECT conrelid::regclass::text, conname, contype, pg_get_constraintdef(oid)
                       FROM pg_constraint WHERE connamespace = 'public'::regnamespace"""),
    ("sequences", "SELECT sequencename, cache_size, increment_by FROM pg_sequences WHERE schemaname = 'public'"),
]


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class MultiProcessStartupTests(unittest.TestCase):
    def setUp(self):
        _local_only(PG_URL)
        self.dbs = []
        self.tmp = tempfile.mkdtemp(prefix="zyphra_mp_")
        self.child = os.path.join(self.tmp, "start_instance.py")
        with open(self.child, "w", encoding="utf-8") as fh:
            fh.write(_CHILD)

    def tearDown(self):
        import psycopg2

        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            for name in self.dbs:
                cur.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE);")
        admin.close()

    def _fresh_db(self):
        import psycopg2
        import psycopg2.extensions

        name = "zyphra_mp_" + secrets.token_hex(6)
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"CREATE DATABASE {name};")
        admin.close()
        self.dbs.append(name)
        dsn = psycopg2.extensions.parse_dsn(PG_URL)
        dsn["dbname"] = name
        return psycopg2.extensions.make_dsn(**dsn)

    def _start(self, url, n):
        """Starts n instance processes, releases them together, returns [(exit code, stdout, stderr)]."""
        go = os.path.join(self.tmp, "go_" + secrets.token_hex(4))
        env = {k: v for k, v in os.environ.items() if k not in ("TESTING", "NEON_DATABASE_URL", "DATABASE_URL")}
        procs = [subprocess.Popen([sys.executable, self.child, BACKEND, url, go], env=env, cwd=self.tmp,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(n)]
        time.sleep(2.0)                      # all of them imported and waiting
        open(go, "w").close()                # ... go
        out = []
        for p in procs:
            try:
                so, se = p.communicate(timeout=120)
            except subprocess.TimeoutExpired:
                p.kill()
                so, se = p.communicate()
            out.append((p.returncode, so, se))
        return out

    def _fingerprint(self, url):
        import psycopg2

        conn = psycopg2.connect(url)
        try:
            with conn.cursor() as cur:
                fp = {}
                for name, sql in _FINGERPRINT:
                    cur.execute(sql)
                    fp[name] = sorted(tuple(str(x) for x in row) for row in cur.fetchall())
                cur.execute("SELECT version, count(*) FROM schema_migrations GROUP BY version ORDER BY version;")
                fp["migrations"] = cur.fetchall()
            return fp
        finally:
            conn.close()

    def test_instances_starting_together_in_separate_processes(self):
        reference = self._fresh_db()
        alone = self._start(reference, 1)
        self.assertEqual(alone[0][0], 0, alone[0][2][-2000:])

        shared = self._fresh_db()
        results = self._start(shared, PROCESSES)
        for code, so, se in results:
            self.assertEqual(code, 0, se[-2000:])
            self.assertIn("STARTED_ON postgresql", so, (so, se[-1000:]))

        expected_files = len(glob.glob(os.path.join(BACKEND, "migrations", "*.sql")))
        got, ref = self._fingerprint(shared), self._fingerprint(reference)
        self.assertEqual(len(got["migrations"]), expected_files)
        self.assertTrue(all(count == 1 for _, count in got["migrations"]), got["migrations"])
        for part in ("columns", "indexes", "constraints", "sequences"):
            self.assertEqual(got[part], ref[part], f"{part} differ from a single-instance start")
        self.assertGreater(len(got["columns"]), 100)

    def test_restarting_instances_on_an_existing_database(self):
        url = self._fresh_db()
        first = self._start(url, 1)
        self.assertEqual(first[0][0], 0, first[0][2][-2000:])
        before = self._fingerprint(url)
        again = self._start(url, PROCESSES)       # a deploy: new instances start on the same database
        for code, so, se in again:
            self.assertEqual(code, 0, se[-2000:])
        self.assertEqual(self._fingerprint(url), before, "a restart changes nothing")


if __name__ == "__main__":
    unittest.main()
