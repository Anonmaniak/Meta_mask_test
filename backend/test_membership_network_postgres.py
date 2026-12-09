"""
Migration 019 on a REAL PostgreSQL: existing memberships get the network of their latest verified
payment (or the network selected now), the primary key gains chain_id, and running it again changes
nothing.

    ZYPHRA_TEST_POSTGRES_URL="postgresql://postgres@localhost:5432/postgres" \\
        TESTING=1 python -m pytest backend/test_membership_network_postgres.py -q
"""
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

from test_sync_cursor_postgres import PG_URL, _local_only

MIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "migrations", "019_subscriptions_per_network.sql")


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class Migration019Tests(unittest.TestCase):
    def setUp(self):
        import psycopg2

        _local_only(PG_URL)
        self.schema = "zyphra_mig019_" + secrets.token_hex(5)
        self.conn = psycopg2.connect(PG_URL, options=f"-c search_path={self.schema}")
        self.conn.autocommit = True
        with self.conn.cursor() as cur:
            cur.execute(f"CREATE SCHEMA {self.schema};")
            cur.execute("""
                CREATE TABLE platform_settings (setting_key VARCHAR(64) PRIMARY KEY, setting_value_json JSONB);
                CREATE TABLE payment_records (
                    payment_id TEXT PRIMARY KEY, user_id TEXT, chain_id INT, status TEXT, purpose TEXT,
                    target_id TEXT, verified_at TIMESTAMPTZ);
                CREATE TABLE member_subscriptions (
                    user_id VARCHAR(64) NOT NULL, scope_type VARCHAR(16) NOT NULL, scope_id VARCHAR(128) NOT NULL,
                    paid_until TIMESTAMPTZ NOT NULL, last_period VARCHAR(8) NOT NULL DEFAULT 'monthly',
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (user_id, scope_type, scope_id));
                INSERT INTO platform_settings VALUES ('default_balance_chain_id', '1');
                -- u_sep paid on Sepolia; u_both paid Sepolia then Mainnet (latest wins); u_old has no payment
                INSERT INTO payment_records VALUES
                  ('p1', 'u_sep', 11155111, 'verified', 'platform_entry', NULL, now() - interval '3 days'),
                  ('p2', 'u_both', 11155111, 'verified', 'platform_entry', NULL, now() - interval '5 days'),
                  ('p3', 'u_both', 1, 'verified', 'platform_entry', NULL, now() - interval '1 days'),
                  ('p4', 'u_sep', 1, 'failed', 'platform_entry', NULL, now()),
                  ('p5', 'u_grp', 11155111, 'verified', 'group_entry', 'grp_1', now());
                INSERT INTO member_subscriptions (user_id, scope_type, scope_id, paid_until) VALUES
                  ('u_sep', 'platform', 'platform', now() + interval '20 days'),
                  ('u_both', 'platform', 'platform', now() + interval '50 days'),
                  ('u_old', 'platform', 'platform', now() + interval '10 days'),
                  ('u_grp', 'group', 'grp_1', now() + interval '10 days');
            """)

    def tearDown(self):
        with self.conn.cursor() as cur:
            cur.execute(f"DROP SCHEMA IF EXISTS {self.schema} CASCADE;")
        self.conn.close()

    def _run(self):
        with open(MIG, encoding="utf-8") as f, self.conn.cursor() as cur:
            cur.execute(f.read())

    def test_backfill_primary_key_and_idempotent(self):
        self._run()
        self._run()  # also run at every start-up: must be a no-op the second time
        with self.conn.cursor() as cur:
            cur.execute("SELECT user_id, scope_type, chain_id FROM member_subscriptions ORDER BY user_id;")
            got = {(r[0], r[1]): r[2] for r in cur.fetchall()}
            self.assertEqual(got, {
                ("u_both", "platform"): 1,
                ("u_grp", "group"): 11155111,
                ("u_old", "platform"): 1,       # no payment: the network selected now (Mainnet here)
                ("u_sep", "platform"): 11155111,
            })
            cur.execute("""
                SELECT array_agg(a.attname ORDER BY a.attname) FROM pg_constraint c
                JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
                WHERE c.conrelid = 'member_subscriptions'::regclass AND c.contype = 'p';""")
            self.assertEqual(sorted(cur.fetchone()[0]), ["chain_id", "scope_id", "scope_type", "user_id"])
            # the same member can now hold a Sepolia AND a Mainnet membership
            cur.execute("INSERT INTO member_subscriptions (user_id, scope_type, scope_id, chain_id, paid_until) "
                        "VALUES ('u_sep', 'platform', 'platform', 1, now() + interval '30 days');")
            cur.execute("SELECT COUNT(*) FROM member_subscriptions WHERE user_id = 'u_sep';")
            self.assertEqual(cur.fetchone()[0], 2)


if __name__ == "__main__":
    unittest.main()
