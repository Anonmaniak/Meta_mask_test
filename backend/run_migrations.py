"""
Version-controlled SQL Migration Runner for Zyphra Chat Platform.

Usage:
    python run_migrations.py

Applies all pending `migrations/*.sql` files against `NEON_DATABASE_URL` (PostgreSQL),
or initializes the local SQLite fallback schema when running in offline development mode.
"""

import os
import sys
import glob

try:
    from dotenv import load_dotenv
    # Never under a test runner: tests must not pick up a developer's real .env (its NEON_DATABASE_URL,
    # RPC_URL or ALLOW_TESTNET_PAYMENTS), which could point a test run at the live database.
    if not (os.getenv("TESTING") == "1" or "pytest" in sys.modules or "unittest" in sys.modules):
        load_dotenv()
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import chat_db
import e2ee_db
import platform_db
import chat_features_db
import public_attachments_db
import read_markers_db
import support_db
import history_backup_db
import group_info_db


def _ensure_module_tables() -> None:
    """Tables that these modules would otherwise create on the first request that needs them: create
    them now, before the app serves anything, so no request runs CREATE TABLE (and a burst of first
    requests on a fresh database cannot race to create the same table)."""
    for module in (chat_features_db, read_markers_db, public_attachments_db, support_db, history_backup_db, group_info_db):
        module.ensure_schema()


def run_all_migrations() -> None:
    chat_db.init_chat_db()
    e2ee_db.ensure_e2ee_tables()
    platform_db.ensure_platform_tables()

    if not e2ee_db._is_pg():
        _ensure_module_tables()
        print("[OK] Local SQLite schema initialized with all chat, E2EE, and platform tables.")
        return

    mig_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "migrations")
    sql_files = sorted(glob.glob(os.path.join(mig_dir, "*.sql")))

    conn = chat_db._pg_pool.getconn()
    try:
        with conn.cursor() as cur:
            chat_db.lock_schema_init(cur)  # app instances starting together apply migrations one at a time
            cur.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(64) PRIMARY KEY,
                    applied_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
            """)
            conn.commit()

            for filepath in sql_files:
                version = os.path.basename(filepath)
                chat_db.lock_schema_init(cur)  # re-taken for each migration's own transaction
                cur.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = %s;",
                    (version,),
                )
                if cur.fetchone():
                    print(f"[SKIP] Migration already applied: {version}")
                    continue

                with open(filepath, "r", encoding="utf-8") as f:
                    sql_text = f.read()

                cur.execute(sql_text)
                cur.execute(
                    "INSERT INTO schema_migrations (version) VALUES (%s);",
                    (version,),
                )
                conn.commit()
                print(f"[APPLIED] {version}")
    except Exception:
        conn.rollback()
        raise
    finally:
        chat_db._pg_pool.putconn(conn)

    # Message sync ordering needs the DM/group seq sequences at CACHE 1. Checked after every migration
    # so neither a migration nor a manual change can silently break it (restores it and logs an error).
    e2ee_db.ensure_message_seq_cache_one()
    _ensure_module_tables()

    platform_db.seed_default_settings()
    print("[OK] All PostgreSQL migrations applied and default settings seeded.")


if __name__ == "__main__":
    run_all_migrations()

