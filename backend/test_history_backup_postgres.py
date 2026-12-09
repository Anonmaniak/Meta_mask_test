"""
On a REAL PostgreSQL: chat history backups (history_backup_db: key conflict lock, ownership checks,
first-copy-wins, delete-for-everyone, disappearing-message purge) and groups on every device
(group_info_db + e2ee_db.submit_mls_external_join_atomic).

Runs only when ZYPHRA_TEST_POSTGRES_URL points at a LOCAL PostgreSQL, inside a throwaway schema:

    ZYPHRA_TEST_POSTGRES_URL="postgresql://postgres@localhost:5432/postgres" \
        TESTING=1 python -m pytest backend/test_history_backup_postgres.py -q
"""
import json
import os
import secrets
import sys
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TESTING"] = "1"

import auth_cache
import chat_db
import e2ee_db
import history_backup_db
import group_info_db
from test_sync_cursor_postgres import PG_URL, _local_only


def _sql(q, params=()):
    conn = chat_db._pg_pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(q, params)
        conn.commit()
    finally:
        chat_db._pg_pool.putconn(conn)


def _user(wallet):
    uid = "usr_" + secrets.token_hex(8)
    now = e2ee_db.now_iso()
    _sql("INSERT INTO chat_users (user_id, created_at, updated_at) VALUES (%s, %s, %s);", (uid, now, now))
    _sql("INSERT INTO chat_user_wallets (wallet_address, user_id) VALUES (%s, %s);", (wallet, uid))
    return uid


def _dm(sender, recipient, expires=None):
    mid = "dm_" + secrets.token_hex(8)
    _sql(
        "INSERT INTO chat_dm_messages (message_id, conversation_id, sender_user_id, sender_device_id, "
        "sender_curve25519_key, sender_ed25519_key, recipient_user_id, protocol, ciphertexts_json, created_bucket, expires_at) "
        "VALUES (%s, %s, %s, 'dev_x', 'c', 'e', %s, 'OLM', %s, %s, %s);",
        (mid, e2ee_db.make_dm_conversation_id(sender, recipient), sender, recipient, json.dumps({}),
         e2ee_db.coarse_timestamp_iso(), expires),
    )
    return mid


def _item(mid):
    return {"message_id": mid, "iv_b64": "AAAAAAAAAAAAAAAA", "ciphertext_b64": secrets.token_hex(20)}


@unittest.skipUnless(PG_URL, "set ZYPHRA_TEST_POSTGRES_URL to a local PostgreSQL to run these tests")
class PostgresHistoryBackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg2

        _local_only(PG_URL)
        cls.schema = "zyphra_hist_test_" + secrets.token_hex(6)
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"CREATE SCHEMA {cls.schema};")
        admin.close()
        cls._saved = (chat_db._pg_pool, chat_db._use_sqlite_fallback, e2ee_db._e2ee_tables_initialized)
        cls.pool = chat_db.ResilientConnectionPool(1, 8, PG_URL, options=f"-c search_path={cls.schema}")
        cls._no_reinit = patch.object(chat_db, "_ensure_initialized", lambda: None)
        cls._no_reinit.start()
        chat_db._pg_pool = cls.pool
        chat_db._use_sqlite_fallback = False
        e2ee_db._e2ee_tables_initialized = False
        history_backup_db._schema_ready_for = None
        group_info_db._schema_ready_for = None
        auth_cache.invalidate_all()
        e2ee_db.ensure_e2ee_tables()
        history_backup_db.ensure_schema()
        group_info_db.ensure_schema()

    @classmethod
    def tearDownClass(cls):
        import psycopg2

        chat_db._pg_pool, chat_db._use_sqlite_fallback, e2ee_db._e2ee_tables_initialized = cls._saved
        history_backup_db._schema_ready_for = None
        group_info_db._schema_ready_for = None
        cls._no_reinit.stop()
        cls.pool.closeall()
        admin = psycopg2.connect(PG_URL)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"DROP SCHEMA IF EXISTS {cls.schema} CASCADE;")
        admin.close()

    def test_key_and_backups(self):
        wa, wb = "0x" + secrets.token_hex(20), "0x" + secrets.token_hex(20)
        a, b = _user(wa), _user(wb)
        self.assertTrue(history_backup_db.is_active_wallet_of_user(a, wa.upper().replace("0X", "0x")))
        self.assertFalse(history_backup_db.is_active_wallet_of_user(a, wb))

        history_backup_db.put_history_key(a, wa, "hk_one_xxxxxxxxxxxxxxxx", "iv", "wrapped")
        st = history_backup_db.get_history_key_state(a, wa)
        self.assertEqual(st["key"]["key_id"], "hk_one_xxxxxxxxxxxxxxxx")
        with self.assertRaises(history_backup_db.HistoryKeyConflict):
            history_backup_db.put_history_key(a, wa, "hk_two_xxxxxxxxxxxxxxxx", "iv", "wrapped")

        mid = _dm(a, b)
        with self.assertRaises(history_backup_db.HistoryKeyMismatch):
            history_backup_db.put_backups(a, "hk_two_xxxxxxxxxxxxxxxx", [_item(mid)])
        res = history_backup_db.put_backups(a, "hk_one_xxxxxxxxxxxxxxxx", [_item(mid), _item("dm_nope")])
        self.assertEqual(res, {"stored": [mid], "rejected": ["dm_nope"]})
        first = history_backup_db.get_backups(a, [mid])[0]["ciphertext_b64"]
        history_backup_db.put_backups(a, "hk_one_xxxxxxxxxxxxxxxx", [_item(mid)])
        self.assertEqual(history_backup_db.get_backups(a, [mid])[0]["ciphertext_b64"], first)
        self.assertEqual(history_backup_db.get_backups(b, [mid]), [])
        self.assertEqual(history_backup_db.get_backups(a, [mid], ids_only=True), [{"message_id": mid}])

        self.assertEqual(history_backup_db.delete_message(mid), 1)
        self.assertEqual(history_backup_db.get_backups(a, [mid]), [])

        soon = (e2ee_db.now_utc() + timedelta(minutes=5)).isoformat()
        mid2 = _dm(a, b, expires=soon)
        history_backup_db.put_history_key(b, wb, "hk_b_xxxxxxxxxxxxxxxxxx", "iv", "wrapped")
        history_backup_db.put_backups(b, "hk_b_xxxxxxxxxxxxxxxxxx", [_item(mid2)])
        # a copy made with an old key is replaced (PostgreSQL upsert path)
        _sql("UPDATE chat_history_backup SET key_id = 'hk_old' WHERE message_id = %s;", (mid2,))
        history_backup_db.put_backups(b, "hk_b_xxxxxxxxxxxxxxxxxx", [_item(mid2)])
        self.assertEqual(history_backup_db.get_backups(b, [mid2])[0]["key_id"], "hk_b_xxxxxxxxxxxxxxxxxx")
        self.assertEqual(len(history_backup_db.get_backups(b, [mid2])), 1)
        _sql("UPDATE chat_history_backup SET expires_at = %s WHERE message_id = %s;",
             ((e2ee_db.now_utc() - timedelta(minutes=1)).isoformat(), mid2))
        self.assertEqual(history_backup_db.get_backups(b, [mid2]), [])
        self.assertEqual(history_backup_db.purge_expired(), 1)

    def test_group_info_and_external_join(self):
        wa, wb, wc = ("0x" + secrets.token_hex(20) for _ in range(3))
        a, b, c = _user(wa), _user(wb), _user(wc)

        def dev(uid):
            did = "dev_pg_" + secrets.token_hex(6)
            _sql(
                "INSERT INTO chat_devices (device_id, user_id, device_label, ed25519_identity_key, curve25519_identity_key, "
                "bundle_signature, signed_payload) VALUES (%s, %s, 'w', 'e', 'c', 's', 'p');",
                (did, uid),
            )
            return did

        a1, b1, b2, c1 = dev(a), dev(b), dev(b), dev(c)
        gid = "grp_pg_" + secrets.token_hex(8)
        bucket = e2ee_db.coarse_timestamp_iso()
        _sql(
            "INSERT INTO chat_groups (group_id, mls_group_id_b64, name, creator_user_id, current_epoch, ciphersuite, "
            "created_bucket, updated_bucket) VALUES (%s, %s, 'g', %s, 3, 'cs', %s, %s);",
            (gid, secrets.token_hex(8), a, bucket, bucket),
        )
        for uid, did, role in ((a, a1, "admin"), (b, b1, "member")):
            _sql(
                "INSERT INTO chat_group_members (group_id, user_id, device_id, role, status, joined_epoch, updated_bucket) "
                "VALUES (%s, %s, %s, %s, 'active', 0, %s);",
                (gid, uid, did, role, bucket),
            )

        # GroupInfo: only for the current epoch, only newer than the stored one
        self.assertFalse(group_info_db.put_group_info(gid, 2, "old", a, a1))
        self.assertTrue(group_info_db.put_group_info(gid, 3, "gi3", a, a1))
        self.assertFalse(group_info_db.put_group_info(gid, 3, "again", b, b1))
        self.assertEqual(group_info_db.get_group_info(gid)["group_info_b64"], "gi3")
        self.assertEqual(group_info_db.get_group_info_epochs([gid, "grp_none"]), {gid: 3})

        # external join: outsider / foreign device / stale epoch refused; new device of a member accepted
        with self.assertRaises(PermissionError):
            e2ee_db.submit_mls_external_join_atomic(gid, c, c1, 3, "commit")
        with self.assertRaises(PermissionError):
            e2ee_db.submit_mls_external_join_atomic(gid, b, a1, 3, "commit")
        with self.assertRaises(e2ee_db.EpochConflictError):
            e2ee_db.submit_mls_external_join_atomic(gid, b, b2, 2, "commit")
        res = e2ee_db.submit_mls_external_join_atomic(gid, b, b2, 3, "commit")
        self.assertEqual(res["epoch"], 4)
        auth_cache.invalidate_all()
        self.assertTrue(e2ee_db.is_active_group_member(gid, b, b2))
        self.assertEqual(e2ee_db.get_mls_group(gid)["current_epoch"], 4)
        self.assertTrue(group_info_db.put_group_info(gid, 4, "gi4", b, b2))


if __name__ == "__main__":
    unittest.main()