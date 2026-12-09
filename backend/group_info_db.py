"""
Latest public MLS GroupInfo per group, so a member's NEW device can join their groups by itself.

A GroupInfo (RFC 9420 section 12.4.3) is signed by a group member and carries the group's public
ratchet tree and its `external_pub` key. It contains no message keys and cannot decrypt anything:
it only lets a device make an "external commit" that adds itself to the group's next epoch. The
server still decides who may do that (see e2ee_db.submit_mls_external_join_atomic: only a new device
of a member who is already active in the group).

Members upload a fresh GroupInfo after every epoch change they make (and when the stored one is
older than their own epoch), so it is current even when nobody else is online.
"""

from typing import Any, Dict, List, Optional

import chat_db
import e2ee_db

MAX_GROUP_INFO_B64 = 512 * 1024

_SCHEMA_PG = """
CREATE TABLE IF NOT EXISTS chat_group_info (
    group_id VARCHAR(64) PRIMARY KEY,
    epoch INT NOT NULL,
    group_info_b64 TEXT NOT NULL,
    publisher_user_id VARCHAR(64) NOT NULL,
    publisher_device_id VARCHAR(64) NOT NULL,
    updated_bucket VARCHAR(40) NOT NULL
);
"""

_SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS chat_group_info (
    group_id TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL,
    group_info_b64 TEXT NOT NULL,
    publisher_user_id TEXT NOT NULL,
    publisher_device_id TEXT NOT NULL,
    updated_bucket TEXT NOT NULL
);
"""

_schema_ready_for: Optional[object] = None


def _is_pg() -> bool:
    return e2ee_db._is_pg()


def _ensure_schema() -> None:
    global _schema_ready_for
    e2ee_db._ready()
    target = chat_db._pg_pool if _is_pg() else chat_db._sqlite_conn
    if _schema_ready_for is target and target is not None:
        return
    if _is_pg():
        conn = chat_db._pg_pool.getconn()
        try:
            with conn.cursor() as cur:
                chat_db.lock_schema_init(cur)
                cur.execute(_SCHEMA_PG)
            conn.commit()
        finally:
            chat_db._pg_pool.putconn(conn)
    else:
        with chat_db._sqlite_lock:
            chat_db._sqlite_conn.executescript(_SCHEMA_SQLITE)
            chat_db._sqlite_conn.commit()
    _schema_ready_for = target


def ensure_schema() -> None:
    _ensure_schema()


def get_group_info(group_id: str) -> Optional[Dict[str, Any]]:
    _ensure_schema()
    if _is_pg():
        conn = chat_db._pg_pool.getconn()
        try:
            with conn.cursor(cursor_factory=chat_db.RealDictCursor) as cur:
                cur.execute("SELECT group_id, epoch, group_info_b64 FROM chat_group_info WHERE group_id = %s;", (group_id,))
                row = cur.fetchone()
        finally:
            chat_db._pg_pool.putconn(conn)
    else:
        with chat_db._sqlite_lock:
            row = chat_db._sqlite_conn.execute(
                "SELECT group_id, epoch, group_info_b64 FROM chat_group_info WHERE group_id = ?", (group_id,)
            ).fetchone()
    return dict(row) if row else None


def get_group_info_epochs(group_ids: List[str]) -> Dict[str, int]:
    """group_id -> epoch of the stored GroupInfo (groups without one are left out)."""
    _ensure_schema()
    ids = list(dict.fromkeys(group_ids))
    if not ids:
        return {}
    out: Dict[str, int] = {}
    for i in range(0, len(ids), 200):
        chunk = ids[i:i + 200]
        if _is_pg():
            conn = chat_db._pg_pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT group_id, epoch FROM chat_group_info WHERE group_id = ANY(%s);", (chunk,))
                    rows = cur.fetchall()
            finally:
                chat_db._pg_pool.putconn(conn)
        else:
            marks = ",".join("?" for _ in chunk)
            with chat_db._sqlite_lock:
                rows = chat_db._sqlite_conn.execute(
                    f"SELECT group_id, epoch FROM chat_group_info WHERE group_id IN ({marks})", tuple(chunk)
                ).fetchall()
        for r in rows:
            out[r[0]] = int(r[1])
    return out


def put_group_info(group_id: str, epoch: int, group_info_b64: str, user_id: str, device_id: str) -> bool:
    """Stores the GroupInfo if it is for the group's CURRENT epoch and not older than the stored one.
    Returns False when it was not stored (stale)."""
    _ensure_schema()
    bucket = e2ee_db.coarse_timestamp_iso()
    if _is_pg():
        conn = chat_db._pg_pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT current_epoch FROM chat_groups WHERE group_id = %s FOR SHARE;", (group_id,))
                g = cur.fetchone()
                if not g or int(g[0]) != int(epoch):
                    conn.rollback()
                    return False
                cur.execute(
                    """
                    INSERT INTO chat_group_info (group_id, epoch, group_info_b64, publisher_user_id, publisher_device_id, updated_bucket)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (group_id) DO UPDATE SET
                        epoch = EXCLUDED.epoch, group_info_b64 = EXCLUDED.group_info_b64,
                        publisher_user_id = EXCLUDED.publisher_user_id,
                        publisher_device_id = EXCLUDED.publisher_device_id,
                        updated_bucket = EXCLUDED.updated_bucket
                    WHERE chat_group_info.epoch < EXCLUDED.epoch;
                    """,
                    (group_id, int(epoch), group_info_b64, user_id, device_id, bucket),
                )
                stored = cur.rowcount > 0
            conn.commit()
            return stored
        except Exception:
            conn.rollback()
            raise
        finally:
            chat_db._pg_pool.putconn(conn)
    with chat_db._sqlite_lock:
        cur = chat_db._sqlite_conn.cursor()
        g = cur.execute("SELECT current_epoch FROM chat_groups WHERE group_id = ?", (group_id,)).fetchone()
        if not g or int(g[0]) != int(epoch):
            return False
        cur.execute(
            """
            INSERT INTO chat_group_info (group_id, epoch, group_info_b64, publisher_user_id, publisher_device_id, updated_bucket)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(group_id) DO UPDATE SET
                epoch = excluded.epoch, group_info_b64 = excluded.group_info_b64,
                publisher_user_id = excluded.publisher_user_id,
                publisher_device_id = excluded.publisher_device_id,
                updated_bucket = excluded.updated_bucket
            WHERE chat_group_info.epoch < excluded.epoch
            """,
            (group_id, int(epoch), group_info_b64, user_id, device_id, bucket),
        )
        stored = cur.rowcount > 0
        chat_db._sqlite_conn.commit()
        return stored
