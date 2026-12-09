"""
Encrypted chat history that follows the member to every device (not one browser only).

Private chats (Olm) and groups (MLS) encrypt each message for the devices that exist when it is sent.
A browser that signs in later (a new laptop, a phone, a cleared browser) therefore cannot read those
older messages from the per-device copies. To let a member read their whole history on any device,
each of the member's devices also uploads every message it can read, encrypted again under the
member's own "history key", and a new device downloads and decrypts them.

What the server holds (and cannot read):
- `chat_history_keys`: the member's history key, wrapped (AES-256-GCM) once per linked wallet under a
  key that only that wallet's signature of a fixed text can produce. The server never sees the
  signature or the key. `key_id` is a random label so all wallets of one member share ONE key.
- `chat_history_backup`: one row per member and message: AES-256-GCM ciphertext of the message under
  the history key. Only the member's own sessions can store or fetch their rows.

A message's backup rows are removed when it is deleted for everyone or disappears (see
`delete_message` and `purge_expired`), exactly like the per-device copies.

Works on PostgreSQL and the SQLite fallback; tables are created here (and at startup via run_migrations).
"""

from datetime import timezone
from typing import Any, Dict, Iterable, List, Optional

import chat_db
import e2ee_db

MAX_ITEMS_PER_REQUEST = 100
MAX_CIPHERTEXT_B64 = 96 * 1024  # one encrypted message envelope (text + attachment keys + reply quote)

_SCHEMA_PG = """
CREATE TABLE IF NOT EXISTS chat_history_keys (
    user_id VARCHAR(64) NOT NULL,
    wallet_address VARCHAR(42) NOT NULL,
    key_id VARCHAR(64) NOT NULL,
    iv_b64 VARCHAR(32) NOT NULL,
    wrapped_key_b64 VARCHAR(128) NOT NULL,
    updated_bucket VARCHAR(40) NOT NULL,
    PRIMARY KEY (user_id, wallet_address)
);
CREATE TABLE IF NOT EXISTS chat_history_backup (
    user_id VARCHAR(64) NOT NULL,
    message_id VARCHAR(64) NOT NULL,
    key_id VARCHAR(64) NOT NULL,
    iv_b64 VARCHAR(32) NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE,
    created_bucket VARCHAR(40) NOT NULL,
    PRIMARY KEY (user_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_hist_backup_msg ON chat_history_backup(message_id);
CREATE INDEX IF NOT EXISTS idx_hist_backup_expires ON chat_history_backup(expires_at) WHERE expires_at IS NOT NULL;
"""

_SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS chat_history_keys (
    user_id TEXT NOT NULL,
    wallet_address TEXT NOT NULL,
    key_id TEXT NOT NULL,
    iv_b64 TEXT NOT NULL,
    wrapped_key_b64 TEXT NOT NULL,
    updated_bucket TEXT NOT NULL,
    PRIMARY KEY (user_id, wallet_address)
);
CREATE TABLE IF NOT EXISTS chat_history_backup (
    user_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    iv_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    expires_at TEXT,
    created_bucket TEXT NOT NULL,
    PRIMARY KEY (user_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_hist_backup_msg ON chat_history_backup(message_id);
CREATE INDEX IF NOT EXISTS idx_hist_backup_expires ON chat_history_backup(expires_at);
"""

_schema_ready_for: Optional[object] = None


class HistoryKeyConflict(Exception):
    """A different history key already exists for this member (another device created it first)."""

    def __init__(self, existing_key_id: str):
        super().__init__("A different chat history key already exists for this account")
        self.existing_key_id = existing_key_id


class HistoryKeyMismatch(Exception):
    """A backup was made with a key that is not the member's registered history key."""

    def __init__(self, current_key_id: Optional[str]):
        super().__init__("This copy was made with an old or unknown chat history key")
        self.current_key_id = current_key_id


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
    """Creates this module's tables. Called at startup (run_migrations)."""
    _ensure_schema()


def _norm_wallet(addr: str) -> str:
    return (addr or "").strip().lower()


def _fetchall(sql: str, params: tuple) -> List[Dict[str, Any]]:
    if _is_pg():
        conn = chat_db._pg_pool.getconn()
        try:
            with conn.cursor(cursor_factory=chat_db.RealDictCursor) as cur:
                cur.execute(sql.replace("?", "%s"), params)
                return [dict(r) for r in cur.fetchall()]
        finally:
            chat_db._pg_pool.putconn(conn)
    with chat_db._sqlite_lock:
        cur = chat_db._sqlite_conn.cursor()
        cur.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]


def _execute(sql: str, params: tuple) -> int:
    if _is_pg():
        conn = chat_db._pg_pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(sql.replace("?", "%s"), params)
                n = int(cur.rowcount or 0)
            conn.commit()
            return n
        except Exception:
            conn.rollback()
            raise
        finally:
            chat_db._pg_pool.putconn(conn)
    with chat_db._sqlite_lock:
        cur = chat_db._sqlite_conn.cursor()
        cur.execute(sql, params)
        chat_db._sqlite_conn.commit()
        return int(cur.rowcount or 0)


# ----------------------------------------------------------------------------------------------
# History key (wrapped per wallet)
# ----------------------------------------------------------------------------------------------

def is_active_wallet_of_user(user_id: str, wallet_address: str) -> bool:
    _ensure_schema()
    rows = _fetchall(
        "SELECT wallet_address, status FROM chat_user_wallets WHERE user_id = ?",
        (user_id,),
    )
    want = _norm_wallet(wallet_address)
    return any(_norm_wallet(r["wallet_address"]) == want and (r.get("status") or "active") == "active" for r in rows)


def get_history_key_state(user_id: str, wallet_address: str) -> Dict[str, Any]:
    """The wrapped key for this wallet (if any), and whether the member already has a key at all."""
    _ensure_schema()
    rows = _fetchall(
        "SELECT wallet_address, key_id, iv_b64, wrapped_key_b64 FROM chat_history_keys WHERE user_id = ?",
        (user_id,),
    )
    want = _norm_wallet(wallet_address)
    mine = next((r for r in rows if _norm_wallet(r["wallet_address"]) == want), None)
    return {
        "key": (
            {"key_id": mine["key_id"], "iv_b64": mine["iv_b64"], "wrapped_key_b64": mine["wrapped_key_b64"]}
            if mine
            else None
        ),
        "existing_key_id": rows[0]["key_id"] if rows else None,
    }


def put_history_key(user_id: str, wallet_address: str, key_id: str, iv_b64: str, wrapped_key_b64: str) -> None:
    """Stores the key wrapped for one wallet. Every wallet of a member must wrap the SAME key."""
    _ensure_schema()
    wallet = _norm_wallet(wallet_address)
    bucket = e2ee_db.coarse_timestamp_iso()
    if _is_pg():
        conn = chat_db._pg_pool.getconn()
        try:
            with conn.cursor() as cur:
                # Serialise per member so two devices creating the first key at once cannot both win.
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s));", (f"history_key:{user_id}",))
                cur.execute("SELECT key_id FROM chat_history_keys WHERE user_id = %s LIMIT 1;", (user_id,))
                row = cur.fetchone()
                if row and row[0] != key_id:
                    conn.rollback()
                    raise HistoryKeyConflict(row[0])
                cur.execute(
                    """
                    INSERT INTO chat_history_keys (user_id, wallet_address, key_id, iv_b64, wrapped_key_b64, updated_bucket)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (user_id, wallet_address) DO UPDATE SET
                        key_id = EXCLUDED.key_id, iv_b64 = EXCLUDED.iv_b64,
                        wrapped_key_b64 = EXCLUDED.wrapped_key_b64, updated_bucket = EXCLUDED.updated_bucket;
                    """,
                    (user_id, wallet, key_id, iv_b64, wrapped_key_b64, bucket),
                )
            conn.commit()
        except HistoryKeyConflict:
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            chat_db._pg_pool.putconn(conn)
        return
    with chat_db._sqlite_lock:
        cur = chat_db._sqlite_conn.cursor()
        cur.execute("SELECT key_id FROM chat_history_keys WHERE user_id = ? LIMIT 1", (user_id,))
        row = cur.fetchone()
        if row and row[0] != key_id:
            raise HistoryKeyConflict(row[0])
        cur.execute(
            """
            INSERT INTO chat_history_keys (user_id, wallet_address, key_id, iv_b64, wrapped_key_b64, updated_bucket)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, wallet_address) DO UPDATE SET
                key_id = excluded.key_id, iv_b64 = excluded.iv_b64,
                wrapped_key_b64 = excluded.wrapped_key_b64, updated_bucket = excluded.updated_bucket
            """,
            (user_id, wallet, key_id, iv_b64, wrapped_key_b64, bucket),
        )
        chat_db._sqlite_conn.commit()


# ----------------------------------------------------------------------------------------------
# Message backups
# ----------------------------------------------------------------------------------------------

def _chunks(items: List[str], n: int) -> Iterable[List[str]]:
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _readable_messages(user_id: str, message_ids: List[str]) -> Dict[str, Optional[str]]:
    """message_id -> expires_at (or None) for the given ids that this member may keep a copy of:
    a private message they sent or received, or a group message of a group they belong / belonged to.
    Deleted and already-disappeared messages are left out."""
    out: Dict[str, Optional[str]] = {}
    if not message_ids:
        return out
    now = e2ee_db.now_utc()
    for chunk in _chunks(message_ids, 200):
        marks = ",".join("?" for _ in chunk)
        dm_rows = _fetchall(
            f"SELECT message_id, expires_at FROM chat_dm_messages WHERE message_id IN ({marks}) "
            "AND deleted_at IS NULL AND (sender_user_id = ? OR recipient_user_id = ?)",
            (*chunk, user_id, user_id),
        )
        grp_rows = _fetchall(
            f"SELECT m.message_id, m.expires_at FROM chat_group_messages m WHERE m.message_id IN ({marks}) "
            "AND m.deleted_at IS NULL AND (m.sender_user_id = ? OR EXISTS "
            "(SELECT 1 FROM chat_group_members gm WHERE gm.group_id = m.group_id AND gm.user_id = ?))",
            (*chunk, user_id, user_id),
        )
        for r in dm_rows + grp_rows:
            exp = e2ee_db._as_dt(r.get("expires_at"))
            if exp and exp <= now:
                continue
            out[r["message_id"]] = exp.astimezone(timezone.utc).isoformat() if exp else None
    return out


# First copy wins (copies of one message are identical), except a copy made with an old key, which is
# unreadable now and is replaced.
_UPSERT_OLD_KEY_PG = (
    "ON CONFLICT (user_id, message_id) DO UPDATE SET key_id = EXCLUDED.key_id, iv_b64 = EXCLUDED.iv_b64, "
    "ciphertext_b64 = EXCLUDED.ciphertext_b64, expires_at = EXCLUDED.expires_at, created_bucket = EXCLUDED.created_bucket "
    "WHERE chat_history_backup.key_id <> EXCLUDED.key_id;"
)
_UPSERT_OLD_KEY_SQLITE = (
    "ON CONFLICT(user_id, message_id) DO UPDATE SET key_id = excluded.key_id, iv_b64 = excluded.iv_b64, "
    "ciphertext_b64 = excluded.ciphertext_b64, expires_at = excluded.expires_at, created_bucket = excluded.created_bucket "
    "WHERE chat_history_backup.key_id <> excluded.key_id"
)


def current_key_id(user_id: str) -> Optional[str]:
    """The member's registered history key id (all their wallets wrap the same key), or None."""
    _ensure_schema()
    rows = _fetchall("SELECT key_id FROM chat_history_keys WHERE user_id = ? LIMIT 1", (user_id,))
    return rows[0]["key_id"] if rows else None


def put_backups(user_id: str, key_id: str, items: List[Dict[str, str]]) -> Dict[str, List[str]]:
    """Stores encrypted copies of messages for this member. Returns stored and rejected ids.
    A message that is not (yet) visible to the member is rejected; the client retries it later.
    Raises HistoryKeyMismatch when `key_id` is not the member's registered key."""
    _ensure_schema()
    current = current_key_id(user_id)
    if current is None or current != key_id:
        raise HistoryKeyMismatch(current)
    ids = list(dict.fromkeys(i["message_id"] for i in items))
    allowed = _readable_messages(user_id, ids)
    bucket = e2ee_db.coarse_timestamp_iso()
    stored: List[str] = []
    rejected: List[str] = []
    rows = []
    seen = set()
    for it in items:
        mid = it["message_id"]
        if mid in seen:
            continue
        seen.add(mid)
        if mid not in allowed:
            rejected.append(mid)
            continue
        rows.append((user_id, mid, key_id, it["iv_b64"], it["ciphertext_b64"], allowed[mid], bucket))
        stored.append(mid)
    if rows:
        sql = (
            "INSERT INTO chat_history_backup (user_id, message_id, key_id, iv_b64, ciphertext_b64, expires_at, created_bucket) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
        )
        if _is_pg():
            conn = chat_db._pg_pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.executemany(
                        sql.replace("?", "%s") + _UPSERT_OLD_KEY_PG,
                        rows,
                    )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                chat_db._pg_pool.putconn(conn)
        else:
            with chat_db._sqlite_lock:
                cur = chat_db._sqlite_conn.cursor()
                cur.executemany(sql + _UPSERT_OLD_KEY_SQLITE, rows)
                chat_db._sqlite_conn.commit()
    return {"stored": stored, "rejected": rejected}


def get_backups(user_id: str, message_ids: List[str], ids_only: bool = False) -> List[Dict[str, Any]]:
    """The member's own encrypted copies of these messages (only ones that have not disappeared)."""
    _ensure_schema()
    ids = list(dict.fromkeys(message_ids))
    if not ids:
        return []
    now = e2ee_db.now_utc()
    cols = "message_id, expires_at" if ids_only else "message_id, key_id, iv_b64, ciphertext_b64, expires_at"
    out: List[Dict[str, Any]] = []
    for chunk in _chunks(ids, 200):
        marks = ",".join("?" for _ in chunk)
        rows = _fetchall(
            f"SELECT {cols} FROM chat_history_backup WHERE user_id = ? AND message_id IN ({marks})",
            (user_id, *chunk),
        )
        for r in rows:
            exp = e2ee_db._as_dt(r.pop("expires_at", None))
            if exp and exp <= now:
                continue
            out.append(r)
    return out


def delete_message(message_id: str) -> int:
    """Deleted for everyone: drop every member's backup of that message."""
    _ensure_schema()
    return _execute("DELETE FROM chat_history_backup WHERE message_id = ?", (message_id,))


def purge_expired() -> int:
    """Disappearing messages whose time is up lose their backups too."""
    _ensure_schema()
    return _execute(
        "DELETE FROM chat_history_backup WHERE expires_at IS NOT NULL AND expires_at <= ?",
        (e2ee_db.now_utc().isoformat(),),
    )