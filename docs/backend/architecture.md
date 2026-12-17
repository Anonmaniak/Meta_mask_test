# Backend Architecture & Technical Implementation

## 1. Technical Stack Overview

- **Runtime**: Python 3.10+ (tested on Python 3.14)
- **Framework**: [FastAPI](https://fastapi.tiangolo.com/) + ASGI WebSockets (`uvicorn`)
- **Database Engine**: **Neon PostgreSQL** (`psycopg2` `ThreadedConnectionPool`, `DB_POOL_MIN=3`, `DB_POOL_MAX=10`) with liveness health pings (`SELECT 1` after `DB_POOL_VALIDATE_AFTER_SECS=25`), idle connection purging + `503 Retry-After: 1` recovery in `app.py`, and persistent SQLite (`backend/local_dev.sqlite3`) fallback for local development when `NEON_DATABASE_URL` is omitted (automatic `:memory:` SQLite strictly for unit testing).
- **One Membership Price**: the admin sets one monthly price in ETH (`membership_monthly_fee_eth`); a year costs exactly 12 x. There is no USD price, exchange rate or price oracle.
- **Ethereum Verification**: Read-only JSON-RPC client (`eth_rpc.py`) + `eth-account` (`EIP-4361` SIWE / `EIP-191` signature recovery)
- **Server-Side Cryptography**: `cryptography` (OpenSSL `Ed25519PublicKey` verification for device bundles, NIST `P-256` curve validation) + `hashlib` (`SHA-256`, salted `BLAKE2b` rate-limit keys) + `secrets`

> **Zero Custodial Escrow & Non-Custodial Verification**: All legacy payment/escrow workers, MongoDB dependencies, legacy `Level 7+` qualification, wallet-balance checks and paid-group tiers have been removed: paid membership is the only access requirement. Persistent data lives exclusively in normalized PostgreSQL tables or persistent local SQLite. The system features an authoritative, server-side verified on-chain payment record system (`payment_records`) and read-only Ethereum JSON-RPC balance/receipt verification (`eth_rpc.py`). Zero custodial private keys are stored.

---

## 2. Request & Real-Time Architecture

```mermaid
flowchart LR
    Client["Browser SPA"] -- "HTTPS REST" --> SecurityMW["RequestBodyLimit + Security Headers & Scrubbed Logger\n(app.py)"]
    Client -- "WSS /ws/public-chat" --> PubHub["PublicChatHub\n(platform_routes.py - Paid Members)"]
    Client -- "WSS /ws/member-presence" --> PresHub["MemberPresenceHub\n(platform_routes.py - Active Live, Excl. Admins)"]
    Client -- "WSS /ws/e2ee" --> E2EEHub["E2EERealtimeHub\n(e2ee_routes.py - DMs & MLS)"]

    SecurityMW --> PlatRouter["/api/platform/*\n(platform_routes.py)"]
    SecurityMW --> E2EERouter["/api/e2ee/*\n(e2ee_routes.py)"]

    PlatRouter --> AdminAuth["admin_auth.py\n(/Admin456 Login & Sessions)"]
    PlatRouter --> PlatDB["platform_db.py\n(Pricing, Payments, Support, RBAC)"]
    PlatRouter --> SupportDB["support_db.py\n(Talk to Admin Threads)"]
    PlatRouter --> EthRPC["eth_rpc.py\n(RPC_URL + Mainnet RPC_URL_FALLBACK)"]
    E2EERouter --> E2EEDB["e2ee_db.py"]
    PlatRouter --> ChatDB["chat_db.py"]

    PlatDB --> PG[("Neon PostgreSQL / SQLite")]
    SupportDB --> PG
    E2EEDB --> PG
    ChatDB --> PG
```

---

## 3. Core Architectural Invariants

1. **Permanent Internal `user_id`**:
   - Every user record in `chat_users` is keyed by immutable `usr_<24-hex>`.
   - Changing `@username` or rotating primary Ethereum wallets updates `chat_users` / `chat_user_wallets`, appends to `username_history` / `wallet_change_history`, and revokes stale wallet sessions without breaking conversation foreign keys or E2EE device identities.
2. **Idempotent On-Chain Payment Verification & Recipient Validation**:
   - Submitted transaction hashes (`POST /api/platform/payments/verify`) are verified via Ethereum JSON-RPC receipts (`eth_getTransactionReceipt` + `eth_getTransaction`), on the network `RPC_URL` serves (`eth_rpc.expected_chain_id()`: Sepolia `chain_id=11155111` only when `RPC_URL` answers Sepolia to `eth_chainId` and test payments are permitted via local dev or `ALLOW_TESTNET_PAYMENTS=true`; Mainnet `chain_id=1` in every other case, including when `RPC_URL` is unreachable—never an admin setting or browser input). `RPC_URL` is the primary endpoint; on Mainnet only, `RPC_URL_FALLBACK` is used when the primary is down. Each endpoint must answer `eth_chainId` with the expected chain before use; otherwise verification fails closed. Mainnet requires `PAYMENT_MAINNET_CONFIRMATIONS` (default `3`); Sepolia requires `1`.
   - Authoritative destination check: transaction recipient must match the server-controlled `authorized_payment_destination` setting (or prior destination during the 30-min `PAYMENT_PREVIOUS_SETTINGS_GRACE_MINUTES` window after an admin settings change). Wrong-destination and pending contract-creation transactions (`to=None`) are rejected immediately (`failed`).
   - Sender check: transaction sender must match any active linked wallet of the authenticated user (`allowed_senders`).
   - Network check: transaction chain ID must match `eth_rpc.expected_chain_id()` (and on production-mode servers without `ALLOW_TESTNET_PAYMENTS=true`, a Sepolia `RPC_URL` fails closed so no payments are accepted); there is no runtime network switch or previous-network grace.
   - Unique constraints on `transaction_reference` ensure transactions cannot be processed twice or replayed, and concurrent subscription extensions are serialized via `pg_advisory_xact_lock`.
   - Purpose handling: `platform_entry` sets `chat_users.is_platform_paid = True` and grants monthly (`30` d) or yearly (`365` d) membership (with `billing_period="auto"` selecting yearly when covered). Groups are free; legacy in-flight `group_entry` payments still record into `payment_records` without granting paid-group access.
   - Pending, failed, or reversed transactions are strictly rejected.
3. **Zero-Plaintext E2EE Relay, Request-Body Limits & Device Ownership**:
   - `RequestBodyLimitMiddleware` (`app.py`) enforces per-route HTTP body size limits before parsing, auth, or DB work (`8 MiB` for attachment uploads, `4 MiB` for DM/group encrypted sends and MLS commits, `1 MiB` default), inspecting both declared `Content-Length` and chunked/streaming bodies (`413 Payload Too Large` / `400 Bad Request`).
   - All `/api/e2ee/dm/messages`, `/api/e2ee/groups/*/messages`, and `/api/e2ee/attachments` models enforce Pydantic `extra="forbid"` plus recursive `assert_zero_plaintext(...)` rejecting any field named `plaintext`, `text`, `body`, `message`, `private_key`, `seed_phrase`, or `pickle_key`. DM sends also enforce `StrictInt` `message_type`, strict base64/base64url `ciphertext_b64`, `DEVICE_ID_RE` keys, and `MAX_DM_DEVICE_CIPHERTEXTS = 256`.
   - `insert_dm_ciphertext` verifies `sender_device_id` is active for the sender (`SenderDeviceInactiveError` -> `403`) and every key in `device_ciphertexts` is an active device of the sender or recipient (`InvalidDmDevicesError` -> `422` `invalid_device_ciphertexts` with sorted `invalid_device_ids`, without leaking whether each ID is unknown, revoked, or belongs to another user).
   - DM attachment uploads validate scope via `_resolve_upload_attachment_scope` before base64 decoding or quota deduction (refuses muted users, enforces bidirectional `user_blocks` on both `usr_...` and `conv_...`, and verifies active DM participation).
4. **Optimistic Concurrency, Idempotent Sends & Commit-Ordered Cursors**:
   - `submit_mls_commit_atomic` locks the `chat_groups` row (`SELECT ... FOR UPDATE` on PostgreSQL) and requires `expected_epoch == current_epoch`, returning `HTTP 409 Conflict` with `missing_commits` if another member advanced the group first.
   - `insert_dm_ciphertext` and `insert_group_ciphertext` support idempotent retries: resending the same `message_id` from the same sender in the same DM/group returns the stored original (`replayed: true`) and suppresses duplicate WebSocket notifications and `@mention` alerts, while reusing a `message_id` across senders, chats, or DM/group tables raises `MessageIdConflictError` (`409` `{code: "message_id_conflict"}`). Group epoch mismatches return `409` `{code: "epoch_conflict", ...}` (unless the `message_id` is already stored as a replay for that sender/group).
   - On PostgreSQL, DM and group inserts take a per-conversation/group transaction-scoped advisory lock (`pg_advisory_xact_lock(seq_order_lock_key(...))`) inside the `INSERT ... WITH seq_order AS (...)` CTE so `seq` assignment order strictly matches commit visibility order, and `ensure_message_seq_cache_one()` ensures `chat_dm_messages` and `chat_group_messages` `seq` sequences remain at `CACHE 1`.
   - `chat_features_db.set_pin` executes inside `_in_transaction(..., lock_key="pins:" + scope_key)` (PostgreSQL `pg_advisory_xact_lock` / SQLite `RLock`) with strictly monotonic `pinned_at` (`+1 µs` on fast-clock ties) so concurrent pins never exceed `PIN_LIMIT` (`3`) or evict the wrong message; `chat_features_db._ready_for` and `support_db._sqlite_schema_ready_for` track DB connection/pool object identity (`is`). `chat_dm_messages` includes `(sender_user_id, seq)` and `(recipient_user_id, seq)` indexes for fast DM conversation listing.
5. **Server-Side Group Policy, Non-Blocking Real-Time & Paid-Member Access Enforcement**:
   - `eth_rpc.py` is used only to verify membership payment transactions. Wallet balances are never read: groups have no balance requirement, and sign-in, joining a group and sending messages make no RPC call.
   - Groups are always free (`update_group_policy_endpoint` and `upsert_group_access_policy` ignore legacy paid-group fields).
   - WebSocket DB authentication and wallet-identity lookups run inside `asyncio.to_thread(...)` so the single ASGI event loop stays non-blocking.
   - On Render/production, `app.py` keeps the service and Neon PostgreSQL warm via `/api/ping` (`KEEP_ALIVE_INTERVAL_SECS=600`) and `SELECT 1` (`NEON_KEEP_ALIVE_INTERVAL_SECS=240`).
   - Paid-Member Open Public Chat & Hardened Live Sockets: both `GET` and `POST` `/api/platform/public-chat/messages` and both live presence WebSockets (`/ws/public-chat`, `/ws/member-presence`) require a valid, unexpired, unrevoked, non-suspended **Paid Member** session (`_check_live_member` via cookie/Bearer or first-frame `token` within `10 s`). Presence (`Active Live`) is always bound to the session's `user:<user_id>` (never a frame wallet address), and live sockets enforce `_WS_MAX_PENDING_AUTH = 200`, `_WS_MAX_SOCKETS_PER_USER = 10` per channel (`4429`), `_WS_RECHECK_SECS = 60.0` periodic session/membership re-checks, and `_WS_IDLE_TIMEOUT_SECS = 120.0` idle closes (`4408`).
   - Admin Presence Exclusion: `E2EERealtimeHub` excludes administrators (`superadmin`, `moderator`, `ADMIN_WALLET_ADDRESSES`) from `active_live` counts and `is_user_online` status indicators.
6. **Environment Loading, Privacy, CORS & Log Hygiene**:
   - `app.py` explicitly loads `backend/.env` by absolute path (`load_dotenv(..., override=True)`) outside test runs (`_is_test_env()` / `eth_rpc.is_test_environment()` matching `TESTING=1`, `pytest`, and `unittest`).
   - `app.py` strips client IP/port and URL query strings from access logs, sets `Content-Security-Policy`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and scrubs validation/exception payloads before returning errors.
   - `CORSMiddleware` is registered outermost (after `detailed_request_logger`) so `413`/`500`/`503` responses carry CORS headers, and allows `FRONTEND_URL` origins plus any local dev/preview port (`localhost`, `127.0.0.1`, `[::1]`) via `allow_origin_regex`.
   - `CrossSiteRequestGuard` (`origin_policy.py`) rejects state-changing HTTP requests (`POST`, `PUT`, `PATCH`, `DELETE`) from disallowed origins (`Origin` outside the policy allowlist, `Origin: null`, multiple `Origin` headers, or `Sec-Fetch-Site: cross-site` without an `Origin`) with `403` before route handlers run, and `e2ee_routes.py` uses `_rate_lock` + `E2EERealtimeHub._copy(...)` snapshots for thread-safe worker reads.
   - `GET /api/health` calls `eth_rpc.peek_rpc_health_status()` with zero RPC network calls (probing runs once at startup and in `/api/platform/admin/overview` via non-blocking stale-while-revalidate `eth_rpc.get_cached_rpc_health_status()`, `RPC_HEALTH_TTL_SECS = 30.0`), and supports `?deep=1` to verify database liveness and wake a suspended Neon compute.
   - Dropped Neon/PostgreSQL connections caught by `detailed_request_logger` purge idle pool connections and respond with `503 Service Temporarily Unavailable` + `Retry-After: 1` (`retryable: true`).
7. **Hardened Standalone Admin Console Authentication & Fast Overview Queries (`admin_auth.py`, `platform_db.py`)**:
   - Credentials (`ADMIN_LOGIN_ID`, `ADMIN_LOGIN_PASSWORD`) live exclusively in server-side `.env` / host secrets and are never bundled into frontend code; login fails closed (`503`) if either variable is unset.
   - `attempt_login` performs constant-time `hmac.compare_digest` over `SHA-256` digests of both fields, applies a global slowdown (each failed attempt waits longer, up to 8 s) and a cap of `4` simultaneous attempts. It reads no IP or other visitor data, and there is intentionally no lockout, so a stranger can never lock the real admin out, refuses to run at all while the configured credentials fail the strength policy (`credential_problems`), executes zero SQL queries, and stores issued 256-bit random session tokens in memory strictly as `SHA-256` hashes with `30`-minute idle and `4`-hour absolute expiry (`POST /api/platform/admin/logout` revokes immediately). Emergency `ADMIN_TOKEN` headers are ignored unless at least `24` characters long.
   - `platform_db.admin_list_users` runs a single SQL query (eliminating N+1 per-user queries) to keep the auto-polling `/Admin456` console fast.

---

## 4. Unified Single-Command Execution (`python app.py` / `python App.py`)

The backend entrypoint integrates all operational bootstrap steps into a single executable command:

```bash
cd backend
python app.py
```

### Automated Startup Lifecycle:
1. **Dependency Auto-Detection (`_ensure_backend_dependencies`)**: Scans installed Python modules against `requirements.txt`. If any package is missing, it automatically installs dependencies via `pip` before starting the server.
2. **Automated Migration Runner (`run_all_migrations`)**: Applies each versioned migration in `migrations/` once (`001` through `016`, plus `019_subscriptions_per_network.sql`; `016` ties logins to devices and carries the membership price over to ETH, and `019` keys `member_subscriptions` per `chain_id`), tracked in `schema_migrations` under a PostgreSQL advisory lock so concurrent starts cannot double-apply. Each file runs in its own transaction, so a failing migration is rolled back completely and not recorded. `migrations/deferred/017_drop_legacy_levels.sql` (drop of the removed level / balance schema) and `deferred/018_clear_legacy_group_prices.sql` (old paid groups marked free) are deliberately not applied automatically.
3. **ASGI Server Launch**: Starts Uvicorn on `http://localhost:10000` with hot-reload enabled.
4. **Hermetic Test Optimization**: When running under `pytest`, `unittest`, or `TESTING=1` (`_is_test_env()` / `eth_rpc.is_test_environment()`), startup automatically isolates into in-memory SQLite and skips live RPC calls to guarantee fast execution without network blocking.
5. **Cross-Platform Case-Insensitive Trampoline**: Works identically when invoked as `python app.py` or `python App.py` from either the repository root or the `backend/` directory.
