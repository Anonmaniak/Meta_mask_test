# System Architecture — Zyphra.in Chat Platform

**Zyphra.in** separates **Ethereum wallet authentication & on-chain payment verification** from **permanent internal account identity (`user_id`)** and **client-side End-to-End Encryption (E2EE)**.

---

## 1. High-Level Component Topology

```mermaid
flowchart TB
    subgraph Client["Browser Client (React 19 + TypeScript + Vite)"]
        UI["Chat SPA\n(WelcomeGate + Splash, Chats, Payments, Support, /settings, /Admin456)"]
        Net["resilientFetch + onWake\n(Cold-Start Retry & WS Wake)"]
        MM["MetaMask EIP-1193\n(SIWE EIP-4361 Signer Only)"]
        Olm["Vodozemac WASM\n(Olm v2 Double Ratchet)"]
        MLS["ts-mls + WebCrypto\n(RFC 9420 MLS TreeKEM)"]
        Vault["IndexedDB Vault\n(Non-Extractable AES-256-GCM Master Key)"]
    end

    subgraph Backend["FastAPI + WebSockets Service (Python)"]
        Auth["SIWE Verifier & Admin Guard\n(HttpOnly Cookie + SHA-256 Token Store + admin_auth.py)"]
        Plat["Platform Service\n(Pricing, Payments, Open Chat, Support, Blocks, RBAC)"]
        Pres["Presence Hub\n(/ws/member-presence [Active Live, Excl. Admins] + /ws/public-chat [Paid Members])"]
        Relay["Zero-Plaintext E2EE Relay\n(/api/e2ee/* + /ws/e2ee)"]
        RPC["Ethereum RPC Verifier\n(eth_getTransactionReceipt + eth_getTransaction)"]
    end

    subgraph Infra["External Infrastructure & Persistence"]
        PG[("Neon PostgreSQL\n(or local_dev.sqlite3 Fallback)")]
        ETH["Ethereum JSON-RPC (read-only)\nRPC_URL + Mainnet RPC_URL_FALLBACK"]
    end

    UI --> Net
    UI --> MM
    UI --> Olm
    UI --> MLS
    Olm <--> Vault
    MLS <--> Vault

    MM -- "Signed SIWE Challenge" --> Auth
    Net -- "HTTPS + /ws/public-chat (Paid Members)" --> Plat
    UI -- "WSS /ws/member-presence (Active Live)" --> Pres
    Olm -- "Ciphertext Envelopes (/ws/e2ee)" --> Relay
    MLS -- "MLS Commits, Welcomes & Ciphertexts" --> Relay

    Auth --> PG
    Plat --> PG
    Pres --> PG
    Relay --> PG
    Plat --> RPC
    RPC -- "eth_getTransactionReceipt / eth_getTransaction (Read-Only)" --> ETH
```

---

## 2. Permanent Identity & Wallet Rotation Flow

Every account is anchored to an immutable `user_id` (`usr_<24-hex>`). Usernames (`@handle`) and Ethereum wallets (`0x...`) are changeable attributes tracked with full historical audit logs (`username_history`, `wallet_change_history`):
- **Case-Insensitive Uniqueness**: Guaranteed across both PostgreSQL and SQLite via functional partial index `CREATE UNIQUE INDEX idx_chat_users_username_lower ON chat_users (LOWER(username)) WHERE username IS NOT NULL`.
- **Live Availability Endpoint**: Fast debounced checking via `GET /api/e2ee/account/username/check` validates regex, active database claims, and 30-day quarantine status.
- **Pure Identity Model**: Display Name has been eliminated across all schemas and UI views. Public identity is strictly anchored to the cryptographically bound `@username` and the immutable `user_id`.
- **1-Click Seamless SIWE**: Connecting MetaMask automatically chains wallet account connection and the EIP-4361 SIWE signature request in a single interaction.

```mermaid
sequenceDiagram
    participant User as Browser + MetaMask
    participant API as FastAPI (/api/e2ee)
    participant DB as Neon PostgreSQL

    User->>API: POST /auth/challenge (wallet 0xAAA, purpose="login")
    API->>DB: Insert single-use time-limited SIWE challenge
    API-->>User: EIP-4361 SIWE message + challenge_id
    User->>User: MetaMask personal_sign(challenge)
    User->>API: POST /auth/verify (signature)
    API->>DB: Resolve wallet -> permanent user_id (or create usr_...)
    API-->>User: Set HttpOnly cookie zyphra_session + profile (usr_..., is_platform_paid)

    Note over User,DB: Later: Authenticated Primary Wallet Replacement (0xAAA -> 0xBBB)
    User->>API: POST /auth/challenge (wallet 0xBBB, purpose="link_wallet")
    User->>API: POST /account/wallets/link (active session + 0xBBB signature, revoke_previous=true)
    API->>DB: Atomic TX: deactivate 0xAAA, activate 0xBBB, log wallet_change_history,\nrevoke old wallet sessions, issue fresh session for usr_...
    API-->>User: Same usr_..., preserved DMs, MLS groups & E2EE device keys!
```

---

## 3. Platform Admission Paywall & Server-Side Verified Payments

1. **Membership Payment (One ETH Price, Verified On-Chain)**:
   - The admin sets one monthly membership price in ETH (`membership_monthly_fee_eth`); a year costs exactly 12 x. `0` = free for everyone; no price set = payments closed and nobody gets in free. There is no USD price, exchange rate or price oracle.
   - Visitors start on `WelcomeGate` (after the one-time `WelcomeSplash`). Connected users without platform membership (`is_platform_paid == false`) are prompted with `PlatformAdmissionModal` displaying the monthly and yearly price in ETH and the authorized treasury destination (plus `"Already paid? Paste your transaction hash"` via `PasteTxHash.tsx`).
   - Access to the chat workspace is granted strictly after verified on-chain payment confirmation: at least the exact plan price in wei (no tolerance), on the server's active payment network (`eth_rpc.expected_chain_id()`, derived from `RPC_URL`'s `eth_chainId` with Sepolia allowed only in local dev or staging with `ALLOW_TESTNET_PAYMENTS=true`), to the treasury address, from one of the member's wallets.
2. **Free Groups & Payment Settings Grace Period**:
   - All encrypted groups are free and have no level, price or minimum-balance requirement (removed fields an older app sends are ignored; legacy `group_entry` transactions can still be verified into `payment_records` for admin refund tracking and unlock nothing).
   - Changing `PAYMENT_SETTING_KEYS` (monthly ETH price or treasury destination) pauses new payments for `PAYMENT_UPDATE_LOCK_MINUTES` (default `1` min) while accepting in-flight payments under `payment_settings_previous` for `PAYMENT_PREVIOUS_SETTINGS_GRACE_MINUTES` (default `30` min). The payment network follows `RPC_URL`'s `eth_chainId` via `eth_rpc.expected_chain_id()`.
3. **Authoritative On-Chain Payment Verification**:
   - `eth_rpc.py` queries Ethereum Mainnet (`1`) or Sepolia (`11155111`) via JSON-RPC (`eth_getTransactionReceipt` + `eth_getTransaction`).
   - **Verification Rules**:
     1. Transaction succeeded on-chain (`status == 1`) with `PAYMENT_MAINNET_CONFIRMATIONS` (default `3`) on Mainnet or `1` on Sepolia.
     2. Sender matches any active linked wallet of the authenticated user (`allowed_senders`).
     3. Recipient matches the server-controlled authorized treasury destination (`authorized_payment_destination`, or prior destination during the 30-min grace window).
     4. Transaction is on an allowed chain/network.
     5. Transaction has not been previously recorded (strict anti-replay on `transaction_reference`), and concurrent subscription extensions are serialized with `pg_advisory_xact_lock`.
   - Client-supplied balances, payment amounts, or recipient addresses are **never** accepted as authoritative.
   - Permanent records stored in `payment_records` with audit trail in `audit_logs`.

---

## 4. Messaging Security Boundaries

| Mode | Confidentiality Model | Protocol & Storage | Moderation & Access Control |
| :--- | :--- | :--- | :--- |
| **Open Public Chat** | **Public / Non-Confidential** (`PUBLIC` UI badge + `X-Chat-Room-Model: public-non-confidential`) | HTTPS/WSS transport; stored in `public_chat_messages` for public scrollback | Requires authenticated Paid Member (`_require_paid_member_ctx` on REST and `/ws/public-chat`, guest access removed); verified (`@username • VERIFIED`) badges, URI/burst spam guards, user block filtering, inline moderator removal, and user mutes/suspensions. **Presence**: `/ws/member-presence` authenticates signed-in Paid Members and binds `Active Live` to session `user:<user_id>` (excluding Admins and hidden-presence users; room header shows `{active_live} online now`). |
| **Private 1-to-1 Chat** | **End-to-End Encrypted (E2EE)** | **Olm v2 Double Ratchet** (`@towns-protocol/vodozemac`), Ed25519 device bundles, 60-digit Safety Numbers + SAS | Server sees only opaque ciphertexts (`assert_zero_plaintext`). Enforces active sender/participant device ownership (`422 invalid_device_ciphertexts` / `403`, max `256` device entries), idempotent `message_id` retries (`replayed`), bidirectional `user_blocks`, opt-in read receipts, infinite cursor pagination (`after_seq`), and voluntary client-submitted abuse reports. |
| **Encrypted Group Chat** | **End-to-End Encrypted (E2EE)** | **IETF RFC 9420 MLS** (`ts-mls`), TreeKEM epoch ratcheting, `AES-256-GCM` attachments | All groups are free; server enforces `group_access_policies` (`visibility`, invitation) and account standing on invites, join requests, MLS `add` commits, and group posts, plus idempotent `message_id` retries (`replayed`) and `409 epoch_conflict` / `message_id_conflict` separation; MLS enforces cryptographic pre-join and post-removal secrecy. Infinite cursor pagination (`after_seq`). |

---

## 5. Persistence, Reliability & Health

- **Database Layer**: Production connects to **Neon PostgreSQL** via `psycopg2.pool.ThreadedConnectionPool` (`DB_POOL_MIN=3`, `DB_POOL_MAX=10`) with liveness health checks (`SELECT 1` after `DB_POOL_VALIDATE_AFTER_SECS=25` idle seconds, plus retry on connect). If Neon credentials are unset in local development, it gracefully falls back to persistent **SQLite (`backend/local_dev.sqlite3`)** so data persists across restarts (refuses fallback in production unless `ALLOW_SQLITE_FALLBACK=1`).
- **Keep-Alive & Non-Blocking Real-Time**: On Render/production, `app.py` runs periodic keep-alive threads for the web service (`GET /api/ping` every `KEEP_ALIVE_INTERVAL_SECS=600` s) and Neon PostgreSQL (`SELECT 1` every `NEON_KEEP_ALIVE_INTERVAL_SECS=240` s, under Neon's 5-minute auto-suspend), while `auth_cache` caches hot read-only send/receive lookups and WebSocket DB auth/identity checks run via `asyncio.to_thread(...)`.
- **On-Demand RPC & Zero-RPC Health**: `GET /api/health` calls `eth_rpc.peek_rpc_health_status()` without triggering Ethereum RPC probes (probing runs at startup and on `/Admin456` overview via `get_cached_rpc_health_status()`, `RPC_HEALTH_TTL_SECS=30`). The RPC is used only to verify membership payments: never on login, joining a group or sending messages.
- **Cold-Start, Smart Polling & Idle-Socket Recovery**: On initial load, `main.tsx` calls `warmUpBackend()` (`GET /api/health?deep=1`) to wake Render/Neon. `Chat.tsx` uses `/ws/e2ee` live state (`isE2EERealtimeLive()`) to poll every `30 s` as a safety net while connected and `4.5 s` only when disconnected, skipping hidden tabs (`visibilitychange`), caches DM peer/own devices briefly (`20 s`), and scopes WebSocket refreshes to the active conversation. If a pooled PostgreSQL connection drops (`OperationalError` / `InterfaceError` / `PoolError`), `app.py` flushes idle pool sockets (`purge_idle_connections()`) and responds with `HTTP 503` + `Retry-After: 1` (`retryable: true`) so `resilientFetch.ts` automatically retries idempotent `GET`/`HEAD`/`OPTIONS` calls (and `retryOn503` writes) with jittered backoff.
- **Request-Body Size Limits, Cross-Site Guard & CORS Ordering**: `RequestBodyLimitMiddleware` (`app.py`) enforces per-route HTTP payload ceilings before body parsing, auth, or DB work—`8 MiB` for encrypted/public attachment uploads, `4 MiB` for DM/group encrypted sends and MLS commits, and `1 MiB` for all other routes—checking both declared `Content-Length` and chunked/streaming bodies (`413 Payload Too Large` / `400 Bad Request`). `CrossSiteRequestGuard` (`origin_policy.py`) rejects disallowed cross-site state-changing HTTP requests (`POST`/`PUT`/`PATCH`/`DELETE`) with `403` before route handlers execute. `CORSMiddleware` is registered outermost so `400`/`403`/`413`/`500`/`503` responses also include CORS headers, and allows `FRONTEND_URL` origins plus any local dev/preview port (`localhost`, `127.0.0.1`, `[::1]`) via `allow_origin_regex`.
- **Commit-Ordered `seq` Cursors & Vault Speed**: On PostgreSQL, DM and group message inserts acquire a per-conversation/group transaction-scoped advisory lock (`pg_advisory_xact_lock` via `seq_order_lock_key`) inside the `INSERT` CTE and `run_migrations.py` enforces `CACHE 1` (`ensure_message_seq_cache_one()`) on `chat_dm_messages` and `chat_group_messages` sequences so `after_seq` cursors never skip concurrently committed messages. On the client, `e2eeVault.ts` shares one `IDBDatabase` connection per tab (`vaultTransaction`), caches the non-extractable master key, preloads decrypted messages in parallel batches (`200`), auto-retries vault startup (`3 s`–`30 s` backoff), and uses `retryMessageId` / `sendWithDeviceRefresh` (`chatSync.ts`) for safe retries.
- **Transaction Rollback Protection**: Both SQLite and PostgreSQL connections roll back partial transactions upon errors to prevent multi-step write bleed.
- **Cross-Origin Session Recovery**: The client maintains session storage fallbacks for token verification across domains (`zyphra.in` on Vercel -> Render backend) and sets `SameSite=None; Secure` cookies in production HTTPS.

---

## 6. Relational Database Schema Summary (`migrations/` 001 through 016, plus 019)

- **Identity & Auth**: `chat_users` (`is_platform_paid`, `platform_paid_at`), `username_history`, `chat_user_wallets`, `wallet_change_history`, `chat_auth_challenges`, `chat_auth_sessions`
- **E2EE Key Material & Envelopes**: `chat_devices`, `chat_one_time_prekeys`, `chat_mls_key_packages`, `chat_dm_messages` (with `idx_dm_sender_seq` and `idx_dm_recipient_seq`), `chat_dm_receipts`, `chat_groups`, `chat_group_members`, `chat_group_commits`, `chat_group_welcomes`, `chat_group_messages`, `chat_attachments`, `chat_identity_events`
- **Admission, Subscriptions & Grants**: `payment_records` (authoritative verified on-chain payments with `purpose` and `target_id`), `member_subscriptions` (`009`–`010`, `019` per-network key), `access_grants` (`014`), `platform_settings` (including `payments_updating_until` and `payment_settings_previous`), `group_access_policies` (`visibility`, `require_invitation`; legacy fee, level and minimum-balance columns unused), `wallet_balance_snapshots` (legacy, unused; dropped by deferred migration `017`)
- **Public Chat, Chat Features, Support & Read Markers**: `public_chat_messages`, `public_chat_attachments` (`011`), `public_chat_replies` (`013`), `chat_read_markers` (`012`), `chat_message_pins`, `chat_disappearing`, `chat_group_settings`, `chat_conversation_prefs`, `public_chat_reactions`, `user_blocks`, `group_join_requests`, `support_threads`, `support_messages` (`008`)
- **Governance & Moderation**: `admin_roles`, `message_reports`, `moderation_actions`, `audit_logs` (`entity_id` widened to `VARCHAR(128)` in `015`)
