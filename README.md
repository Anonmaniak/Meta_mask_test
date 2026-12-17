# Zyphra.in — Ethereum Wallet-Linked Real-Time Chat Platform

**Zyphra.in** is a full-stack, real-time messaging platform linking **Ethereum wallets (MetaMask via EIP-4361 SIWE)** to **permanent internal user identities (`usr_<uuid>`)**, **one admin-set ETH membership price (monthly, or 12 x yearly)**, **verified on-chain payments**, **Open Public Chat**, **Olm v2 Double Ratchet Private Chat**, and **IETF RFC 9420 MLS Encrypted Group Chat**.

> **Scope & Security Notice**: Zyphra.in is a pure **chat platform** backed by **Neon PostgreSQL** with client-side End-to-End Encryption (E2EE) for private and group conversations. The platform incorporates a **server-side verified on-chain payment record system** (`payment_records`) where transactions are validated on-chain against an Admin-controlled authorized treasury destination. Zero custodial private keys or payment secrets are stored on the server. Private 1-to-1 chats and group conversations use client-side E2EE, whereas Open Public Chat is intentionally public, non-confidential, and moderated.

---

## Core Capabilities

1. **Permanent Identity & Mutable Attributes**
   - Every user receives an immutable internal `user_id` (`usr_...`).
   - Case-insensitive unique `@username` with database-level partial unique index (`idx_chat_users_username_lower`), configurable rename cooldown (`Username change Hrs`), old-handle reservation quarantine, and `username_history` auditing.
   - Real-time live username availability checking (`GET /api/e2ee/account/username/check`).
   - Pure identity model: Display Name has been completely eliminated to prevent impersonation; identity is represented solely by the unique `@username` and immutable `user_id`, paired with an optional short Bio.
   - Multi-wallet linking and primary wallet replacement (`wallet_change_history`) with automatic revocation of old wallet sessions—while preserving message history, contacts, and group memberships.
2. **EIP-4361 Sign-In with Ethereum (SIWE) & 1-Click Seamless Onboarding**
   - **1-Click Seamless Authentication**: Single click on "Connect MetaMask" connects the wallet account and immediately requests the single-use SIWE personal signature in one unified flow—unlocking the on-device E2EE enclave without secondary prompt friction.
   - **Auto-Signup & Refresh Persistence**: If an unauthenticated or newly connected wallet is detected on page load or refresh, the system automatically executes the SIWE sign-up/in challenge. Active sessions are silently validated, and expired tokens are cleanly purged to prevent 401 unhandled errors.
   - Single-use, domain-bound, time-limited SIWE challenges verified via `eth-account` (`EIP-191`) without ever requesting a seed phrase or private key.
   - `HttpOnly` (`zyphra_session`) + Bearer session tokens stored at rest solely as `SHA-256` hashes.
3. **Membership: One ETH Price, Verified On-Chain**
   - **One Authoritative Price**: The admin sets ONE monthly membership price in ETH in `/Admin456` (`membership_monthly_fee_eth`). A yearly membership costs exactly 12 x that amount. No USD, no exchange rate, no price oracle. `0` = membership is free for everyone; no price set = payments closed and nobody gets in free (the state right after upgrading from the old USD price, until the admin enters the ETH price).
   - **Server-Verified Payments**: `POST /api/platform/payments/verify` checks the transaction on-chain: success status, recipient = treasury address, sender = the member's wallet, the server's payment network, confirmations, and an amount of at least the plan's price (no tolerance). A transaction hash belongs to the first account that submits it; re-submitting it never credits time twice. Membership is never granted from the browser's word.
   - **Welcome Gate, First-Visit Splash & Admission Paywall**: First-time visitors see the `1 in 10,000` dot-field `WelcomeSplash` once per browser, followed by `WelcomeGate` (`Welcome to Zyphra.in — For 1% of 1%`) with zero page overflow until MetaMask is connected and platform admission is verified via `PlatformAdmissionModal.tsx`.
4. **Free Groups, Payment Settings Grace Period & Tx-Hash Recovery**
   - **Groups Are Always Free, With No Extra Requirements**: There are no group prices, levels or minimum wallet balances. A paid member can join any group they are invited to or that is public. Groups keep `invite_only` vs `public` visibility. Old `group_entry` payments stay in payment history and unlock nothing.
   - **Payment Settings Grace Period & Confirmations**: Changing the price, treasury destination, or network pauses new quotes for `PAYMENT_UPDATE_LOCK_MINUTES` (default `1` min) while accepting in-flight payments sent under the prior settings for `PAYMENT_PREVIOUS_SETTINGS_GRACE_MINUTES` (default `30` min; Sepolia is never accepted once Mainnet is active). Mainnet payments wait for `PAYMENT_MAINNET_CONFIRMATIONS` (default `3`), while Sepolia confirms in `1`.
   - **MetaMask "Speed up" Recovery (`PasteTxHash.tsx`)**: Members whose transaction was replaced or left pending can paste the new `0x...` hash on the Membership page or in `PlatformAdmissionModal` (`billing_period="auto"` automatically grants yearly when the amount covers a year).
5. **Clean Membership Status & Streamlined Topbar (`Header.tsx`)**
   - Levels (`Level 7+`), wallet-balance checks and balance snapshots are removed from the backend, API and UI: membership is the only access requirement. Their old database columns stay unused until the deferred migration `migrations/deferred/017_drop_legacy_levels.sql` is applied in a later release.
   - For signed-in members, a clickable Paid Amount pill (`.topbar-paid-badge`) directly to the left of the circular theme toggle displays their total verified ETH paid (`Paid: <amount> ETH`) and navigates to Membership/Payments; the circular theme toggle button sits next to `Settings` (and next to `Connect MetaMask` when disconnected), and the Account Pill dropdown displays only the clickable profile header (`View & Edit Profile →`) and `Disconnect Wallet`.
   - The payment network is the chain `RPC_URL` really serves (`eth_chainId`), not an administrator setting: a Mainnet `RPC_URL` means Ethereum Mainnet (`1`) only, whatever else is set; Sepolia (`11155111`) only when `RPC_URL` is Sepolia and, on Render, `ALLOW_TESTNET_PAYMENTS=true` is also set (staging). RPC endpoints: `RPC_URL` (primary for that network) and `RPC_URL_FALLBACK` (second Mainnet endpoint, production only). See `backend/DEPLOYMENT.md` section 4.
6. **Server-Side Verified Payment Record System**
   - Authoritative `payment_records` storage tracking `payment_id`, `user_id`, `wallet_address`, `amount_atomic`, `currency`, `network`, `chain_id`, `status`, `transaction_reference`, `purpose` (`platform_entry`; legacy `group_entry` preserved for history), `target_id`, and verification timestamps.
   - **Strict On-Chain Verification**:
     1. Transaction succeeded on-chain (`status == 1`, with `PAYMENT_MAINNET_CONFIRMATIONS=3` on Mainnet).
     2. Sender matches any active linked wallet of the authenticated user (`allowed_senders`).
     3. Recipient matches the server-controlled authorized treasury destination (`authorized_payment_destination`, plus prior destination during the 30-min settings-change grace window).
     4. Transaction is on an allowed chain/network.
   - **Strict Idempotency & Anti-Replay**: Database uniqueness on `transaction_reference` ensures a transaction is never counted twice.
   - **Fail-Closed Security**: Missing or invalid treasury configuration, wrong recipients, or RPC failures fail closed.
   - User-facing pricing and status endpoints (`GET /api/platform/pricing`, `GET /api/platform/membership/status`, `GET /api/platform/groups/{group_id}/pricing`).
7. **Open Public Chat & Dual Presence (Paid Members Only)**
   - Once admitted, opens at `/` (`Chats → Open Chat`) with a clean **`PUBLIC`** room badge and live real-time streaming over `/api/platform/public-chat/messages` and `/ws/public-chat`. Both reading and posting require an authenticated Paid Member (`_require_paid_member_ctx`); legacy guest access and guest settings toggles have been removed.
   - **Dynamic Retention Notice & Live Policy Sync**: The room notice banner dynamically displays the active retention period on the right (`Messages kept for N days`). Saving settings in `/Admin456` broadcasts `public_policy_updated` over `/ws/public-chat`, instantly updating the banner for all active viewers without page reload.
   - **Streamlined Composer**: The composer padding has been tightened, file policy notices render only when files are selected, and the paperclip attachment icon is hidden across all three chat interfaces (`canAttach = false`).
   - **Smooth Animated Messaging**: Messages glide in with fluid entrance physics (`@keyframes chatMsgEntrance`), spring curves, optimistic send pulses with automatic message upgrade, sleek hover action clusters (copy, edit, delete), and smooth auto-scrolling (`scroll-behavior: smooth`).
   - **Zero Device & IP Tracking**: Privacy audit verified zero device hardware fingerprinting (purely random CSPRNG `dev_...` IDs), zero client IP logging/storage, strict Permissions-Policy headers disabling camera/mic/geo, and zero third-party trackers.
   - **Dual-Tier Presence & Authenticated Live Sockets**: Displays **`Active Live`** (`{active_live} online now`) in the Members' room header (connected non-admin members; the `viewing` counter was removed from the header). Both `/ws/public-chat` and `/ws/member-presence` now authenticate signed-in, non-suspended **Paid Members** (cookie, Bearer, or first-frame `token` within `10 s`), bind presence strictly to the session's `user_id` (ignoring wallet addresses in frames), enforce `10` sockets per user per channel, and apply `60 s` session/membership rechecks and `120 s` idle timeouts. `Active Live` is strictly **hidden from non-connected visitors**, and **Admins are excluded** from all online presence counts and indicators (`is_user_online` / `active_live`).
   - Cursor pagination (`before_seq`), inline edit/delete window, malicious URI & duplicate-burst spam protection, user block filtering, and moderator controls.
8. **High-Security E2EE Private & Group Messaging**
   - **Member-Gated `+Add` Control**: Connected members click **`+Add`** to either **Create Group** (RFC 9420 MLS) or **Chat Individual** (Olm v2 1-to-1).
   - **1-to-1 & Multi-Device Private Chat**: Matrix Foundation **Vodozemac** (`@towns-protocol/vodozemac@0.1.0`) Olm v2 Double Ratchet (`X25519` + `Ed25519`), integrated `@username` directory, infinite cursor pagination (`after_seq`), 60-digit Safety Numbers, interactive Short Authentication Strings (SAS), opt-in read receipts, and peer blocking. DM sends validate active device ownership (`422 invalid_device_ciphertexts` triggers automatic device-list refresh + single retry) and cap `device_ciphertexts` at `256` active entries.
   - **Encrypted Group Chat**: **IETF RFC 9420 MLS** (`ts-mls@1.6.4`) TreeKEM ratcheting with strict pre-join secrecy (`epoch >= joined_epoch`), post-removal rekeying, optimistic concurrency (`HTTP 409` `epoch_conflict` reconciliation), **Leave Group**, integrated public group discovery, join-request queues, and server-enforced **Minimum ETH** access policies (all groups are free).
   - **Idempotent Message Sends & Commit-Ordered Cursors**: Retrying a DM or group message with the same `message_id` from the same sender and chat returns the stored original (`replayed: true`) without emitting duplicate live events or `@mention` notices (`409 message_id_conflict` if reused across senders/chats/tables). On PostgreSQL, DM and group inserts use transaction-scoped advisory locks (`pg_advisory_xact_lock`) and `CACHE 1` sequences so `seq` order matches commit visibility order for `after_seq` sync.
   - **Encrypted File Attachments & Fast Local Vault**: On-device `AES-256-GCM` + `SHA-256` encrypted attachments (`e2eeAttachmentCrypto.ts`) with 14 MB limit, and non-extractable WebCrypto IndexedDB key storage (`e2eeVault.ts`) reusing a single shared `IDBDatabase` connection per tab, caching the master key in memory, using `add()` to prevent cross-tab overwrites, preloading cached envelopes in parallel batches (`200`), and auto-retrying vault startup (`3 s`–`30 s` backoff). (The paperclip attachment icon is hidden across all chats in the current UI via `canAttach = false` to keep conversations streamlined).
9. **"Contact Admin" Support Conversations (`/support`)**
   - Dedicated **Contact Admin** tab (`/support`, `SupportView.tsx` + `SupportConversation.tsx`) with unread reply badge in the top navigation bar, allowing signed-in users (paid or unpaid) to open up to 5 concurrent support threads (`support_threads`, `support_messages`) and receive live `support_reply` notifications.
   - Admins manage and reply to threads in the **Support Inbox** tab (`AdminSupportInbox.tsx`) of `/Admin456`.
10. **Member-Gated Settings & Profile**
    - **Settings (`/settings`)**: Visible and accessible strictly to MetaMask-connected members from the top-right **Settings** button. Covers **Wallet & Membership** (verified payment totals & membership status), **Privacy & Security** (read receipts, presence visibility, enclave device vault shortcut), and **Blocked Accounts** (with one-click unblocking).
    - **Profile**: Accessed by clicking the profile header (`View & Edit Profile →`) in the Account Pill dropdown. Provides permanent identity review (`usr_...`), `@username` editor with real-time availability check, bio, and chronological audit trails for username and wallet changes.
11. **Login-Gated Admin Console (`/Admin456`) & Live Polling Dashboard**
    - Standalone **`/Admin456`** page (unlinked from the public UI) protected by server-side `ADMIN_LOGIN_ID` / `ADMIN_LOGIN_PASSWORD` verification (`admin_auth.py`: constant-time comparison, global brute-force slowdown (no IP is ever read, and no lockout), 256-bit hashed sessions with idle/absolute expiry).
    - **RBAC Console** (`Overview`, `Users & Wallets`, `Groups & Policies`, `Payments` with search by `@username`/wallet/tx hash + Retry, `Free access` for membership, `Moderation & Reports`, `Support Inbox`, `Platform Settings`, `Activity log`) with **automatic 5-second background polling** (no manual Refresh button needed) and instant single-query user filtering (`admin_list_users`).
    - Role-based administrators (`superadmin`, `moderator`) configure **`Username change Hrs`**, the monthly membership price in ETH (`membership_monthly_fee_eth`; yearly = 12 x), and the authorized payment destination (treasury wallet).
    - **Reorganized Platform Settings UI**: Structured into 3 clear cards with uniform 42px controls and `align-items: start`: (1) **Usernames & Identity** (cooldown hours & quarantine days), (2) **Members' Room** (max length, edit window, and retention days with live WebSocket sync to connected clients), and (3) **Membership, Pricing & Payments** (payment network shown read-only, treasury destination, monthly ETH price).
12. **Cold-Start, Smart Polling & On-Demand RPC Resilience**
    - Frontend `warmUpBackend()` (`GET /api/health?deep=1`) wakes Neon/Render on page load while skipping hidden-tab health polls; `resilientFetch.ts` automatically retries idempotent `GET`/`HEAD`/`OPTIONS` requests with backoff (`onWake` reconnects WebSockets immediately on online/tab focus); `e2eeRealtime.ts` tracks live `/ws/e2ee` authentication so `Chat.tsx` polls every `30 s` as a safety net while connected and drops to `4.5 s` only when disconnected.
    - `GET /api/health` calls `eth_rpc.peek_rpc_health_status()` with zero RPC network calls (probing runs at startup and on the admin dashboard). The Ethereum RPC is used only to verify membership payments: never on sign-in, joining a group or sending messages.
    - Client device provisioning (`deviceProvisioning.ts`) is single-flight per user, and local key vault wipes (`deviceRevocation.ts`) trigger strictly on server-confirmed device revocation (preserving keys and message history across temporary suspensions or permission `403`s).

---

## Repository Structure

```text
MetaMask_chatonly/
├── backend/                     # Python FastAPI + WebSockets + Neon PostgreSQL backend
│   ├── app.py                   # ASGI entrypoint, backend/.env loader, RequestBodyLimitMiddleware (1/4/8 MiB), security headers, CORS, 503 DB recovery, zero-RPC /api/health & router mounting
│   ├── admin_auth.py            # /Admin456 login verifier, global login slowdown (no IPs) & session guard
│   ├── eth_rpc.py               # Server-side RPC payment (tx receipt) verifier: RPC_URL + Mainnet-only RPC_URL_FALLBACK, cached health probe
│   ├── chat_features_db.py      # Atomic pins (advisory/RLock + monotonic timestamps), timers, mute/archive, announcement mode & single-emoji validator
│   ├── read_markers_db.py       # DM & group unread counters and read baselines
│   ├── public_attachments_db.py # Members' room non-encrypted attachment storage & retention purge
│   ├── e2ee_db.py               # Permanent identity, SIWE sessions, Olm prekeys, MLS group store, idempotent sends, DM device checks, commit-ordered seq locks & DM indexes
│   ├── e2ee_routes.py           # /api/e2ee/* REST endpoints + /ws/e2ee hub (strict payload/device validation, active-member pref guard, DM upload block/participant check)
│   ├── platform_db.py           # Membership price & subscriptions, access grants, Open Chat, RBAC & audit DB
│   ├── platform_routes.py       # /api/platform/* REST endpoints + authenticated paid-member /ws/public-chat & /ws/member-presence
│   ├── support_db.py            # "Talk to admin" support threads & messages persistence
│   ├── chat_db.py               # Database connection pool (PostgreSQL / SQLite fallback)
│   ├── migrations/              # Versioned PostgreSQL SQL migrations (001 through 016, plus 019; deferred/ is never auto-applied)
│   ├── run_migrations.py        # Idempotent PostgreSQL migration runner, CACHE 1 seq guard & default settings seeder
│   └── test_*.py                # Automated backend unit, security & PostgreSQL cursor integration tests (553 SQLite / 688 PostgreSQL + 1 live Neon test)
├── frontend/                    # React 19 + TypeScript + Tailwind CSS v4 + Vite 8 SPA
│   ├── public/favicon.svg       # Circular brass "Z" browser tab favicon
│   ├── src/components/          # Responsive UI: WelcomeGate/Splash, Header, Messages, Membership, PasteTxHash, Contact Admin, Settings & /Admin456
│   ├── src/services/            # SIWE, Web3, Payments, Pricing, Olm v2, RFC 9420 MLS, Vault (shared IDB), chatSync, timelineWindow, deviceProvisioning/Revocation, chatEvents, e2eeRealtime & resilientFetch
│   ├── vercel.json              # SPA route rewrite rules (/, /settings, /payments, /support, /Admin456)
│   └── tests/                   # 110 automated Node.js cryptographic, vault, timeline, CSP, notification, chat-event, revocation & sync tests (25 suites)
└── docs/                        # Threat model, system architecture, API reference, and workflows
```

---

## Quick Start

### 1. Backend Startup (Unified Single Command)
The backend features an automated single-command entrypoint that loads `backend/.env` explicitly (`override=True`), auto-detects dependencies, pip-installs missing packages, runs database migrations on Neon PostgreSQL, seeds default settings, and starts the server on port 10000:

```bash
cd backend
# Copy .env.example to .env and configure NEON_DATABASE_URL, RPC_URL (and RPC_URL_FALLBACK on production), and ADMIN_LOGIN_ID / ADMIN_LOGIN_PASSWORD
python app.py
```
*(Supports `python App.py` or running `python app.py` directly from project root.)*

### 2. Frontend Startup (Automated Dev Bootstrap)
The frontend automatically runs `npm install` on first launch via its `predev` lifecycle hook:

```bash
cd frontend
# Optional: copy .env.example to .env (defaults to http://localhost:10000/api)
npm run dev
```
*(Or run `npm run dev` directly from project root.)*

### 3. Run All Automated Tests
```bash
# Backend (unit/integration tests across permanent identity, SIWE, verified payments, RPC network config, payment settings grace, free groups, payload limits, idempotency, DM device ownership, presence security, sync cursor ordering, RPC on-demand, data isolation, chat features, Olm v2, MLS, /Admin456 login & RBAC)
TESTING=1 python -m pytest backend -k "not test_neon_conn" -q

# Frontend (110 cryptographic, vault, revocation, MLS, timeline, sync, queue, CSP, notification & chat-event tests across 25 suites + linter + production build)
npm --prefix frontend test
npm --prefix frontend run lint
npm --prefix frontend run build
```

---

## Documentation Index
- [High-Security E2EE Architecture & Threat Model](docs/e2ee-security-architecture.md)
- [System Architecture & Data Flows](docs/system-architecture.md)
- [Platform Feature Catalog](docs/features.md)
- [Backend Service Guide](backend/README.md)
- [Frontend Application Guide](frontend/README.md)
- [Production Deployment Guide (Render + Vercel + Neon)](backend/DEPLOYMENT.md)