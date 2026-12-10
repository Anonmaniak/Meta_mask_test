# Backend API Specification & Reference

Base Local URL: `http://localhost:10000/api`  
WebSocket Endpoints:
- `ws://localhost:10000/ws/e2ee` (Encrypted DM & MLS notification stream)
- `ws://localhost:10000/ws/public-chat` (Open Public Chat feed for authenticated Paid Members)
- `ws://localhost:10000/ws/member-presence` (Connected member heartbeat & `Active Live` counter)

---

## 1. System & Health

### `GET /api/health`
Returns service health (`status: "healthy"`), `timestamp`, `service`, `storage` (`postgresql` or `sqlite_fallback`), and the last known Ethereum RPC network status (`networks`: `{network, chain_id, configured, connected, primary, fallback}`, via `eth_rpc.peek_rpc_health_status()` without URLs or live RPC network calls; probing happens at startup and on the `/Admin456` overview via `get_cached_rpc_health_status()`, `RPC_HEALTH_TTL_SECS = 30.0`). Passing `?deep=1` also runs `chat_db.ping_pg_health()` (`database: "ok" | "unavailable"`) to wake a suspended Neon compute and refresh pooled connections on initial app load.

### Request-Body Size Limits (`RequestBodyLimitMiddleware`)
Enforced across all HTTP requests before JSON parsing, authentication, or database work (for both declared `Content-Length` and chunked/streaming bodies; oversized payloads return `413 Payload Too Large`, invalid `Content-Length` returns `400 Bad Request`):
- **`8 MiB`**: Encrypted/public attachment uploads (`/api/e2ee/attachments`, `/api/platform/public-chat/attachments`).
- **`4 MiB`**: Encrypted DM/group sends and MLS commits (`/api/e2ee/dm/messages`, `/api/e2ee/groups/{group_id}/messages`, `/api/e2ee/groups/{group_id}/commits`).
- **`1 MiB`**: All other HTTP endpoints.

---

## 2. SIWE Authentication, Permanent Identity & E2EE Relay (`/api/e2ee/*`)

| Method & Path | Auth | Purpose |
| :--- | :---: | :--- |
| `POST /api/e2ee/auth/challenge` | Public / Session | Generates a single-use, domain-bound EIP-4361 (SIWE) challenge (`login`, `link_wallet`, or `reset_lost_identity`). For `reset_lost_identity`, validates that the requested wallet is an active linked wallet of the user. Rate-limited by client IP. |
| `POST /api/e2ee/auth/verify` | Public | Verifies EIP-191 wallet signature, creates/resolves permanent `user_id`, and sets cookie `zyphra_session` (`SameSite=None; Secure` on HTTPS). Supports safe re-activation of previously revoked wallets via `ON CONFLICT DO UPDATE`. |
| `POST /api/e2ee/auth/logout` | Session | Revokes active session token in `chat_auth_sessions` and clears `zyphra_session` cookie. |
| `GET /api/e2ee/me` | Session | Returns permanent `user_id`, `@username`, `is_platform_paid`, linked wallets, devices, privacy flags, and `admin_role`. |
| `PATCH /api/e2ee/account/username` | Session | Updates `@username` (enforcing case-insensitive uniqueness, configurable `username_cooldown_hours` / `Username change Hrs`, and old-username reservation quarantine) and records `username_history`. |
| `GET /api/e2ee/account/username/check` | Public / Session | Checks real-time availability of a candidate `@username` query param (`available`, `is_current`, `reason`) validating format, active database claims, and 30-day quarantine status. |
| `POST /api/e2ee/account/wallets/link` | Session | Links an additional wallet or replaces primary wallet (`revoke_previous_wallets`), logs `wallet_change_history`, revokes old wallet sessions, and issues a fresh session token. |
| `POST /api/e2ee/devices/register` | Session | Verifies 64-byte Ed25519 device bundle signature (`zyphra-e2ee-device-v1\|...`) and stores Curve25519 identity + OTKs + signed fallback key. |
| `POST /api/e2ee/devices/{device_id}/prekeys` | Session | Uploads replenished One-Time Prekeys and/or rotated signed fallback key. |
| `POST /api/e2ee/devices/{device_id}/revoke` | Session | Revokes a device, marks active group memberships removed, deletes unconsumed prekeys and pending MLS welcomes, and emits `device_revoked`. |
| `POST /api/e2ee/identity/reset` | Session | Executes authenticated lost-all-devices reset (`confirm_irrecoverable_history=true`). Validates signing wallet ownership, increments `identity_version`, purges old device keys, and registers the replacement device bundle. |
| `GET /api/e2ee/users/resolve/{identifier}` | Session | Resolves `user_id`, `@username`, or `0x...` wallet address to permanent account + active device public bundles. |
| `POST /api/e2ee/prekeys/claim` | Session | Atomically claims one unconsumed OTK per active device of a peer (rejects if caller and target are mutually blocked). |
| `POST /api/e2ee/dm/messages` | Session | Relays zero-plaintext Olm v2 multi-device DM ciphertexts (enforcing `user_blocks`, account suspension checks, `StrictInt`/`StrictStr`/base64 validation, max `256` device entries, active sender device check `403`, and active sender/participant device ownership returning `422` `{code: "invalid_device_ciphertexts", invalid_device_ids}`). Idempotent on `message_id` retries (`replayed: true` returns stored original without duplicating WS events; cross-chat/sender/table reuse returns `409` `{code: "message_id_conflict"}`). |
| `GET /api/e2ee/dm/conversations` | Session | Lists active DM conversation summaries for the authenticated `user_id`. |
| `GET /api/e2ee/dm/messages` | Session | Fetches DM ciphertexts for a `peer_user_id` supporting `after_seq` and `limit` (default 100) for infinite cursor pagination. |
| `POST /api/e2ee/mls/key-packages` | Session | Uploads RFC 9420 MLS `KeyPackage`s for a registered device. |
| `POST /api/e2ee/mls/key-packages/claim` | Session | Atomically claims one MLS `KeyPackage` per active device of an invited user (rejects if blocked). |
| `POST /api/e2ee/groups` | Session | Creates an RFC 9420 MLS encrypted group (`epoch = 0`) with `description`, `visibility` and `require_invitation`. Groups are free and have no level or balance requirement; removed fields an older app still sends (`min_eth_balance_wei`, `is_paid`, `entry_fee_usd`, `min_level`) are accepted and ignored. |
| `GET /api/e2ee/groups` | Session | Lists MLS groups where `user_id` has active membership, including access policy metadata. |
| `POST /api/e2ee/groups/{group_id}/commits` | Session | Submits an atomic MLS Commit. For member additions or removals, strictly enforces `is_group_admin`, verifies committer device is active, validates active device ownership for added members, and checks non-blocked status. Returns `HTTP 409` on stale epoch. |
| `GET /api/e2ee/groups/{group_id}/sync` | Session | Retrieves ordered MLS Commits (`after_epoch`) and pending `Welcome` envelopes for an active device. |
| `POST /api/e2ee/groups/{group_id}/welcomes/{welcome_id}/ack` | Session | Acknowledges receipt of a pending MLS welcome, returning `{"success": true, "acknowledged": true, "consumed": true}`. |
| `POST /api/e2ee/groups/{group_id}/messages` | Session | Relays an MLS `PrivateMessage` ciphertext (enforcing active device status and active group membership; all groups are free). The `group_ciphertext` realtime event includes `sender_user_id`. Returns `409` `{code: "epoch_conflict", current_epoch, expected_epoch}` on stale epoch, `409` `{code: "message_id_conflict"}` on cross-chat/sender/table `message_id` reuse, and `{success: true, message, replayed: true}` on same-sender same-group `message_id` retries (without re-sending WS or `@mention` events). |
| `GET /api/e2ee/groups/{group_id}/messages` | Session | Returns MLS group ciphertexts strictly for `epoch >= joined_epoch` (pre-join secrecy) with `after_seq` and `limit` support. |
| `POST /api/e2ee/attachments` | Session | Uploads `AES-256-GCM` ciphertext blob (up to 14 MB) after rejecting muted accounts (`403`), validating uploader device & scope via `_resolve_upload_attachment_scope` (active membership for `group`; existing non-blocked peer for `dm` `usr_...`; active participant & non-blocked peer for `dm` `conv_...`; self-target rejected with `400`), and verifying constant-time `SHA-256` digest. |
| `GET /api/e2ee/attachments/{id}` | Session | Downloads authorized attachment ciphertext (`410 Gone` if revoked, `403` if unauthorized/blocked). |
| `POST /api/e2ee/attachments/{id}/revoke` | Session | Marks an uploaded encrypted attachment revoked. |

---

## 3. Platform Features, Membership Pricing, Verified Payments & RBAC Admin (`/api/platform/*`)

| Method & Path | Auth | Purpose |
| :--- | :---: | :--- |
| `GET /api/platform/pricing` | Public | The membership price: `price_configured` (false = no price set yet, payments closed), `membership_free` (price 0), `currency: "ETH"`, `plans: { monthly: {eth, wei, days: 30}, yearly: {eth, wei, days: 365} }` (yearly = exactly 12 x monthly), `platform_entry_fee_eth` / `_wei` (= monthly, for older clients), `authorized_payment_destination`, `allowed_payment_chain_ids`, `payments_updating` / `payments_updating_until`. |
| `GET /api/platform/membership/status` | Session | Returns caller's platform membership status: `{ user_id, wallet_address, is_platform_paid, platform_paid_at, platform_paid_until, platform_period, membership_is_free, platform_free_access, total_verified_wei, total_verified_eth, group_free_access: [], group_subscriptions: [], pricing }`. |
| `PUT /api/platform/admin/pricing` | Superadmin | Sets `membership_monthly_fee_eth` (decimal ETH, up to 18 decimals, 0 to 1000; `0` = free) and/or `authorized_payment_destination`. Old USD fields are refused (422). |
| `POST /api/platform/payments/verify` | Session | Submits an on-chain transaction reference (`transaction_reference`, `purpose="platform_entry"` or legacy in-flight `group_entry`, `billing_period="monthly"\|"yearly"\|"auto"`). Verifies on-chain: receipt status == 1 (`PAYMENT_MAINNET_CONFIRMATIONS=3` on Mainnet), sender matches any active linked wallet (`allowed_senders`), recipient matches `authorized_payment_destination` (+ 30-min prior destination grace), chain is allowed, the amount is at least the chosen plan's fixed ETH price (no tolerance), and the transaction is unique: its hash belongs to the first account that submits it (`409` for anyone else) and a re-submission is answered from the record without crediting time again. When no price is set yet it answers `503` and keeps the hash as this member's pending claim. Grants membership on platform entry. |
| `GET /api/platform/payments/history` | Session | Returns user's authoritative payment history (`payment_records`) and total verified payment amount. |
| `GET /api/platform/admin/payments` | Mod / Admin | Lists payments (up to 300) with `member_username`, payer wallet, status, and optional `?status=` and `?q=` search (`@username`, wallet/linked wallet, tx hash, or `user_id`). |
| `GET /api/platform/public-chat/messages` | Paid Member | Lists Open Public Chat messages (`before_seq` cursor pagination, filtered by caller's block list) + online viewer metrics and room policy (`policy`: `retention_days`, `edit_window_minutes`, `max_message_chars`; `_require_paid_member_ctx`; returns `"guest_read_enabled": false`, `"guest_posting_enabled": false`). |
| `POST /api/platform/public-chat/messages` | Paid Member | Posts to Open Public Chat as verified `@username • VERIFIED` (`_require_paid_member_ctx`; legacy guest posting removed). |
| `PATCH /api/platform/public-chat/messages/{message_id}` | Session | Edits caller's own public message within the 10-minute edit window (rejects if account is muted). |
| `DELETE /api/platform/public-chat/messages/{message_id}` | Session / Admin | Soft-deletes a public message (author or `moderator`/`superadmin`; supports `/Admin456` session token via `X-Admin-Token`) and broadcasts removal over `/ws/public-chat`. |
| `PATCH /api/platform/profile` | Session | Updates `bio`, `show_online_presence`, and `send_read_receipts` (Display Name removed to eliminate impersonation). |
| `GET /api/platform/profile/history` | Session | Returns the caller's `username_history`, `wallets` and `wallet_history` (`old_wallet_address` / `new_wallet_address`). |
| `GET /api/platform/users/search` | Public / Session | Case-insensitive `@username` directory search (`q`, `limit`) respecting `show_online_presence` (and always reporting Admins as offline). Anonymous searches are rate-limited per client IP. |
| `GET /api/platform/blocks` | Session | Lists users blocked by the caller, returning detailed `{ blocked_user_id, username, reason, created_at }` records for one-click unblocking. |
| `POST /api/platform/blocks` & `DELETE .../blocks/{target_user_id}` | Session | Blocks or unblocks a `user_id` (enforced across DMs, prekey claims, group commits, and Open Chat). |
| `POST /api/platform/dm/read-receipt` & `GET .../dm/read-receipts/{peer_user_id}` | Session | Records or retrieves opt-in DM read receipt watermarks (`last_read_seq`). Rejects if caller and peer are mutually blocked. |
| `GET /api/platform/groups/discover` | Optional | Lists public groups with member counts, `is_member` and `eligible` (any member whose account is not suspended). |
| `GET /api/platform/groups/{group_id}/policy` & `PUT ...` | Session / Admin | Reads or updates a group's `description`, `visibility` and `require_invitation`. Removed fields an older app still sends are ignored. |
| `POST /api/platform/groups/{group_id}/invites`, `GET ...` & `DELETE .../{invite_code}` | Group Admin | **410 Gone**: invite links were removed. |
| `POST /api/platform/groups/join-by-invite/{invite_code}` | Session | **410 Gone**: invite links were removed. |
| `POST /api/platform/groups/{group_id}/join-request` | Session | Submits a join request for a `public` group (verifies account standing and `require_invitation` policy). |
| `GET /api/platform/groups/{group_id}/join-requests` | Group Admin | Lists pending join requests with applicant public device status for 1-click MLS `Approve & Add`. |
| `POST /api/platform/groups/{group_id}/leave` | Session | Self-service **Leave Group** for active group members, cleanly purging unconsumed welcomes. |
| `POST /api/platform/groups/{group_id}/members/{target_user_id}/role` | Group Admin | Promotes/demotes group members (`admin` / `member`). |
| `POST /api/platform/reports` | Session | Submits an abuse report (`public_chat`, `dm`, `group`, or `user` scope). |
| `POST /api/platform/admin/login` | Public (Slowdown-Guarded) | Authenticates `/Admin456` console login (`login_id`, `password`, `extra="forbid"`) against server-only `ADMIN_LOGIN_ID` / `ADMIN_LOGIN_PASSWORD`; returns `{ token, expires_in_seconds, idle_timeout_seconds }` (`401` invalid credentials, `503` unconfigured). Failed attempts slow every later attempt (up to 8 s); no IP is read and nobody is locked out. |
| `GET /api/platform/admin/session` | `X-Admin-Token` | Validates an active `/Admin456` session token and refreshes its 30-minute idle timer (`401` if invalid/expired). |
| `POST /api/platform/admin/logout` | `X-Admin-Token` | Immediately revokes the `/Admin456` session token in server memory. |
| `GET /api/platform/admin/overview` | Mod / Admin | Returns aggregate platform health, `networks` RPC status (`{network, chain_id, configured, connected, primary, fallback}` without URLs), and activity counters (accepts `/Admin456` `X-Admin-Token`, RBAC wallet session, or `>= 24`-char `ADMIN_TOKEN`). |
| `GET /api/platform/admin/users` & `.../{target_user_id}/inspect` | Mod / Admin | Single-query user search (`admin_list_users`) and detailed account inspection (wallet/username/membership/payment/device history). |
| `POST /api/platform/admin/users/{target_user_id}/moderate` | Mod / Admin | Mutes (`duration_hours`), suspends, or restores an account and writes `moderation_actions` + `audit_logs`. Automatic expiration unblocks expired actions. |
| `POST /api/platform/admin/users/{target_user_id}/role` | Superadmin | Grants or revokes `superadmin` / `moderator` RBAC roles. |
| `GET /api/platform/admin/access-grants` | Mod / Admin | Members given free access. Filters: `scope_type`, `group_id`, `user_id`, `include_inactive`, `limit`. Each row has the member's `username`, the `group_name`, `granted_by`, `note`, `expires_at`, `lifetime`, `revoked_at`, `active`. |
| `POST /api/platform/admin/access-grants` | Superadmin | Free membership access without payment. Body `{user_id, scope_type: "platform", days: 1..3650 \| null, note?}`; `days: null` = no end date (`scope_type="group"` is rejected with `400` because groups are free). Audited (`access_granted`); sends `access_changed` to the member. |
| `POST /api/platform/admin/access-grants/revoke` | Superadmin | Body `{user_id, scope_type, group_id?}`. Switches the grant off at once (404 when nothing is active). Audited (`access_revoked`). |
| `GET /api/platform/admin/groups` & `PUT /api/platform/groups/{group_id}/policy` | Mod / Admin | Audits group metadata and updates group access policies. |
| `GET /api/platform/admin/reports` & `POST .../{report_id}/resolve` | Mod / Admin | Reviews and resolves/dismisses abuse reports. |
| `GET /api/platform/admin/settings` & `PUT ...` | Mod / Superadmin | Reads and updates live `platform_settings` (`username_cooldown_hours` / `Username change Hrs`, price, treasury, etc.). The payment network is not a setting: it comes from the server environment, and a request containing `default_balance_chain_id` or `allowed_payment_chain_ids` is refused (422). Legacy guest Open Chat flags removed. |
| `GET /api/platform/admin/audit-logs` | Mod / Admin | Queries immutable chronological `audit_logs` (`payment_verified`, `payment_rejected`, `verification_failure`, `support_reply`, `support_status`, pricing & destination updates, moderation events). |
| `POST /api/platform/support/threads` | Session (Paid or Unpaid) | Opens a "Talk to admin" support conversation (`subject`, `message`; rate-limited, max `5` open threads per user). |
| `GET /api/platform/support/threads` & `GET .../support/unread` | Session (Paid or Unpaid) | Lists caller's support threads (`threads`, `unread_total`) or returns unread admin reply count (`unread_total`). |
| `GET /api/platform/support/threads/{thread_id}` & `POST .../messages` | Session (Paid or Unpaid) | Loads thread messages (marks `user_unread = 0`) or posts a user reply (automatically reopens a closed thread). Returns `404` for missing or non-owned thread IDs. |
| `GET /api/platform/admin/support/threads` & `GET .../admin/support/threads/{thread_id}` | Mod / Admin | Lists support inbox (optional `?status=open|closed`) with caller metadata (`user_id`, `username`, `wallet_address`) and `unread_total`, or loads a thread (clears `admin_unread`). |
| `POST /api/platform/admin/support/threads/{thread_id}/reply` & `POST .../status` | Mod / Admin | Sends an admin reply (logs `support_reply` audit entry and pushes `support_reply` over `/ws/e2ee`) or sets thread status (`open` / `closed`, logging `support_status`). |

---

## 4. Real-Time WebSockets Architecture

**Origin check (all three sockets).** Before a handshake is accepted, its `Origin` header must be one of the `FRONTEND_URL` origins (exact scheme + host + port). In production nothing else is accepted (no localhost, no missing `Origin`); in development, local pages on `localhost` / `127.0.0.1` / `[::1]` and clients without an `Origin` are also accepted. A refused handshake is closed before acceptance (HTTP 403 to a browser, close code `1008` to test clients): no session lookup, connection slot or presence record. See `backend/origin_policy.py`.

**Sign-out.** Signing out, signing a device out in Settings, or an admin suspension closes that login's open sockets at once with `4401` (the app does not reconnect on `4401`). `/ws/e2ee` also re-checks its login every 60 s.

### `ws://localhost:10000/ws/public-chat`
- **Authentication**: Authenticated, non-suspended **Paid Member** (`zyphra_session` cookie, `Authorization: Bearer`, or first-frame `{ type: "auth", token }` within `10 s`). Enforces `10` sockets per user per instance (`4503`), `60 s` session/membership re-checks, and `120 s` idle close (`4408`). Close codes: `4401` (not signed in / session ended), `4402` (membership not paid), `4403` (account suspended), `4408` (idle timeout), `4429` (too many sockets), `4503` (server full / pending-auth cap).
- **Function**: Streams real-time messages, edits, and deletions in the Open Public Chat room, broadcasts `public_policy_updated` (with updated `policy` object containing `retention_days`, `edit_window_minutes`, `max_message_chars`) whenever an administrator saves platform settings in `/Admin456`, and binds optional member presence to the authenticated session (`user:<user_id>`).
- **Client Inbound Actions**: `{ type: "ping" }`, `{ type: "presence_status", wallet_address?: string | null }` (toggles this session member's own presence on/off; frame wallet addresses never override session identity).

### `ws://localhost:10000/ws/member-presence`
- **Authentication**: Authenticated, non-suspended **Paid Member** (`zyphra_session` cookie, `Authorization: Bearer`, or first-frame `{ type: "member_online" | "auth", token }` within `10 s`). Same limits and close codes (`4401`, `4402`, `4403`, `4408`, `4429`, `4503`) as `/ws/public-chat`.
- **Function**: Tracks signed-in Paid Members active in the system using strictly the session's `user:<user_id>` identity (any `wallet_address` in frames is ignored). Maintains the `Active Live` presence counter, filtering users who have disabled `show_online_presence` and **always excluding Administrators** (`superadmin`, `moderator`, `ADMIN_WALLET_ADDRESSES`).
- **Client Inbound Actions**: `{ type: "ping" }`, `{ type: "member_online", token?: string }` (initial auth frame when not using cookie/Bearer).

### `ws://localhost:10000/ws/e2ee`
- **Authentication**: Authenticated user session (`zyphra_session` cookie, `Authorization: Bearer`, or first-frame `{ type: "auth", token }`). Closed with `4401` when that login ends (immediately on sign-out / device sign-out / suspension; otherwise within 60 s).
- **Function**: Real-time push delivery of incoming Olm v2 DM ciphertexts, RFC 9420 MLS group Commits, pending MLS Welcomes, device revocations, identity trust alerts, and `support_reply` nudges. Enforces immediate disconnect if the account is suspended by moderation.

---

## 5. Subscriptions: monthly & yearly billing

Only **platform membership** is a paid subscription (all groups are free). A member chooses a plan when paying:

| Plan | Access added | Price |
| :--- | :---: | :--- |
| `monthly` | 30 days | `membership_monthly_fee_eth`, set by the admin in ETH |
| `yearly` | 365 days | exactly **12 x** the monthly ETH price (no separate setting) |

- `GET /api/platform/pricing` returns `plans: { monthly: {eth, wei, days}, yearly: {...} }`, plus `payments_updating` and `payments_updating_until` during the 1-minute pause after price/address/network changes.
- `POST /api/platform/payments/verify` takes `billing_period` (`monthly` | `yearly` | `auto`, default `monthly`). With `auto` (used by `PasteTxHash`), an amount covering the yearly plan grants `yearly`, otherwise `monthly`. Concurrent verifications are serialized via `pg_advisory_xact_lock`, and `ETH` from any active linked wallet (`allowed_senders`) is accepted.
- Paying again **adds** time on top of what is left; after expiry it starts from the payment time.
- `GET /api/platform/membership/status` returns `platform_paid_until`, `platform_period`, `membership_is_free`, `total_verified_wei`, `total_verified_eth`, `latest_payment` (status `pending` / `verified` / `failed`, `error_message`, `required_eth`, `amount_eth`, `transaction_reference`), and empty `group_free_access: []` / `group_subscriptions: []`.
- When a membership subscription expires the API answers **402** (platform/chat routes). Platform admins are exempt.
- Existing payers were given 30 days to renew by the one-time migration `010_subscription_grandfather.sql`.
- PostgreSQL: text settings (the payout address) are read correctly now; they used to read as empty, so verification always failed closed. `audit_logs.entity_id` is now `VARCHAR(128)` (migration 015) so audit entries keyed by a transaction hash no longer fail.

## 6. Free access granted by an admin

A superadmin can give a member free **membership** access without paying (table `access_grants`, migration `014_access_grants.sql`).

- `scope_type: "platform"` opens the membership. `scope_type: "group"` is rejected (`400`) on new grants because all groups are free (legacy group grants remain listed and revocable). A suspended account is always blocked.
- Grants are separate from `member_subscriptions`, so they never count as paid members, never create payment records, and the admin's `note` is never shown to the member.
- Revoking takes effect immediately (the server clears its short "paid" cache). With several server processes, others notice within `AUTH_CACHE_TTL_SEC` (30 s).
- `GET /api/platform/membership/status` adds `platform_free_access: {expires_at, lifetime} | null` and `group_free_access: []`.
- The admin payment **retry** enforces the amount stored on the payment record and honors the settings-change grace window.

## 7. Chat features (Nov 2026)

End-to-end encrypted chats: reactions (`kind: "reaction"`), edits (`"edit"`) and poll votes (`"poll_vote"`) are encrypted envelopes pointing at `target_id`, sent with `event_kind: "control"` so the server never counts or notifies them. A poll is a normal message whose envelope has `poll: {question, options[2..10], multi}`. The rules (one reaction per person, author-only edits within 15 min, latest vote wins) are applied on every device (`frontend/src/services/chatEvents.ts`).

| Endpoint | Who | What |
|---|---|---|
| `POST /api/e2ee/dm/messages` / `POST /api/e2ee/groups/{gid}/messages` | Member | New optional fields: `event_kind` (`message` \| `control`), groups also `mention_user_ids` (active members only; they get a `mention` event). Announcement groups: a non-admin `message` gets 403 `{code: "admins_only"}`; `control` is allowed. Responses carry `expires_at` when a timer is on. |
| `GET` message lists | Member | Records carry `event_kind`, `deleted`, `expires_at` (DMs also `expired`). Deleted group messages have an empty ciphertext; expired group messages are omitted. Deleted / expired private messages keep only an undelivered session-setup (type 0) copy for that device. |
| `POST /api/e2ee/dm/messages/{id}/delete` | Sender, 48 h | Delete for everyone; removes the stored copies (except session-setup copies, see above). Event `message_deleted`. |
| `POST /api/e2ee/groups/{gid}/messages/{id}/delete` | Sender 48 h, or group admin | Delete for everyone; the ciphertext is removed. |
| `POST /api/e2ee/typing` | Member | `{scope_type: dm\|group, peer_user_id\|group_id}` -> `typing` event to the others; `sent: false` when the sender hides their online status. |
| `GET /api/e2ee/conversations/state` | Member of the chat | `pins`, `disappearing_ttl`, `admins_only`, `can_manage`, my `pref`. |
| `POST /api/e2ee/pins` | Group admin / either DM person | `{..., message_id, pinned}`; max 3, a 4th replaces the oldest (`replaced`). |
| `POST /api/e2ee/disappearing` | Group admin / either DM person | `ttl_seconds` 0, 86400, 604800 or 7776000. Applies to new messages; the server purges expired copies. |
| `POST /api/e2ee/groups/{gid}/settings` | Group admin | `{admins_only_posting}` (announcement group). |
| `GET\|POST /api/e2ee/conversation-prefs` | Member | Mute (`off`, `8h`, `1w`, `always`) and `archived` per `dm:<peer>`, `group:<gid>`, `room`. Group keys require active group membership (`is_active_group_member`). |
| `POST /api/platform/public-chat/messages/{id}/reaction` | Member | `{emoji \| null}`; one per member. Feed messages carry `reactions: {emoji: [user_id]}`; event `public_reactions_updated`. |
| `POST /api/platform/public-chat/typing` | Member | Event `public_typing`. |
| `POST /api/platform/public-chat/pins` | Moderator / admin | Feed carries `pins`; event `public_pins_updated`. Room `@username` mentions send a `mention` event. |
| `GET /api/platform/announcement` | Anyone | The admin banner or `null` (settings `announcement_text`, `announcement_level`, `announcement_ends_at`). |
| `GET /api/platform/reminders` | Signed in | Access ending within 7 days (`7d`), a day (`1d`) or ended in the last 14 days (`expired`), with a `key` per stage. |
| Invite links (`/groups/{gid}/invites*`, `/groups/join-by-invite/{code}`) | — | **410 Gone**: removed. Admins add people, who Accept or Reject. |
