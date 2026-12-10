# Backend API Specification & Reference

Base Local URL: `http://localhost:10000/api`  
WebSocket Endpoints:
- `ws://localhost:10000/ws/e2ee` (Encrypted DM & MLS notification stream)
- `ws://localhost:10000/ws/public-chat` (Open Public Chat feed for authenticated Paid Members)
- `ws://localhost:10000/ws/member-presence` (Connected member heartbeat & `Active Live` counter)

---

## 1. System & Health

### `GET /api/health`
Returns service health (`status: "healthy"`), `timestamp`, `service`, `storage` (`postgresql` or `sqlite_fallback`), and cached Ethereum RPC network status (`networks`: `{network, chain_id, configured, connected, primary, fallback}`, via `eth_rpc.peek_rpc_health_status()` without URLs; `_RPC_HEALTH_TTL_SECS = 30.0`). Passing `?deep=1` also runs `chat_db.ping_pg_health()` (`database: "ok" | "unavailable"`) to wake a suspended Neon compute and refresh pooled connections on initial app load.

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
| `POST /api/e2ee/dm/messages` | Session | Relays zero-plaintext Olm v2 multi-device DM ciphertexts (enforcing `user_blocks` and account suspension checks). |
| `GET /api/e2ee/dm/conversations` | Session | Lists active DM conversation summaries for the authenticated `user_id`. |
| `GET /api/e2ee/dm/messages` | Session | Fetches DM ciphertexts for a `peer_user_id` supporting `after_seq` and `limit` (default 100) for infinite cursor pagination. |
| `POST /api/e2ee/mls/key-packages` | Session | Uploads RFC 9420 MLS `KeyPackage`s for a registered device. |
| `POST /api/e2ee/mls/key-packages/claim` | Session | Atomically claims one MLS `KeyPackage` per active device of an invited user (rejects if blocked). |
| `POST /api/e2ee/groups` | Session | Creates an RFC 9420 MLS encrypted group (`epoch = 0`) with `description`, `visibility`, and `require_invitation`. Groups are free and have no level or balance requirement; legacy fields (`min_eth_balance_wei`, `is_paid`, `entry_fee_usd`, `min_level`) are ignored. |
| `GET /api/e2ee/groups` | Session | Lists MLS groups where `user_id` has active membership, including access policy metadata. Groups the user was invited to but has not accepted are not listed. |
| `GET /api/e2ee/unread` | Session | Unread messages from other people per private chat and group: `{ dm: [{ conversation_id, peer_user_id, peer_username, unread, last_seq }], groups: [{ group_id, name, unread, last_seq }], total }`. The first call marks the member's existing history as read. Group counts only cover active membership and messages from the member's join epoch on. |
| `POST /api/e2ee/read-markers` | Session | Moves the member's own read position forward: `{ scope_type: "dm", peer_user_id, last_read_seq }` or `{ scope_type: "group", group_id, last_read_seq }`. Never moves backwards. `404` unknown member, `403` not in the group. Only the member sees it (separate from opt-in read receipts). |
| `GET /api/e2ee/groups/invitations` | Session | Groups an admin added the user to that wait for Accept / Reject: `{ invitations: [{ group_id, group_name, description, is_paid, member_count, invited_by_user_id, invited_by_username, creator_username, invited_at }] }`. |
| `POST /api/e2ee/groups/{group_id}/invitation/accept` | Session | Accepts an invitation: membership becomes `active` and the waiting Welcome is released. `404` when there is no open invitation, `403` when the member's account is suspended (groups have no balance or price rule). |
| `POST /api/e2ee/groups/{group_id}/invitation/decline` | Session | Rejects an invitation: membership becomes `declined`, the Welcome is deleted and the user never receives the group keys. `404` when there is no open invitation. |
| `POST /api/e2ee/groups/{group_id}/commits` | Session | Submits an atomic MLS Commit. For member additions or removals, strictly enforces `is_group_admin`, verifies committer device is active, validates active device ownership for added members, and checks non-blocked status. Added members who did not ask to join (no pending join request / invite code, not already in the group) are saved as `invited` and get a `group_invitation` realtime event; their Welcome is held until they accept. Returns `HTTP 409` on stale epoch. |
| `GET /api/e2ee/groups/{group_id}/sync` | Session | Retrieves ordered MLS Commits (`after_epoch`) and pending `Welcome` envelopes for an active device. |
| `POST /api/e2ee/groups/{group_id}/welcomes/{welcome_id}/ack` | Session | Acknowledges receipt of a pending MLS welcome, returning `{"success": true, "acknowledged": true, "consumed": true}`. |
| `POST /api/e2ee/groups/{group_id}/messages` | Session | Relays an MLS `PrivateMessage` ciphertext (enforcing active device status and active group membership; all groups are free). The `group_ciphertext` realtime event includes `sender_user_id`. |
| `GET /api/e2ee/groups/{group_id}/messages` | Session | Returns MLS group ciphertexts strictly for `epoch >= joined_epoch` (pre-join secrecy) with `after_seq` and `limit` support. |
| `POST /api/e2ee/attachments` | Session | Uploads `AES-256-GCM` ciphertext blob (up to 14 MB) after constant-time `SHA-256` digest verification and scope authorization. |
| `GET /api/e2ee/attachments/{id}` | Session | Downloads authorized attachment ciphertext (`410 Gone` if revoked, `403` if unauthorized/blocked). |
| `POST /api/e2ee/attachments/{id}/revoke` | Session | Marks an uploaded encrypted attachment revoked. |

---

## 3. Platform Features, Membership Pricing, Verified Payments & RBAC Admin (`/api/platform/*`)

| Method & Path | Auth | Purpose |
| :--- | :---: | :--- |
| `GET /api/platform/pricing` | Public | The membership price: `price_configured` (false = no price set yet, payments closed), `membership_free` (price 0), `currency: "ETH"`, `plans: { monthly: {eth, wei, days: 30}, yearly: {eth, wei, days: 365} }` (yearly = exactly 12 x monthly), `platform_entry_fee_eth` / `_wei` (= monthly, for older clients), `authorized_payment_destination`, `allowed_payment_chain_ids`, `payments_updating` / `payments_updating_until`. |
| `GET /api/platform/membership/status` | Session | Returns caller's platform membership status: `{ user_id, wallet_address, is_platform_paid, platform_paid_at, platform_paid_until, platform_period, membership_is_free, platform_free_access, total_verified_wei, total_verified_eth, group_free_access: [], group_subscriptions: [], pricing }`. |
| `PUT /api/platform/admin/pricing` | Superadmin | Sets `membership_monthly_fee_eth` (decimal ETH, up to 18 decimals, 0 to 1000; `0` = free) and/or `authorized_payment_destination`. Old USD fields are refused (`422`). |
| `POST /api/platform/payments/verify` | Session | Submits an on-chain transaction reference (`transaction_reference`, `purpose="platform_entry"` or legacy in-flight `group_entry`, `billing_period="monthly"\|"yearly"\|"auto"`). Verifies on-chain: receipt status == 1 (`PAYMENT_MAINNET_CONFIRMATIONS=3` on Mainnet, `1` on Sepolia), sender matches any active linked wallet (`allowed_senders`), recipient matches `authorized_payment_destination` (+ 30-min prior destination grace), chain matches `eth_rpc.expected_chain_id()`, the amount is at least the chosen plan's fixed ETH price (no tolerance), and the transaction is unique (`409` if claimed by another account). Marks `is_platform_paid = True` on platform entry. |
| `GET /api/platform/payments/history` | Session | Returns user's authoritative payment history (`payment_records`) and total verified payment amount. |
| `GET /api/platform/admin/payments` | Mod / Admin | Lists payments (up to 300) with `member_username`, payer wallet, status, and optional `?status=` and `?q=` search (`@username`, wallet/linked wallet, tx hash, or `user_id`). |
| `GET /api/platform/public-chat/messages` | Paid Member | Lists Open Public Chat messages (`before_seq` cursor pagination, filtered by caller's block list) + online viewer metrics (`_require_paid_member_ctx`; returns `"guest_read_enabled": false`, `"guest_posting_enabled": false`). |
| `POST /api/platform/public-chat/messages` | Paid Member | Posts to Open Public Chat as verified `@username • VERIFIED` (`_require_paid_member_ctx`; legacy guest posting removed). |
| `PATCH /api/platform/public-chat/messages/{message_id}` | Session | Edits caller's own public message within the 10-minute edit window (rejects if account is muted). |
| `DELETE /api/platform/public-chat/messages/{message_id}` | Session / Admin | Soft-deletes a public message (author or `moderator`/`superadmin`; supports `/Admin456` session token via `X-Admin-Token`) and broadcasts removal over `/ws/public-chat`. |
| `PATCH /api/platform/profile` | Session | Updates `bio`, `show_online_presence`, and `send_read_receipts` (Display Name removed to eliminate impersonation). |
| `GET /api/platform/profile/history` | Session | Returns caller's `username_history`, `wallets`, `wallet_history` (`old_wallet_address` / `new_wallet_address`), `balance_snapshots`, and `payment_records`. |
| `GET /api/platform/users/search` | Public / Session | Case-insensitive `@username` directory search (`q`, `limit`) respecting `show_online_presence` (and always reporting Admins as offline). Anonymous searches are rate-limited per client IP. |
| `GET /api/platform/blocks` | Session | Lists users blocked by the caller, returning detailed `{ blocked_user_id, username, reason, created_at }` records for one-click unblocking. |
| `POST /api/platform/blocks` & `DELETE .../blocks/{target_user_id}` | Session | Blocks or unblocks a `user_id` (enforced across DMs, prekey claims, group commits, and Open Chat). |
| `POST /api/platform/dm/read-receipt` & `GET .../dm/read-receipts/{peer_user_id}` | Session | Records or retrieves opt-in DM read receipt watermarks (`last_read_seq`). Rejects if caller and peer are mutually blocked. |
| `GET /api/platform/groups/discover` | Optional | Lists public groups with member counts, `is_member`, and `eligible` (any member whose account is not suspended). |
| `GET /api/platform/groups/{group_id}/policy` & `PUT ...` | Session / Admin | Reads or updates a group's `description`, `visibility`, and `require_invitation` (accepts `/Admin456` session token). Legacy paid-group/balance fields are ignored. |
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
| `POST /api/platform/admin/access-grants` | Superadmin | Free membership access without payment. Body `{user_id, scope_type: "platform", days: 1..3650 \| null, note?}`; `days: null` = no end date (`scope_type="group"` is rejected with `400` because all groups are free). Audited (`access_granted`); sends `access_changed` to the member. |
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

### `ws://localhost:10000/ws/public-chat`
- **Authentication**: Authenticated, non-suspended **Paid Member** (`zyphra_session` cookie, `Authorization: Bearer`, or first-frame `{ type: "auth", token }` within `10 s`). Enforces `10` sockets per user per instance (`4429`), `60 s` session/membership re-checks, and `120 s` idle close (`4408`).
- **Function**: Streams real-time messages, edits, deletions, and `public_policy_updated` broadcasts in the Open Public Chat room.
- **Client Inbound Actions**: `{ type: "ping" }`, `{ type: "presence_status" }`.

### `ws://localhost:10000/ws/member-presence`
- **Authentication**: Authenticated, non-suspended **Paid Member** (`zyphra_session` cookie, `Authorization: Bearer`, or first-frame `{ type: "member_online" | "auth", token }` within `10 s`).
- **Function**: Tracks signed-in Paid Members active in the system using strictly the session's `user:<user_id>` identity (any `wallet_address` in frames is ignored). Maintains the `Active Live` presence counter, filtering users who have disabled `show_online_presence` and **always excluding Administrators** (`superadmin`, `moderator`, `ADMIN_WALLET_ADDRESSES`).
- **Client Inbound Actions**: `{ type: "ping" }`, `{ type: "member_online", token?: string }`.

### `ws://localhost:10000/ws/e2ee`
- **Authentication**: Authenticated user session (`zyphra_session` cookie or first-frame `{ type: "auth", token }`).
- **Function**: Real-time push delivery of incoming Olm v2 DM ciphertexts, RFC 9420 MLS group Commits, pending MLS Welcomes, device revocations, identity trust alerts, and `support_reply` nudges. Enforces immediate disconnect if the account is suspended by moderation.

---

## 5. Subscriptions: monthly & yearly billing

Only **platform membership** is a paid subscription (all groups are free). A member chooses a plan when paying:

| Plan | Access added | Price |
| :--- | :---: | :--- |
| `monthly` | 30 days | `membership_monthly_fee_eth`, set by the admin in ETH |
| `yearly` | 365 days | exactly **12 x** the monthly ETH price (no separate setting) |

- `GET /api/platform/pricing` returns `plans: { monthly: {eth, wei, days}, yearly: {...} }`, plus `payments_updating` and `payments_updating_until` during the 1-minute pause after price/treasury changes.
- `POST /api/platform/payments/verify` takes `billing_period` (`monthly` | `yearly` | `auto`, default `monthly`). With `auto` (used by `PasteTxHash`), an amount covering the yearly plan grants `yearly`, otherwise `monthly`. Concurrent verifications are serialized via `pg_advisory_xact_lock`, and `ETH` from any active linked wallet (`allowed_senders`) is accepted.
- Paying again **adds** time on top of what is left; after expiry it starts from the payment time.
- `GET /api/platform/membership/status` returns `platform_paid_until`, `platform_period`, `membership_is_free`, `total_verified_wei`, `total_verified_eth`, `latest_payment`, and empty `group_free_access: []` / `group_subscriptions: []`.
- When a subscription expires the API answers **402** (platform/chat routes). Platform admins are exempt.
- Existing payers were given 30 days to renew by the one-time migration `010_subscription_grandfather.sql`.
- PostgreSQL: text settings (the payout address) are read correctly now; they used to read as empty, so verification always failed closed. `audit_logs.entity_id` is now `VARCHAR(128)` (migration 015) so audit entries keyed by a transaction hash no longer fail.

## 6. Free access granted by an admin

A superadmin can let a member in without paying (table `access_grants`, migration `014_access_grants.sql`).

- `scope_type: "platform"` opens the membership. `scope_type: "group"` is rejected (`400`) on new grants because all groups are free (legacy group grants remain visible and revocable). A suspended account is always blocked.
- Grants are separate from `member_subscriptions`, so they never count as paid members, never create payment records, and the admin's `note` is never shown to the member.
- Revoking takes effect immediately (the server clears its short "paid" cache). With several server processes, others notice within `AUTH_CACHE_TTL_SEC` (30 s).
- `GET /api/platform/membership/status` adds `platform_free_access: {expires_at, lifetime} | null` and `group_free_access: []`.
- The admin payment **retry** enforces the amount stored on the payment record and honors the settings-change grace window.

## Files in chats (Nov 2026)

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/platform/public-chat/attachments` | Paid member (not muted) | Upload one file for the Members' room: `{file_name, mime_type, data_b64}`. Max 5 MB; 60 files / 150 MB per member per 24 h (429). Returns `{attachment: {attachment_id, file_name, mime_type, kind, size_bytes}}`. Not end-to-end encrypted (the room is readable by all members). |
| `GET /api/platform/public-chat/attachments/{id}` | Paid member | The file's bytes. Only real PNG/JPEG/GIF/WebP (checked from the bytes) are served `inline` with their image type; everything else (SVG included) is `attachment` + `application/octet-stream`, with `nosniff` and a sandbox CSP. 410 when removed; pending uploads are visible only to the uploader. |
| `POST /api/platform/public-chat/messages` | Paid member | Now accepts `attachment_ids` (max 5, own unsent uploads). `content` may be empty when files are attached. Messages in the feed carry `attachments`. Deleting a message removes its files. |
| `DELETE /api/platform/public-chat/messages/{id}` | Author or moderator | Members can now delete their own messages (was moderators only). |
| `POST /api/e2ee/attachments` | Paid member | Encrypted files: unchanged format; now refuses empty files and enforces 100 files / 250 MB per member per 24 h across private chats and groups (429). |

Feed `policy` now includes `max_file_bytes` and `max_files_per_message`. Storage: `public_chat_attachments` (migration `011_public_chat_attachments.sql`, applied automatically at start-up).

## Admin numbers, sessions and group deletion (Nov 2026)

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/platform/admin/overview` | Moderator+ | `stats` now has: `total_users` (registered wallets), `paid_members` (active platform subscriptions on the current payment network), `membership_free` (monthly price is `0`), `active_sessions` (DISTINCT people with a valid 24 h login), `public_messages` (only messages inside the retention window), `total_groups` (groups that exist AND have at least one active member), `generated_at`. `networks` reports `{network, chain_id, configured, connected, primary, fallback}` without URLs. `online` counts admin wallets too (`admins_online` says how many); members never see admins in their own "online" count. |
| `DELETE /api/platform/groups/{group_id}` | Group admin | Deletes the group for good: members, messages, encrypted files, invites, join requests, and policy in one transaction (payment records are kept). Online members get a `group_deleted` event. `404` if the group does not exist. |
| `DELETE /api/platform/admin/groups/{group_id}` | Superadmin | Admin456: delete any group (free or paid). Audit-logged as `group_deleted`. |
| `GET /api/platform/admin/groups` | Moderator+ | Each group now has `active_member_count` (the Groups tab read this name but the server sent `member_count`, so it showed blank) and `empty` (no active members left). |

**Login sessions.** A sign-in adds a session (valid 24 h). A person can hold at most 10 live sessions: signing in again beyond that signs out the OLDEST ones. Sessions that expired more than 7 days ago, and signed-out ones older than 7 days, are deleted (checked at most once an hour, on sign-in). Logging out ends only the current session.

**Members' room files** are now also deleted when their message falls out of the retention window (`public_chat_retention_days`), in addition to unsent uploads after 24 hours.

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
| `GET\|POST /api/e2ee/conversation-prefs` | Member | Mute (`off`, `8h`, `1w`, `always`) and `archived` per `dm:<peer>`, `group:<gid>`, `room`. |
| `POST /api/platform/public-chat/messages/{id}/reaction` | Member | `{emoji \| null}`; one per member. Feed messages carry `reactions: {emoji: [user_id]}`; event `public_reactions_updated`. |
| `POST /api/platform/public-chat/typing` | Member | Event `public_typing`. |
| `POST /api/platform/public-chat/pins` | Moderator / admin | Feed carries `pins`; event `public_pins_updated`. Room `@username` mentions send a `mention` event. |
| `GET /api/platform/announcement` | Anyone | The admin banner or `null` (settings `announcement_text`, `announcement_level`, `announcement_ends_at`). |
| `GET /api/platform/reminders` | Signed in | Access ending within 7 days (`7d`), a day (`1d`) or ended in the last 14 days (`expired`), with a `key` per stage. |
| Invite links (`/groups/{gid}/invites*`, `/groups/join-by-invite/{code}`) | — | **410 Gone**: removed. Admins add people, who Accept or Reject. |
