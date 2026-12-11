# Production Deployment Guide — Zyphra.in

Zyphra runs as three parts: a **FastAPI backend** (HTTP API + 3 WebSockets) on **Render**, a **PostgreSQL** database on **Neon**, and a static **React/Vite frontend** (configured for **Vercel**). Nothing in this guide is done automatically: every deploy, setting and payment is an owner action.

> **What the repository establishes, and what only you can confirm.** The repository contains `backend/render.yaml` (one Render web service, `zyphra-chat-api`, region `singapore`) and `frontend/vercel.json` (Vercel headers and routing). It contains no Render static-site definition and no deployment history. You told us the frontend is on Vercel; confirm in the Vercel dashboard that the live domain (`zyphra.in`) is served by that Vercel project, and in Render that the live API service is in Singapore. Wherever this guide says *Recommended*, it is advice, not configuration in the repository.

> **Security**: the server holds no wallet private keys and never moves funds. It only *reads* the blockchain to check membership payments.

---

## 1. Endpoints and origins

| Part | Address (production) | Notes |
| --- | --- | --- |
| Frontend | `https://zyphra.in` (+ `https://www.zyphra.in` if used) | Vercel. Redirect `www` to the main domain (Recommended), because the wallet sign-in message names one domain (`APP_DOMAIN`). |
| API | `https://<render-service>.onrender.com/api` (or your API domain) | Set in the frontend as `VITE_BACKEND_URL`. |
| WebSockets | `wss://<same host>/ws/e2ee`, `/ws/public-chat`, `/ws/member-presence` | The frontend derives `wss://` from `VITE_BACKEND_URL`. |
| Health | `GET /api/health` (liveness, no database or RPC call), `GET /api/health?deep=1` (also checks the database) | Render health check uses `/api/health`. |

**Allowed origins (CORS and WebSockets).** In production (`RENDER` set, or `ENVIRONMENT=production`) the backend accepts browser requests and WebSocket handshakes **only** from the exact origins listed in `FRONTEND_URL` (scheme + host + port). Localhost is never accepted in production. A WebSocket handshake from any other origin, with `null`, or with no `Origin` header is refused with HTTP 403 before anything else runs. A site address missing from `FRONTEND_URL` cannot sign in or receive live updates.

---

## 2. Environments: staging and production

Keep them fully separate: a test-network payment must never be able to credit a production membership.

| | Staging | Production |
| --- | --- | --- |
| Render service | e.g. `zyphra-chat-api-staging`, deploys from branch `staging` | `zyphra-chat-api`, deploys from `main` |
| Neon | a **separate** Neon project (or database) with its own URL; never a copy of production data | the production Neon project |
| Frontend | Vercel Preview for branch `staging`, ideally with a fixed domain such as `staging.zyphra.in` | Vercel Production, `zyphra.in` |
| `FRONTEND_URL` / `APP_DOMAIN` | the staging frontend origin / host | `https://zyphra.in[,https://www.zyphra.in]` / `zyphra.in` |
| Payment network | **Sepolia only**: set `ALLOW_TESTNET_PAYMENTS=true` | **Ethereum Mainnet only.** Do not set `ALLOW_TESTNET_PAYMENTS` |
| `RPC_URL` | a Sepolia endpoint | an Ethereum Mainnet endpoint |
| `RPC_URL_FALLBACK` | optional; **never used** on staging (it is a Mainnet endpoint) | a second Ethereum Mainnet endpoint |
| Treasury | a staging (test) wallet address | the real treasury wallet |
| Admin login | its own `ADMIN_LOGIN_ID` / `ADMIN_LOGIN_PASSWORD` | its own, different values |

**Network lock (enforced in code).** The payment network is the chain `RPC_URL` really serves, as answered by `eth_chainId` at start-up; there is no network setting in `/Admin456` and the admin API refuses one. `RPC_URL` on Mainnet → **Ethereum Mainnet (chain 1) only**, even if `ALLOW_TESTNET_PAYMENTS` is set (the flag is then ignored and the log warns). `RPC_URL` on Sepolia → **Sepolia (chain 11155111) only**, but on a production-mode server (`RENDER` set, or `ENVIRONMENT=production`) only when `ALLOW_TESTNET_PAYMENTS=true` is ALSO set; without it every payment is refused. Local development follows `RPC_URL`. If `RPC_URL` cannot be reached, Mainnet is assumed (fail closed). A transaction on the other network is rejected, an old "Active network" value left in the database is ignored, and memberships are kept per network, so a Sepolia payment can never grant production membership. Every RPC endpoint is asked which chain it serves (`eth_chainId`) before it is used, and one serving the wrong chain (for example a Sepolia URL in production's `RPC_URL`) is never used: verification then fails closed.

---

## 3. Neon PostgreSQL

1. Use a Neon project in `ap-southeast-1` (Singapore), the same region as the Render service.
2. Use the **pooled** connection string (`...-pooler...neon.tech/...?sslmode=require`). The app connects with `sslmode=require` in any case, keeps one pool of 10 connections (20 on large capacity settings; `DB_POOL_MAX` overrides), validates idle connections and uses transaction-scoped locks only, which the pooler supports.
3. Migrations run in the Render build (`python run_migrations.py`), see section 7.
4. **No SQLite in production.** On Render (or with `ENVIRONMENT=production`) the server refuses to start if the database cannot be reached, instead of falling back to a local file. Never set `ALLOW_SQLITE_FALLBACK` there. `/api/health` answers 503 if it ever runs without PostgreSQL in production.

---

## 4. Ethereum RPC

There are exactly **two** RPC settings. Both contain provider API keys: keep them secret (Render dashboard only). They are never written to logs or API responses; logs and errors name the setting (`RPC_URL` / `RPC_URL_FALLBACK`), not the URL.

| Variable | Production (Mainnet) | Staging (Sepolia) |
| --- | --- | --- |
| `RPC_URL` | Primary Ethereum Mainnet endpoint (Alchemy/Infura/QuickNode HTTPS URL). Required. | Sepolia endpoint. Required. |
| `RPC_URL_FALLBACK` | Second Ethereum Mainnet endpoint (e.g. `https://ethereum-rpc.publicnode.com`), used automatically when `RPC_URL` is unreachable, cannot report its chain, or fails during a lookup. | Optional and **ignored**: never contacted for Sepolia. |
| `PAYMENT_MAINNET_CONFIRMATIONS` | Blocks a Mainnet payment must be buried under before it counts (default `3`, range 1-12). | not used (Sepolia needs 1) |

How an endpoint is chosen for a payment check:

1. The network is the chain `RPC_URL` serves (Sepolia additionally needs `ALLOW_TESTNET_PAYMENTS=true` on a production-mode server), never the database, `/Admin456` or the browser.
2. `RPC_URL` is checked (reachable, and `eth_chainId` equals that network). If it passes, it is used; `RPC_URL_FALLBACK` is not contacted.
3. **Mainnet only:** if `RPC_URL` is down, serves another chain, or fails mid-lookup, `RPC_URL_FALLBACK` is checked the same way and used. For 30 seconds after a failure the primary is tried after the fallback, so members do not wait for its timeout (10 s) on every payment.
4. **Sepolia:** there is no fallback. If `RPC_URL` fails, the check fails.
5. When no endpoint passes, nothing is credited: the payment stays *pending* (retryable, HTTP 503 "temporarily unavailable"), and the admin can retry it later from `/Admin456` → Payments.

The chain answer of each endpoint is remembered per process, and the RPC is used only for payment checks (never on sign-in, joining a group or sending messages). `/api/health` reports the last known RPC status without a network call; the admin overview refreshes it at most every 30 seconds.

**Upgrading from the old variables:** `RPC_URL_MAINNET`, `RPC_URL_MAINNET_FALLBACK` and `RPC_URL_SEPOLIA` are no longer read (the start-up log warns while they are set). Production: copy `RPC_URL_MAINNET` into `RPC_URL` and `RPC_URL_MAINNET_FALLBACK` into `RPC_URL_FALLBACK`. Staging: copy `RPC_URL_SEPOLIA` into `RPC_URL`. Then delete the three old variables.

---

## 5. Render backend (`backend/render.yaml`)

`render.yaml` defines: Python service, region `singapore`, **plan `free`** (0.1 CPU, 512 MB), `numInstances: 1`, health check `/api/health`, build `pip install -r requirements.txt && python run_migrations.py`, start `uvicorn app:app --host 0.0.0.0 --port 10000 --no-access-log` (one process), and `MAX_ONLINE_USERS=50`.

> Editing `plan:` or `envVars` in `render.yaml` does **not** change a service that already exists. Check and change the plan in **Render → service → Settings → Instance Type**, and the variables in **Render → service → Environment**. The Free plan sleeps after 15 minutes without inbound traffic (unless the keep-alive is on, section 14), and Render may restart it at any time, which drops every live connection (the app reconnects on its own).

`MAX_ONLINE_USERS=50` is a **Render-Free setting**: it is the number of distinct signed-in members who may be online at once (each member may have several sockets and tabs). The 51st member is refused politely (close code 4503) and retries later; members already online are not affected. **When you upgrade the plan, remove the variable** (the app then sizes itself from the instance's CPU and memory, section 14) **or raise it** after a load test on the new plan.

**Environment variables** (Render → service → Environment). Secret values only in the dashboard, never in Git:

| Key | Production value |
| --- | --- |
| `NEON_DATABASE_URL` | production pooled Neon URL (secret) |
| `FRONTEND_URL` | `https://zyphra.in` plus every other real site address, comma-separated (no localhost, no trailing slash) |
| `APP_DOMAIN` | `zyphra.in` (set in `render.yaml`) |
| `RPC_URL`, `RPC_URL_FALLBACK` | both Ethereum Mainnet endpoints (secret), section 4 |
| `ADMIN_LOGIN_ID`, `ADMIN_LOGIN_PASSWORD` | from `python generate_admin_credentials.py` (secret) |
| `ADMIN_WALLET_ADDRESSES` | optional: wallets made superadmin at sign-in |
| `MAX_ONLINE_USERS` | `50` on Render Free (set in `render.yaml`); remove or raise after an upgrade |
| `KEEP_ALIVE_ENABLED`, `KEEP_ALIVE_INTERVAL_SECS` | `true` / `600` (set in `render.yaml`); see section 14 for the free-hours cost |
| `NEON_KEEP_ALIVE_ENABLED`, `NEON_KEEP_ALIVE_INTERVAL_SECS` | `true` / `240` (set in `render.yaml`); **set `false` on the Neon Free plan** (section 14) |
| optional | `DB_POOL_MIN`, `DB_POOL_MAX`, `AUTH_CACHE_TTL_SEC` (30), `PAYMENT_MAINNET_CONFIRMATIONS` |

**Never set on production:** `ALLOW_TESTNET_PAYMENTS`, `ALLOW_SQLITE_FALLBACK`, `TESTING`, `ENABLE_API_DOCS`.
**Delete if still present** (no longer read): `RPC_URL_MAINNET`, `RPC_URL_MAINNET_FALLBACK`, `RPC_URL_SEPOLIA`, `PLATFORM_ENTRY_FEE_USD`, `PLATFORM_ENTRY_FEE_ETH`, `ETH_USD_PRICE`, `ETH_PRICE_CACHE_SECS`, `ETH_PRICE_STALE_OK_SECS`, `PAYMENT_PRICE_TOLERANCE_PCT`, `BALANCE_REFRESH_SECS`, `EXPECTED_CHAIN_ID`, `AUTHORIZED_PAYMENT_DESTINATION`.

Render sets `RENDER=true` itself, which switches on production mode (origin lock, Mainnet lock, no SQLite). On any other host set `ENVIRONMENT=production`.

---

## 6. Vercel frontend (`frontend/vercel.json`)

1. Project **Root Directory** `frontend`; framework Vite; build `npm run build`; output `dist`.
2. **Environment variable** `VITE_BACKEND_URL` = `https://<render-service>.onrender.com/api` (Production scope). For staging, the same variable with the staging API URL in the Preview scope. It must be `https://`; the build stops otherwise. The page's security policy (`connect-src`) is written at build time from this value, so **redeploy after changing it**.
3. `vercel.json` provides the SPA rewrite (which also serves `/terms`, `/privacy`, `/refunds`), security headers (`X-Frame-Options: DENY`, `frame-ancestors 'none'`, HSTS, `nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP) and long caching for `/assets/*`.
4. Domains: `zyphra.in` on Production; `www.zyphra.in` redirecting to it (Recommended); `staging.zyphra.in` on the `staging` branch (Recommended).

---

## 7. Migrations

`run_migrations.py` (Render build step) applies every file in `backend/migrations/*.sql` that is not yet in `schema_migrations`, in file-name order, **each in its own transaction**, under a PostgreSQL advisory lock. A failing migration is rolled back completely and is not recorded; the build fails and the previous deploy keeps running. Fix it and deploy again: it is applied then. On a fresh database it creates everything; on an existing one it applies only what is new. Files in `migrations/deferred/` are never read.

| Migration | Applied | Effect |
| --- | --- | --- |
| `001`-`015` | already applied on existing databases | schema up to the paid-membership era (`001`, `004` no longer create level objects on fresh databases) |
| `016_eth_membership_price_and_session_devices.sql` | automatically, once, at the first deploy of the ETH release | adds `chat_auth_sessions.device_id`; sets the ETH price to `0` only if the old USD price was 0, otherwise leaves it unset (payments closed until you set it) |
| `deferred/017_drop_legacy_levels.sql` | **never automatically** | drops the unused level/balance columns and tables. Not part of this release |
| `deferred/018_clear_legacy_group_prices.sql` | **never automatically** | data only: marks groups an old database still has as "paid" as free. The code already ignores those values; run only if the count query in its header returns more than 0 |

**Check before the first deploy of this release** (Neon SQL editor, read-only):

```sql
SELECT version FROM schema_migrations ORDER BY version;      -- expect 001 ... 015 (016 after deploy)
SELECT COUNT(*) FROM group_access_policies
 WHERE is_paid = TRUE OR entry_fee_wei <> '0' OR entry_fee_eth <> '0'
    OR entry_fee_usd <> '0' OR entry_fee_yearly_usd <> '0';   -- legacy paid groups (see 018)
```

If `schema_migrations` already lists `017_drop_legacy_levels.sql` (an earlier upload had that file in the automatic folder), the old level columns are already gone: nothing to undo, but builds from before the ETH release can no longer run on that database.

---

## 8. Deployment sequence (owner actions)

Every step is done by you; nothing deploys on its own. Stop at any failed check.

1. **Rotate credentials** that appeared in earlier ZIPs: Neon password (Neon → Roles → Reset password, then update `NEON_DATABASE_URL`), the Alchemy keys (Alchemy dashboard → app → rotate), `ADMIN_LOGIN_ID`/`ADMIN_LOGIN_PASSWORD` (`python backend/generate_admin_credentials.py`).
2. **Neon restore window**: Neon → project → Settings → Instant restore. Free plan: 6 hours; paid plans: up to 7 days (Launch) or 30 days (Scale). Note the current time or take a snapshot before step 10.
3. **Staging database**: create a separate Neon project `zyphra-staging` (same region); copy its pooled URL.
4. **Deploy staging backend**: `git checkout -b staging && git push origin staging`; in Render create a web service from this repo (Root `backend`, branch `staging`, same build/start commands, Free, `MAX_ONLINE_USERS=50`, **`KEEP_ALIVE_ENABLED=false`** so the staging service does not use the workspace's free instance hours, section 14), with staging env vars (section 2) incl. `ALLOW_TESTNET_PAYMENTS=true`, `RPC_URL` = a Sepolia endpoint, staging `FRONTEND_URL`/`APP_DOMAIN`.
5. **Verify staging**: build log shows `[APPLIED] 001...016`, then `curl https://<staging-api>/api/health?deep=1` → `"status":"healthy"`, `"storage":"postgresql"`, `"database":"ok"`. The log shows `[SECURITY][WARN] ALLOW_TESTNET_PAYMENTS is on` (expected on staging only), `[CONFIG] Payment network: Sepolia (chain 11155111)` and `Payment network=sepolia (chain 11155111) | RPC_URL=True | RPC_URL_FALLBACK=not used`.
6. **Deploy staging frontend**: Vercel → Settings → Environment Variables → `VITE_BACKEND_URL` (Preview, branch `staging`) = staging API; push `staging`; assign `staging.zyphra.in` to the branch (Recommended).
7. **Browser journey on staging**: section 9 steps A-K with a test wallet.
8. **Sepolia payment on staging**: in staging `/Admin456` set the monthly ETH price and a staging treasury (Platform Settings shows *Payment network: Sepolia*, read-only); pay monthly with Sepolia ETH; confirm *Active member*, the Payments page shows it confirmed, and re-submitting the same hash adds no days.
9. **Approve production configuration** (you): price, treasury address, `FRONTEND_URL`, plan (Free with `MAX_ONLINE_USERS=50`, or an upgrade with the variable removed), keep-alive choices (section 14). Run the staging load test (section 15) first.
10. **Deploy production backend**: merge `staging` into `main` (`git checkout main && git merge --no-ff staging && git push origin main`). Render builds and runs migrations (016 once).
11. **Verify production**: build log `[APPLIED] 016...` (others `[SKIP]`); `/api/health?deep=1` healthy on PostgreSQL with `"networks": {"network": "mainnet", "chain_id": 1, "connected": true, ...}`; the start-up log shows `Payment network=mainnet (chain 1) | RPC_URL=True | RPC_URL_FALLBACK=True`; no `[SECURITY][WARN]` lines except ones you expect.
12. **Deploy production frontend**: Vercel Production `VITE_BACKEND_URL` = production API; redeploy.
13. **Verify production in a browser**: wallet sign-in, live updates (a DM arrives without reload), groups, members' room, `/terms`, `/privacy`, `/refunds` open.
14. **One small real Mainnet payment** (section 10).
15. **Confirm it activated exactly once**: Payments page shows one confirmed payment; `/Admin456` → Payments shows one record; re-submitting the hash says already verified and adds no time.

---

## 9. Browser journey checklist (staging, then production)

A. New wallet connects; B. signs in (one MetaMask signature); C. device set up (Settings → Account and devices lists it); D. pays the monthly price; E. becomes *Active member*; F. private messages both ways; G. a second browser of the same member receives them; H. create a group, invite, join, send; I. reactions, edits and poll votes in the group; J. members' room post appears for another member; K. yearly purchase or renewal extends the end date; L. sign out; M. sign out another device in Settings: that browser is signed out at once and needs a new wallet signature; N. `/Admin456`: set the price, look up a member, grant/revoke free access; O. a page on another website cannot open the live sockets (optional: browser console on another site, `new WebSocket('wss://<api>/ws/e2ee')` fails).

---

## 10. Treasury check and the first real payment

1. In `/Admin456` → Platform Settings, read the **Treasury Destination Address** character by character against the wallet you control (open that wallet and compare all 42 characters, not just the start and end). Confirm Platform Settings shows **Payment network: Ethereum Mainnet (chain 1)** (read-only; it comes from the server environment).
2. Send yourself a tiny test amount to that address from another wallet and see it arrive in the treasury wallet.
3. Temporarily set a small monthly price (for example `0.001`), save, wait for the "payments updating" pause to end (1 minute).
4. From a fresh member wallet, pay the monthly plan. In MetaMask check the recipient equals the treasury address and the network is Ethereum Mainnet before confirming.
5. Wait for 3 confirmations; the payment window shows the membership active. Check Etherscan: recipient, amount, success.
6. `/Admin456` → Payments: one verified record with that hash. Re-submit the same hash: *already verified*, no extra days.
7. Set the real monthly price.

---

## 11. Backups and restore

The repository configures no backups of its own; recovery relies on Neon.
- History window for instant restore: 6 hours on Free (1 GB cap), up to 7 days on Launch, up to 30 days on Scale (paid plans start at 1 day; raise it in Settings → Instant restore). Use several days once members pay.
- Before every deploy that adds a migration, note the time or take a snapshot (snapshots outlive the history window).
- Restore: Neon → Branches → Restore to the noted time (or restore into a new branch and point `NEON_DATABASE_URL` at it), then redeploy the matching backend. A restore also removes everything written after that time (payments, messages); payments can be re-verified from their hashes with admin Retry.

---

## 12. Rollback

1. **Frontend**: Vercel → Deployments → previous deployment → *Promote to Production* (instant).
2. **Backend**: Render → service → Events/Deploys → previous deploy → *Rollback*. Migration `016` only added a nullable column and one setting, so the previous (ETH-release) build runs on the migrated database. Builds from before the ETH release still run too, **unless** `017` has been applied.
3. **Database**: migrations have no down scripts. Undoing data or schema changes means a Neon restore (section 11).
4. Roll back frontend and backend together when the change touched both.

---

## 13. Single-instance limits

Run **one** backend process on **one** instance (`numInstances: 1`, no `--workers`). Live WebSocket delivery, presence, the per-member socket limit, rate limits and the 30-second session cache live in that process's memory. With two instances, live events split between them, presence counts split, limits double, and a signed-out session could still act on the other instance for up to 30 seconds. During a deploy the old and new process overlap briefly; live events in those seconds are recovered by the app's 30-second sync. Scaling out needs a shared broadcast channel and shared session invalidation, which this release does not include.

---

## 14. Capacity on Render Free, and keep-alive

### How capacity is counted

* **Members, not sockets.** `MAX_ONLINE_USERS` is the number of distinct signed-in members online at once. Each member normally holds three live sockets (`/ws/e2ee`, `/ws/public-chat`, `/ws/member-presence`), and may hold more with several tabs or devices (up to 10 per channel per member, unchanged).
* A member who already has a socket on a channel is always let back in on that channel (reconnect, second tab), even at capacity. A **new** member beyond the limit is refused with close code **4503**; the app waits 20-60 seconds and tries again. Members already online are not disconnected.
* Before sign-in, a raw safety ceiling of `2 × MAX_ONLINE_USERS` sockets per channel stops a flood of unauthenticated sockets.
* Without `MAX_ONLINE_USERS`, the app sizes itself from the instance it detects (cgroup CPU and memory): **600 members per full CPU**, also limited by memory (`(MB − 150) × 1024 / 600`), never below 50. That gives Free (0.1 CPU) 60, Starter (0.5 CPU) 300, Standard (1 CPU, 2 GB) 600. The 600-per-CPU figure comes from the measurement below; re-run the load test after any upgrade before raising the limit.

### Measured inside Render-Free limits (local machine, not Render)

`loadtest_members.py --local --free-limits` runs the real backend in production mode on PostgreSQL 16 inside Linux cgroups set to **0.1 CPU and 512 MB**. These are local numbers: they do not include the network distance to Render or Neon, and they are not Render's own CPU and memory metrics.

| 50 members, 150 sockets, 30 min + 5 min fallback polling | Result |
| --- | --- |
| Sign-in / sockets | 51/51 signed in; 150/150 sockets open at once in 3.8 s; 150 open at the end |
| Unexpected disconnects, 5xx, restarts, OOM | 0 / 0 / 0 / 0 |
| API during normal use (20,540 requests) | p50 19 ms, p95 257 ms, p99 491 ms, max 1.7 s |
| Encrypted DMs (746) | 746 delivered live, stored exactly once, 0 duplicates; delivery p95 166 ms, max 624 ms |
| Members' room (504 posts, 25,190 deliveries) | all delivered; p95 152 ms, max 1.0 s |
| CPU | average 44.5 % of the 0.1 CPU; bursts to 100 % |
| Memory | process RSS max 158 MB; cgroup max 121 MB (limit 512 MB) |
| Database pool (max 10) | 72,969 checkouts; 852 waited (max 2.3 s); 0 time-outs |
| 51st member | refused with 4503 on all three channels; 0 other members affected |
| Network drop (5 members, reset and silent) | all back in under 0.3 s |
| **Fallback polling every 4.5 s (all 50 members at once)** | **fails on Free**: p95 6.7 s, CPU 97 % — see below |

**100 members (300 sockets), 15 min, same limits: fails.** Every member and socket stayed connected and nothing was lost or duplicated (735/735 DMs, 0 5xx), but the 0.1 CPU was 85 % busy on average and responses slowed to API p95 4.2 s, DM delivery p95 4.2 s, members' room p95 2.8 s. Render Free is therefore **not** claimed to support 100 members; keep `MAX_ONLINE_USERS=50` there.

The app only polls every 4.5 s when its live socket is down. If every member lost the socket at once for minutes (for example a proxy outage), the Free instance would be saturated and slow until the sockets return; nothing is lost and it recovers by itself.

### Keep-alive and free-tier hours

| Variable | What it does | Cost |
| --- | --- | --- |
| `KEEP_ALIVE_ENABLED=true`, `KEEP_ALIVE_INTERVAL_SECS=600` | The service calls its own public `/api/ping` every 10 minutes, so Render never sees 15 idle minutes and never spins it down (spin-up takes about a minute and drops nobody, but the first visitor waits). `/api/ping` does not touch the database. | The instance runs 24/7: **720-744 of the workspace's 750 free instance hours a month**. A second Free service in the **same workspace** (for example staging) can push the total over 750, and Render then suspends **all** Free services in that workspace until the next month. Keep staging in a separate workspace, or run staging with `KEEP_ALIVE_ENABLED=false`. |
| `KEEP_ALIVE_ENABLED=false` | The service sleeps after 15 idle minutes and wakes on the next request. | Uses hours only while awake; first request after sleep waits about a minute. |
| `NEON_KEEP_ALIVE_ENABLED=true`, `NEON_KEEP_ALIVE_INTERVAL_SECS=240` | A `SELECT 1` every 4 minutes keeps the Neon compute from scaling to zero (Neon suspends after 5 idle minutes), so the first query after a quiet spell is not delayed. | The compute runs 24/7: about **186 compute-hours a month at 0.25 CU**. **The Neon Free plan includes 100 per project**, and Neon then suspends the compute until next month, which takes the app down. |
| `NEON_KEEP_ALIVE_ENABLED=false` | Neon scales to zero when idle; the first query afterwards waits for the compute to start (typically well under a few seconds); the pool retries and the app does not fall back to SQLite. | Compute-hours only while used. **Required on Neon Free.** |

`render.yaml` sets both to `true`, matching the previous behaviour. That is correct only on a **paid Neon plan**; on Neon Free set `NEON_KEEP_ALIVE_ENABLED=false` in **Render → Environment**. The GitHub keep-alive workflow (if enabled) duplicates `KEEP_ALIVE_ENABLED`; use one or the other.

### Region

`render.yaml` puts the service in `singapore`; the Neon project should be in AWS `ap-southeast-1` (Singapore). Confirm both in the dashboards: **Render → service → Settings → Region** and **Neon → project → Settings → Region**. A different region adds 50-250 ms to every database query.

---

## 15. Staging load test (owner steps)

Run this only against **staging** (its own Render service and its own Neon project), never production. It creates about 51 test accounts and a few thousand test messages in the staging database.

1. Staging backend on Render **Free**, region `singapore`, with `MAX_ONLINE_USERS=50`, `KEEP_ALIVE_ENABLED=false` (or a separate workspace), its own Neon URL, staging `FRONTEND_URL` (for example `https://staging.zyphra.in`) and staging `ADMIN_LOGIN_ID`/`ADMIN_LOGIN_PASSWORD`. Confirm `curl https://<staging-api>/api/health?deep=1` shows `"storage":"postgresql"`.
2. On a computer with Python 3.11+: `cd backend && pip install -r requirements.txt httpx "websockets>=13"`.
3. Run (50 members, 30 minutes, then 5 minutes of fallback polling):

   ```bash
   export LOADTEST_ADMIN_ID='<staging admin id>'
   read -rs LOADTEST_ADMIN_PASSWORD && export LOADTEST_ADMIN_PASSWORD
   python loadtest_members.py \
     --target https://<staging-api>.onrender.com \
     --origin https://staging.zyphra.in \
     --confirm-staging <staging-api>.onrender.com \
     --members 50 --minutes 30 --fallback-minutes 5 \
     --json staging50.json | tee staging50.log
   ```

   The tool refuses to run against `zyphra.in`, when `--confirm-staging` does not repeat the host, or when the target is not on PostgreSQL. It grants the test members one day of free access with the admin grant (no payment).
4. While it runs, keep **Render → staging service → Metrics** open (CPU and Memory, last hour) and **Neon → staging project → Monitoring**. Take screenshots at the end. The tool also samples the server's own CPU time, memory and pool every 15 s through the admin overview.
5. Pass if: 50/50 signed in, 150/150 sockets, 0 unexpected disconnects, 0 duplicates, all DMs delivered, 0 5xx, API p95 < 1 s and delivery p95 < 1 s during normal use, Render average CPU < 80 % of 0.1 CPU, Render memory < 400 MB, no restart in **Render → Events**, the 51st member refused with 4503.
6. Optional stretch: the same command with `--members 100` against a staging service with `MAX_ONLINE_USERS=100` (record the result; do not raise production above 50 on Free unless it passes on Render).
7. Afterwards, delete the staging test data by resetting the staging Neon branch (Neon → Branches → Reset from parent) or deleting the staging project.
