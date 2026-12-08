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
| Payment network | Sepolia: set `ALLOW_TESTNET_PAYMENTS=true`, then choose Sepolia in `/Admin456` | **Ethereum Mainnet only.** Do not set `ALLOW_TESTNET_PAYMENTS` |
| Treasury | a staging (test) wallet address | the real treasury wallet |
| Admin login | its own `ADMIN_LOGIN_ID` / `ADMIN_LOGIN_PASSWORD` | its own, different values |

**Network lock (enforced in code).** A server running in production mode takes payments on Ethereum Mainnet only: `/Admin456` refuses to select Sepolia, a stored Sepolia choice (including the Sepolia default of a fresh database) is treated as Mainnet, and a Sepolia transaction is rejected. Only a server with `ALLOW_TESTNET_PAYMENTS=true` (staging) may use Sepolia; the start-up log then prints a `[SECURITY][WARN]` line as a reminder. In addition, every RPC endpoint is asked which chain it serves (`eth_chainId`), and an endpoint that serves the wrong network (for example a Sepolia URL pasted into `RPC_URL_MAINNET`) is never used to verify a payment.

---

## 3. Neon PostgreSQL

1. Use a Neon project in `ap-southeast-1` (Singapore), the same region as the Render service.
2. Use the **pooled** connection string (`...-pooler...neon.tech/...?sslmode=require`). The app connects with `sslmode=require` in any case, keeps one pool of 10 connections (20 on large capacity settings; `DB_POOL_MAX` overrides), validates idle connections and uses transaction-scoped locks only, which the pooler supports.
3. Migrations run in the Render build (`python run_migrations.py`), see section 7.
4. **No SQLite in production.** On Render (or with `ENVIRONMENT=production`) the server refuses to start if the database cannot be reached, instead of falling back to a local file. Never set `ALLOW_SQLITE_FALLBACK` there. `/api/health` answers 503 if it ever runs without PostgreSQL in production.

---

## 4. Ethereum RPC

| Variable | Used for |
| --- | --- |
| `RPC_URL_MAINNET` | Mainnet (chain 1) payment checks. An Alchemy/Infura/QuickNode HTTPS URL; it contains an API key, keep it secret. |
| `RPC_URL_MAINNET_FALLBACK` | Second Mainnet endpoint if the first fails (e.g. `https://ethereum-rpc.publicnode.com`). |
| `RPC_URL_SEPOLIA` | Sepolia (chain 11155111) checks, **staging only**. Leave it unset on production. |
| `RPC_URL` | Legacy fallback for either network; only used if it serves the requested chain. Leave unset. |
| `PAYMENT_MAINNET_CONFIRMATIONS` | Blocks a Mainnet payment must be buried under before it counts (default `3`, range 1-12). |

---

## 5. Render backend (`backend/render.yaml`)

`render.yaml` defines: Python service, region `singapore`, **plan `starter`**, `numInstances: 1`, health check `/api/health`, build `pip install -r requirements.txt && python run_migrations.py`, start `uvicorn app:app --host 0.0.0.0 --port 10000 --no-access-log` (one process).

> Editing `plan:` in `render.yaml` does **not** change the plan of a service that already exists. Upgrade an existing service in **Render → service → Settings → Instance Type** (Starter or above). The free plan sleeps after 15 minutes and restarts often, dropping every live connection.

**Environment variables** (Render → service → Environment). Secret values only in the dashboard, never in Git:

| Key | Production value |
| --- | --- |
| `NEON_DATABASE_URL` | production pooled Neon URL (secret) |
| `FRONTEND_URL` | `https://zyphra.in` plus every other real site address, comma-separated (no localhost, no trailing slash) |
| `APP_DOMAIN` | `zyphra.in` (set in `render.yaml`) |
| `RPC_URL_MAINNET`, `RPC_URL_MAINNET_FALLBACK` | Mainnet endpoints (secret) |
| `ADMIN_LOGIN_ID`, `ADMIN_LOGIN_PASSWORD` | from `python generate_admin_credentials.py` (secret) |
| `ADMIN_WALLET_ADDRESSES` | optional: wallets made superadmin at sign-in |
| `KEEP_ALIVE_INTERVAL_SECS`, `NEON_KEEP_ALIVE_INTERVAL_SECS` | set in `render.yaml` (`600` / `240`) |
| optional | `DB_POOL_MIN`, `DB_POOL_MAX`, `AUTH_CACHE_TTL_SEC` (30), `MAX_ONLINE_USERS`, `PAYMENT_MAINNET_CONFIRMATIONS` |

**Never set on production:** `ALLOW_TESTNET_PAYMENTS`, `ALLOW_SQLITE_FALLBACK`, `TESTING`, `ENABLE_API_DOCS`, `RPC_URL_SEPOLIA`.
**Delete if still present** (no longer read): `PLATFORM_ENTRY_FEE_USD`, `PLATFORM_ENTRY_FEE_ETH`, `ETH_USD_PRICE`, `ETH_PRICE_CACHE_SECS`, `ETH_PRICE_STALE_OK_SECS`, `PAYMENT_PRICE_TOLERANCE_PCT`, `BALANCE_REFRESH_SECS`, `EXPECTED_CHAIN_ID`, `AUTHORIZED_PAYMENT_DESTINATION`.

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
4. **Deploy staging backend**: `git checkout -b staging && git push origin staging`; in Render create a web service from this repo (Root `backend`, branch `staging`, same build/start commands, Starter or Free), with staging env vars (section 2) incl. `ALLOW_TESTNET_PAYMENTS=true`, `RPC_URL_SEPOLIA`, staging `FRONTEND_URL`/`APP_DOMAIN`.
5. **Verify staging**: build log shows `[APPLIED] 001...016`, then `curl https://<staging-api>/api/health?deep=1` → `"status":"healthy"`, `"storage":"postgresql"`, `"database":"ok"`. The log shows `[SECURITY][WARN] ALLOW_TESTNET_PAYMENTS is on` (expected on staging only).
6. **Deploy staging frontend**: Vercel → Settings → Environment Variables → `VITE_BACKEND_URL` (Preview, branch `staging`) = staging API; push `staging`; assign `staging.zyphra.in` to the branch (Recommended).
7. **Browser journey on staging**: section 9 steps A-K with a test wallet.
8. **Sepolia payment on staging**: in staging `/Admin456` set the monthly ETH price, a staging treasury, Active network = Sepolia; pay monthly with Sepolia ETH; confirm *Active member*, the Payments page shows it confirmed, and re-submitting the same hash adds no days.
9. **Approve production configuration** (you): price, treasury address, `FRONTEND_URL`, plan upgrade.
10. **Deploy production backend**: merge `staging` into `main` (`git checkout main && git merge --no-ff staging && git push origin main`). Render builds and runs migrations (016 once).
11. **Verify production**: build log `[APPLIED] 016...` (others `[SKIP]`); `/api/health?deep=1` healthy on PostgreSQL; no `[SECURITY][WARN]` lines except ones you expect.
12. **Deploy production frontend**: Vercel Production `VITE_BACKEND_URL` = production API; redeploy.
13. **Verify production in a browser**: wallet sign-in, live updates (a DM arrives without reload), groups, members' room, `/terms`, `/privacy`, `/refunds` open.
14. **One small real Mainnet payment** (section 10).
15. **Confirm it activated exactly once**: Payments page shows one confirmed payment; `/Admin456` → Payments shows one record; re-submitting the hash says already verified and adds no time.

---

## 9. Browser journey checklist (staging, then production)

A. New wallet connects; B. signs in (one MetaMask signature); C. device set up (Settings → Account and devices lists it); D. pays the monthly price; E. becomes *Active member*; F. private messages both ways; G. a second browser of the same member receives them; H. create a group, invite, join, send; I. reactions, edits and poll votes in the group; J. members' room post appears for another member; K. yearly purchase or renewal extends the end date; L. sign out; M. sign out another device in Settings: that browser is signed out at once and needs a new wallet signature; N. `/Admin456`: set the price, look up a member, grant/revoke free access; O. a page on another website cannot open the live sockets (optional: browser console on another site, `new WebSocket('wss://<api>/ws/e2ee')` fails).

---

## 10. Treasury check and the first real payment

1. In `/Admin456` → Platform Settings, read the **Treasury Destination Address** character by character against the wallet you control (open that wallet and compare all 42 characters, not just the start and end). Confirm **Active network = Ethereum Mainnet**.
2. Send yourself a tiny test amount to that address from another wallet and see it arrive in the treasury wallet.
3. Temporarily set a small monthly price (for example `0.001`), save, wait for the "payments updating" pause to end (5 minutes).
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
