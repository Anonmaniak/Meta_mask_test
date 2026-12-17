# Zyphra production checklist (final release)

Work top to bottom; **(B)** = blocker. Details and exact steps: `backend/DEPLOYMENT.md` (section numbers in brackets). Nothing here is done automatically, and no step has been performed by the release work.

## Before deploying
- [ ] (B) Credentials rotated: Neon password, the 3 Alchemy RPC keys, `ADMIN_LOGIN_ID` / `ADMIN_LOGIN_PASSWORD` [8.1]. New values only in Render / Vercel dashboards.
- [ ] (B) Live hosting confirmed in the dashboards: frontend on Vercel serving `zyphra.in`; API service on Render in Singapore [intro].
- [ ] (B) Render service plan checked in **Settings → Instance Type** (editing `render.yaml` does not change it). On **Free**: `MAX_ONLINE_USERS=50` set in **Environment** (up to 50 members online at once; the 51st waits and retries). On a paid plan: `MAX_ONLINE_USERS` removed or raised after a load test. One instance, no `--workers` [5, 14].
- [ ] (B) Keep-alive decided [14]: `NEON_KEEP_ALIVE_ENABLED=false` if Neon is on the **Free** plan (24/7 keep-alive needs about 186 of its 100 compute-hours a month and would suspend the database mid-month); `KEEP_ALIVE_ENABLED=true` uses 720-744 of the workspace's 750 free Render hours, so no other Free service may run in that workspace.
- [ ] Region: Render service in Singapore and Neon project in `ap-southeast-1`, both confirmed in the dashboards [14].
- [ ] (B) Neon history window checked; restore point noted or snapshot taken [8.2, 11].
- [ ] (B) Read-only checks run in Neon: `schema_migrations` list and the legacy paid-group count [7].
- [ ] `migrations/` holds `001`–`016` and `019` only; `017` and `018` stay in `migrations/deferred/` [7].
- [ ] Production env: `FRONTEND_URL` lists every real site address (no localhost); `APP_DOMAIN=zyphra.in`; `RPC_URL` and `RPC_URL_FALLBACK` set to two Ethereum Mainnet endpoints [4]; **no** `ALLOW_TESTNET_PAYMENTS`, `ALLOW_SQLITE_FALLBACK`, `TESTING`, `ENABLE_API_DOCS`; old `RPC_URL_MAINNET` / `RPC_URL_MAINNET_FALLBACK` / `RPC_URL_SEPOLIA` and USD variables deleted [5].
- [ ] (B) Terms, Privacy and Refund pages (`frontend/src/legal/legalContent.ts`) reviewed and approved by you / a lawyer before launch (all system defaults and `zyphra@atomicmail.io` are populated and the draft banner is removed).

## Staging
- [ ] Separate Neon project; staging Render service from branch `staging` with `ALLOW_TESTNET_PAYMENTS=true` and `RPC_URL` = a Sepolia endpoint; Vercel Preview with the staging API [2, 8.3-8.6].
- [ ] Health deep check healthy on PostgreSQL; migrations `001`-`016` applied [8.5].
- [ ] Browser journey A-O passed [9].
- [ ] Sepolia payment activates membership once; re-submitting the hash adds no time [8.8].
- [ ] (B) Staging load test on Render Free passed: 50 members, 150 sockets, 30 minutes, with Render CPU and memory screenshots [15]. Not yet run.

## Production
- [ ] (B) Merge to `main`; build log shows `016` applied once; health deep check healthy [8.10-8.11].
- [ ] (B) Vercel Production `VITE_BACKEND_URL` = production API (`https://`), redeployed [8.12].
- [ ] (B) `/Admin456`: monthly ETH price, treasury address (checked character by character); Platform Settings shows Payment network = Ethereum Mainnet (read-only) [10].
- [ ] (B) Browser check: sign-in, live DM, group, members' room, policy pages [8.13].
- [ ] (B) One small real Mainnet payment, activated exactly once [10, 8.15].

## Keep in mind
- One backend instance only [13]. Rollback: Vercel *Promote* previous, Render *Rollback* previous; database changes need a Neon restore [12].
- Keep-alive: the built-in `KEEP_ALIVE_ENABLED` already pings the service; the GitHub workflow `.github/workflows/keepalive-render.yml` duplicates it and is not needed (and not needed at all on a paid instance, which does not sleep) [14].
