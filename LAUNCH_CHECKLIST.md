# Zyphra production checklist (final release)

Work top to bottom; **(B)** = blocker. Details and exact steps: `backend/DEPLOYMENT.md` (section numbers in brackets). Nothing here is done automatically, and no step has been performed by the release work.

## Before deploying
- [ ] (B) Credentials rotated: Neon password, the 3 Alchemy RPC keys, `ADMIN_LOGIN_ID` / `ADMIN_LOGIN_PASSWORD` [8.1]. New values only in Render / Vercel dashboards.
- [ ] (B) Live hosting confirmed in the dashboards: frontend on Vercel serving `zyphra.in`; API service on Render in Singapore [intro].
- [ ] (B) Render service on a paid instance (Starter or above), one instance, no `--workers` [5].
- [ ] (B) Neon history window checked; restore point noted or snapshot taken [8.2, 11].
- [ ] (B) Read-only checks run in Neon: `schema_migrations` list and the legacy paid-group count [7].
- [ ] `migrations/` holds `001`-`016` only; `017` and `018` stay in `migrations/deferred/` [7].
- [ ] Production env: `FRONTEND_URL` lists every real site address (no localhost); `APP_DOMAIN=zyphra.in`; Mainnet RPC set; **no** `ALLOW_TESTNET_PAYMENTS`, `ALLOW_SQLITE_FALLBACK`, `TESTING`, `ENABLE_API_DOCS`, `RPC_URL_SEPOLIA`; old USD variables deleted [5].
- [ ] (B) Draft Terms, Privacy and Refund pages completed and approved by you / a lawyer; every `[OWNER TO CONFIRM: ...]` filled in, and the "Draft for review" notice removed (`frontend/src/legal/legalContent.ts`).

## Staging
- [ ] Separate Neon project; staging Render service from branch `staging` with `ALLOW_TESTNET_PAYMENTS=true`; Vercel Preview with the staging API [2, 8.3-8.6].
- [ ] Health deep check healthy on PostgreSQL; migrations `001`-`016` applied [8.5].
- [ ] Browser journey A-O passed [9].
- [ ] Sepolia payment activates membership once; re-submitting the hash adds no time [8.8].

## Production
- [ ] (B) Merge to `main`; build log shows `016` applied once; health deep check healthy [8.10-8.11].
- [ ] (B) Vercel Production `VITE_BACKEND_URL` = production API (`https://`), redeployed [8.12].
- [ ] (B) `/Admin456`: monthly ETH price, treasury address (checked character by character), Active network = Ethereum Mainnet [10].
- [ ] (B) Browser check: sign-in, live DM, group, members' room, policy pages [8.13].
- [ ] (B) One small real Mainnet payment, activated exactly once [10, 8.15].

## Keep in mind
- One backend instance only [13]. Rollback: Vercel *Promote* previous, Render *Rollback* previous; database changes need a Neon restore [12].
- Optional keep-alive: GitHub secret `RENDER_BACKEND_HEALTH_URL` for `.github/workflows/keepalive-render.yml` (not needed on a paid instance, which does not sleep).
