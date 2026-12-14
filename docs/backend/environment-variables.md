# Backend Environment Variables Reference

Location: `backend/.env` (template at `backend/.env.example`; loaded explicitly by `backend/app.py` with `load_dotenv(..., override=True)` outside test runs)

This document details all environment variables used by the **Zyphra.in** Chat Platform backend.

---

## 1. Environment Variables Catalog

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `NEON_DATABASE_URL` | **Yes (Prod)** | `:memory:` SQLite in tests | Neon PostgreSQL TLS connection URI (`postgresql://user:pass@host/neondb?sslmode=require`; also accepts `DATABASE_URL` / `POSTGRES_URL` aliases). |
| `FRONTEND_URL` | **Yes (Prod)** | `https://zyphra.in` | Comma-separated site origins. In production this is the **only** allowlist for CORS and for WebSocket handshakes (exact scheme + host + port, `origin_policy.py`); localhost is refused there. In development, `localhost` / `127.0.0.1` / `[::1]` on any port are also allowed. The first entry is the SIWE `APP_URI`. |
| `RENDER` / `ENVIRONMENT` | Auto / Optional | - | Production mode when `RENDER` is `1`/`true`/`yes` (Render sets it) or `ENVIRONMENT=production`: origin lock, Mainnet-only payments unless `RPC_URL` serves Sepolia and `ALLOW_TESTNET_PAYMENTS=true` is set, no SQLite fallback. |
| `ALLOW_TESTNET_PAYMENTS` | **Staging only** | unset | Permits a production-mode server to take **Sepolia only** payments, and only when `RPC_URL` really serves Sepolia (`eth_chainId`). With a Mainnet `RPC_URL` the flag is ignored and the server is Mainnet-only. Set only on a staging server with its own database; never on production. Local development follows `RPC_URL`. |
| `APP_DOMAIN` | No | `zyphra.in` | Expected domain validated in EIP-4361 Sign-In with Ethereum challenges (`localhost` / `127.0.0.1` also accepted in dev). |
| `PORT` | No | `10000` | Port for Uvicorn ASGI HTTP & WebSocket server. |
| `RPC_URL` | **Yes** | None | Primary read-only JSON-RPC endpoint for this server's payment network: an Ethereum **Mainnet** URL on production (`chain_id = 1`), a **Sepolia** URL on staging and local development (`chain_id = 11155111`). Probed with `eth_chainId` at start-up to determine `expected_chain_id()` (failing closed to Mainnet if unreachable); an endpoint serving the wrong chain is not used. Secret (contains the provider API key). |
| `RPC_URL_FALLBACK` | Recommended on production | None | Second Ethereum **Mainnet** endpoint (e.g. `https://ethereum-rpc.publicnode.com`), used automatically when the Mainnet `RPC_URL` is unreachable or unhealthy; also checked with `eth_chainId` before use. Never used on a Sepolia server. |
| _(removed)_ `RPC_URL_MAINNET`, `RPC_URL_MAINNET_FALLBACK`, `RPC_URL_SEPOLIA`, `EXPECTED_CHAIN_ID`, `AUTHORIZED_PAYMENT_DESTINATION`, `PLATFORM_ENTRY_FEE_USD`, `PLATFORM_ENTRY_FEE_ETH`, `ETH_USD_PRICE`, `ETH_PRICE_CACHE_SECS`, `ETH_PRICE_STALE_OK_SECS`, `PAYMENT_PRICE_TOLERANCE_PCT`, `BALANCE_REFRESH_SECS` | - | - | No longer read (the start-up log warns while they are set). The payment network comes from the environment (above); the treasury wallet and the monthly membership price in ETH are set in `/Admin456` (Platform Settings). Delete these from Render and `backend/.env` if present. |
| `DB_POOL_MIN` / `DB_POOL_MAX` | Optional | `3` / `10` (`20` when the capacity limit is 1,000+ or off) | Minimum and maximum PostgreSQL connections maintained in `chat_db` `ThreadedConnectionPool`. Up to `DB_POOL_MAX` idle connections are kept open and reused (re-checked before use). When all are busy a request waits up to `DB_POOL_WAIT_SECS` (default 15 s) for one. |
| `MAX_ONLINE_USERS` | Optional | Automatic; `50` in `render.yaml` (Render Free) | Distinct signed-in **members** online at once (each may hold several sockets). A new member beyond it gets WebSocket close 4503 and retries; members already online and their extra tabs are unaffected. `0` = no limit. Remove or raise after upgrading the plan. |
| `CAP_USERS_PER_CPU` | Optional | `600` | Members per full CPU core used by the automatic limit (measured). |
| `DB_POOL_VALIDATE_AFTER_SECS` | Optional | `25` | Idle duration (seconds) after which a pooled PostgreSQL connection is validated with `SELECT 1`. |
| `DB_CONNECT_RETRIES` | Optional | `4` | Retry attempts when establishing initial Neon PostgreSQL connections. |
| `AUTH_CACHE_TTL_SEC` | Optional | `30` | In-memory TTL (seconds) for session/user/settings/group/policy lookups (`0` disables; invalidated immediately on writes). |
| `RENDER_EXTERNAL_URL` | Optional | `""` | Base URL (injected automatically on Render) for periodic self `/api/ping` keep-alive pings on Render. |
| `KEEP_ALIVE_INTERVAL_SECS` | Optional | `600` | Interval in seconds between Render self-pings (default `600` = 10 minutes; minimum `60`). |
| `KEEP_ALIVE_ENABLED` | Optional | Auto on `RENDER`; `true` in `render.yaml` | `true`/`1` or `false`/`0`. Self-ping of `/api/ping` (no database call) so Render Free never spins the service down. Costs 720-744 of the workspace's 750 free Render instance hours a month. Also the fallback for `NEON_KEEP_ALIVE_ENABLED` when that is unset. See `backend/DEPLOYMENT.md` section 14. |
| `NEON_KEEP_ALIVE_INTERVAL_SECS` | Optional | `240` | Interval in seconds between Neon PostgreSQL `SELECT 1` keep-alive pings (default `240` = 4 minutes, safely under Neon's 5-minute auto-suspend timeout; minimum `30`). |
| `NEON_KEEP_ALIVE_ENABLED` | Optional | Auto on `RENDER`; `true` in `render.yaml` | `true`/`1` or `false`/`0`. Keeps the Neon compute from scaling to zero. Costs about 186 Neon compute-hours a month at 0.25 CU; **set `false` on the Neon Free plan** (100 per project). See `backend/DEPLOYMENT.md` section 14. |
| `PAYMENT_MAINNET_CONFIRMATIONS` | Optional | `3` | Minimum block confirmations required for Ethereum Mainnet (`chain_id=1`) payments before verification passes (Sepolia requires `1`). |
| `PAYMENT_UPDATE_LOCK_MINUTES` | Optional | `1` | Minutes new payments pause after changing membership price, treasury destination, or network. |
| `PAYMENT_PREVIOUS_SETTINGS_GRACE_MINUTES` | Optional | `30` | Minutes in-flight payments under previous price/address/Mainnet settings remain accepted after an admin settings change. |
| `CHAT_KEY_CHALLENGE_TTL_SECONDS` | Optional | `300` | Challenge expiration window (seconds) for legacy public-room key challenges. |
| `ADMIN_WALLET_ADDRESSES` | Optional | `""` | Comma-separated `0x...` wallet addresses automatically granted `superadmin` RBAC on SIWE login. |
| `ADMIN_TOKEN` | Optional | `""` | Break-glass administrative secret (`X-Admin-Token`); ignored unless at least 24 characters. |
| `ADMIN_LOGIN_ID` | Optional | `""` | Login ID for the `/Admin456` Admin Console page. Login fails closed (`503`) if this or `ADMIN_LOGIN_PASSWORD` is unset. |
| `ADMIN_LOGIN_PASSWORD` | Optional | `""` | Password for the `/Admin456` Admin Console page. Keep strictly in `backend/.env` / server secrets (never in `frontend/.env`). |

---

## 2. Sample `backend/.env.example`

```ini
# ============================================================================
# Zyphra.in — Ethereum Wallet-Linked Chat Platform (Backend Configuration)
# ============================================================================

# Neon PostgreSQL Connection String (falls back to in-memory SQLite in dev/tests)
NEON_DATABASE_URL=postgresql://user:password@your-neon-host/neondb?sslmode=require

# Ethereum RPC (server-side payment verification only). Exactly two settings.
# RPC_URL: primary endpoint for this server's network (production: Mainnet URL; staging/dev: Sepolia URL)
RPC_URL=https://eth-sepolia.g.alchemy.com/v2/YOUR_API_KEY
# RPC_URL_FALLBACK: second Ethereum MAINNET URL; used only on production (never for Sepolia)
RPC_URL_FALLBACK=https://ethereum-rpc.publicnode.com
# Staging servers only: ALLOW_TESTNET_PAYMENTS=true

# Application Domain & Allowed Frontend Origins (comma-separated)
APP_DOMAIN=zyphra.in
FRONTEND_URL=http://localhost:5173

# Comma-separated Ethereum addresses automatically granted superadmin on SIWE login
ADMIN_WALLET_ADDRESSES=0x0000000000000000000000000000000000000000

# Optional emergency administrative API token for CLI/ops (ignored unless >= 24 characters)
ADMIN_TOKEN=replace_with_high_entropy_random_secret_min_24_chars

# Admin Console login for the /Admin456 page (server-side only; leave unset to disable the login)
ADMIN_LOGIN_ID=replace_with_admin_login_id
ADMIN_LOGIN_PASSWORD=replace_with_strong_admin_password


# Server Port
PORT=10000
```

---

## 3. Operational Security Notes

1. **No Chat/Escrow Private Keys Required**: Never place user or custodial wallet private keys in `backend/.env`. Payment checks are strictly read-only JSON-RPC calls.
2. **Database TLS**: Always include `?sslmode=require` on `NEON_DATABASE_URL` in staging and production.
3. **Explicit CORS Origins**: Enumerate exact origins in `FRONTEND_URL` rather than `*` so authenticated `HttpOnly` session cookies (`zyphra_session`) remain strictly scoped.
4. **Server-Only `/Admin456` Credentials**: Keep `ADMIN_LOGIN_ID` and `ADMIN_LOGIN_PASSWORD` exclusively in `backend/.env` or hosting secret managers—never in `frontend/.env` (`VITE_*` variables are exposed to browsers)—and rotate any local development password to a strong secret before deploying.
