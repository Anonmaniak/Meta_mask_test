# Zyphra capacity: what to expect, and what to do when you upgrade

## The short answer

| Render plan | CPU / memory | Online members the server allows | Notes |
|---|---|---|---|
| **Free** | 0.1 CPU, 512 MB | **50** (`MAX_ONLINE_USERS=50` in `render.yaml`); 60 if the variable is removed | Measured: 50 members pass inside Free-like limits (local test, below). Sleeps after 15 idle minutes unless the keep-alive is on |
| Starter ($7) | 0.5 CPU, 512 MB | about 300 (automatic) | CPU is the limit. Extrapolated, not measured |
| Standard ($25) | 1 CPU, 2 GB | about 600 (automatic) | Extrapolated, not measured |
| Pro and above | 2+ CPU, 4+ GB | still about 600 | One Python process uses one core; see "Beyond one core" |

"Online member" means a signed-in person with the app open. Each one normally holds three live connections (`/ws/e2ee`, `/ws/public-chat`, `/ws/member-presence`); extra tabs and devices of a member already online do not count again. 50 members is therefore about 150 connections.

The automatic figures come from **600 members per full CPU core**, measured with realistic use (connections, a 30-second safety poll, encrypted DMs and members'-room posts): 50 members used on average 44.5 % of a 0.1 CPU share. An earlier version of this file said Free 200, Starter 600 and Standard 2,000; those figures counted connecting and broadcasting only, not the polling and message traffic each member also generates, and are withdrawn.

**When you upgrade the plan:** remove `MAX_ONLINE_USERS` in **Render → service → Environment** (editing `render.yaml` does not change an existing service), let the server size itself, then run the staging load test (`backend/DEPLOYMENT.md` section 15) on the new plan before relying on a higher number. If the test passes comfortably, you may set `MAX_ONLINE_USERS` higher.

## After every plan change: one check (30 seconds)

Open `https://<your-backend>/api/health` and read the `realtime` block:

```
"max_online_users": 600,
"capacity_source": "detected from container limits (limited by CPU)",
"detected_cpu_cores": 1.0,
"detected_memory_mb": 2048
```

On Free with the variable set it shows `"max_online_users": 50` and `"capacity_source": "MAX_ONLINE_USERS environment variable"`. If `capacity_source` says **"limits not detected"**, Render did not expose its limits; the server uses a safe limit of 300 until you set `MAX_ONLINE_USERS`.

## Measured inside Render-Free limits (Dec 2026, local machine)

`backend/loadtest_members.py --local --free-limits` runs the backend in production mode on PostgreSQL 16 inside Linux cgroups limited to 0.1 CPU and 512 MB, with N members each holding all three sockets. Local numbers: no network distance to Neon, and not Render's own metrics.

| | 50 members (150 sockets), 30 min | 100 members (300 sockets), 15 min |
|---|---|---|
| Sign-in / sockets | 51/51 / 150/150 at once in 3.8 s | 101/101 / 300/300 at once in 9.7 s |
| Unexpected disconnects / 5xx / restart / OOM | 0 / 0 / no / no | 0 / 0 / no / no |
| API p95 (normal use) | 257 ms (p99 491 ms) | **4.2 s** (p99 7.6 s, max 21 s) |
| DM delivery p95 / lost / duplicates | 166 ms / 0 / 0 | **4.2 s** / 0 / 0 |
| Members' room delivery p95 | 152 ms | **2.8 s** |
| CPU (average of the 0.1 CPU share) | 44.5 % | **85.3 %** (throttled at peaks) |
| Memory (process RSS max) | 158 MB | 186 MB |
| Pool waits / time-outs | 852 of 72,969 (max 2.3 s) / 0 | 1,940 of 61,574 (max 2.1 s) / 0 |
| Result | **passes** | **fails** (too slow, CPU too high); nothing lost |

**Worst case: fallback polling.** If every member's live socket were down at once, each app polls every 4.5 s. With 50 members on 0.1 CPU that gave API p95 6.7 s and 97 % CPU: slow but nothing lost, and it recovers when the sockets return.

**Fix made during this test:** psycopg2's pool closed every returned database connection once three were idle, so under load the server spent most of its 0.1 CPU opening new TLS connections. It now keeps up to `DB_POOL_MAX` idle connections. API p95 at 50 members fell from 12 s to 0.26 s.

## What happens when the server is full

New people still sign in and can read and send messages. Live updates pause for them: the app retries every 20 to 60 seconds, and Open Chat refreshes itself every 10 seconds meanwhile. Nobody is dropped, and the server is protected from running out of memory.

## Earlier measurement: connecting and broadcasting only (one full CPU core, Nov 2026)

Each simulated user held all three live connections but made no API calls and sent no DMs, so this shows the cost of connecting and broadcasting only, not a whole member. "Expected" figures are extrapolated from the measured 300 and 600 runs, not measured.

| Online users | Time to connect everyone, before | after | Server CPU used, before | after |
|---|---|---|---|---|
| 300 | 14 s | 4.6 s | 7.2 s | 1.6 s |
| 600 | 51 s | 8.7 s | 26 s | 3.1 s |
| 1,000 | not run (about 150 s expected) | 14 s | about 75 s expected | 5.3 s |
| 2,000 | not run (over 10 minutes expected) | 29 s | about 300 s expected | 11 s |

At 2,000 users every message reached all 2,000 people: median wait 99 ms, last person 226 ms on average, using 11% of one core at one message per second. Memory was about 1 GB (about 430 KB per user).

Before the fix, the cost of connecting grew with the square of the crowd, so the server would have stalled at roughly 1,000 to 2,000 users. It now grows in a straight line.

## Two things that decide real-world speed

1. **Where your database is.** Your Neon database is in `ap-southeast-1` (Singapore), and `render.yaml` now puts the Render service in `singapore` too. Check in the Render dashboard that the live service really runs in Singapore (a region set when a service was created is not changed by editing `render.yaml`). If it ran in another region, every database call would cross an ocean (well over 100 ms each, not measured here); saving one message takes about 6 database calls, so message saving would crawl. Keep the Render service and Neon in the **same region**. This matters as much as the plan itself.
2. **Message-saving speed** is about: (database connections) divided by (6 calls x round-trip time). Same-region (about 5 ms): hundreds of messages per second. 150 ms away: only about 10 to 20 per second in total.

## Beyond one core

Paying for a bigger plan will not raise the limit much past what one core serves (about 600 members by the measurement above, to be confirmed on the plan itself). The live part of the app runs in one Python process, which uses one CPU core however large the plan is, and it keeps its connections in that process's memory, so you cannot simply run two copies. Going to 10,000 online users needs a code change (several servers sharing a message bus such as Redis). That is a separate project, and I'd suggest starting it only once you pass about 1,500 online users.

## Settings you can change without touching code (Render, Environment)

| Setting | Default | Meaning |
|---|---|---|
| `MAX_ONLINE_USERS` | `50` on Free (`render.yaml`), else automatic | Fixed limit on distinct online members. Remove or raise it after upgrading. `0` turns the limit off (not recommended) |
| `DB_POOL_MAX` | 10, or 20 on big plans | Database connections kept ready (Neon allows about 100) |
| `CAP_USERS_PER_CPU` | 600 | Members one full CPU core serves (measured); lower it if the server feels slow |

## Measured: 100 members polling vs smart polling (Nov 2026)

Previously, every signed-in member's app polled the server about 4 times every 4.5 seconds (private chats, groups, welcome messages, account), about 1 request per second per member, on top of the live connections. **Now (`e2eeRealtime.ts` + `Chat.tsx` + `App.tsx`)**, while `/ws/e2ee` is live and authenticated (`isE2EERealtimeLive()`), the app only runs a `30 s` safety-net poll (dropping to `4.5 s` only when the live socket is down), pauses both chat and `/api/health` polling in hidden browser tabs, and catches up on tab return or WebSocket reconnect. In addition, `GET /api/health` calls `eth_rpc.peek_rpc_health_status()` and never triggers live Ethereum RPC probes. `backend/loadtest_polling.py` simulates the worst-case 4.5 s fallback polling against a real running server (it only ever uses a temporary in-memory database, never your real one):

| Members | Requests per second | Response time: median / 95th / 99th | Server CPU | Memory |
|---|---|---|---|---|
| 100 | 72 to 77 | 4 ms / 11 to 14 ms / 21 to 28 ms | 8 to 9% of one core | 110 MB |
| 300 | 228 | 8 ms / 35 ms / 83 ms | 22% of one core | 113 MB |

No request failed. The test machine had one core shared with the test client, and the database was local, so this is the Python app's own cost only: about 1 ms of CPU per request. Run it again after any big change: `cd backend && python loadtest_polling.py`.

**What this does not include, and what decides real speed:**
1. **Distance to the database.** Each request makes a few database calls. Assuming 3 calls per request and 10 database connections, the server can handle about 10 / (3 x round-trip time) requests per second: about 660 per second at 5 ms (same region), but only about 22 per second at 150 ms (for example Oregon to Singapore). 100 members need about 75 per second, so across the ocean requests would queue for seconds. This is an estimate from that assumption, not a measurement. Keep Render and Neon in the same region.
2. **Render plan CPU.** 100 members use about 8 to 9% of a full core on the test machine. The Free plan gives 0.1 of a CPU, so it would be at its limit, and it also sleeps after 15 minutes without traffic (the first person waits for it to wake up). Starter ($7, 0.5 CPU) or higher is the safe choice for 100 members.
3. **One log line per request.** The server prints a line for every request; at 75 requests per second that is about 6.5 million lines a day. Check your Render log limits.