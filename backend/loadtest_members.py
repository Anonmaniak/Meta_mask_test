#!/usr/bin/env python3
"""
Capacity test: N signed-in members, each holding the app's three live sockets (/ws/e2ee,
/ws/public-chat, /ws/member-presence), with normal API traffic, encrypted-DM and members'-room events,
a network interruption, a clean disconnect, and the (cap+1)th member being refused.

    # A. Local, inside Render-Free-like limits (0.1 CPU, 512 MB via Linux cgroups), throw-away PostgreSQL DB
    ZYPHRA_TEST_POSTGRES_URL=postgresql://postgres@localhost:5432/postgres \\
        python loadtest_members.py --local --members 50 --cap 50 --minutes 30 --free-limits

    # B. A STAGING deployment (never production): its own Neon database, staging admin login
    LOADTEST_ADMIN_ID=... LOADTEST_ADMIN_PASSWORD=... python loadtest_members.py \\
        --target https://<staging-api>.onrender.com --origin https://<staging-site> \\
        --confirm-staging <staging-api>.onrender.com --members 50 --cap 50 --minutes 30

Membership for the test members: the admin "free access" grant (1 day), the same feature /Admin456
offers. No payment and no payment bypass are involved. Message contents are random test bytes
(the server stores encrypted text it cannot read, so it handles them exactly like real messages).

Safety:
  * --target refuses to run unless --confirm-staging repeats the target's host name exactly, the
    target reports PostgreSQL, and the admin login works. Never point it at production: it creates
    test accounts and messages.
  * --local copies the backend to a temporary folder without any .env file, creates a temporary
    PostgreSQL database on the LOCAL server in ZYPHRA_TEST_POSTGRES_URL, and drops it afterwards.

Output: a readable summary and a JSON file (--json) with every measurement.
"""
import argparse
import asyncio
import base64
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))

import httpx  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_account.messages import encode_defunct  # noqa: E402
from websockets.asyncio.client import connect as ws_connect  # noqa: E402
from websockets.exceptions import ConnectionClosed, InvalidStatus  # noqa: E402

OLM_PROTOCOL_ID = "OLM_V2_DOUBLE_RATCHET"
MLS_CIPHERSUITE_ID = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"
CHANNELS = ("e2ee", "public", "presence")
WS_PATH = {"e2ee": "/ws/e2ee", "public": "/ws/public-chat", "presence": "/ws/member-presence"}
WELCOME = {"e2ee": "authenticated", "public": "public_connected", "presence": "member_presence_ack"}
PING_SECS = {"e2ee": 25.0, "public": 20.0, "presence": 20.0}  # as the app does

# The live site (see DEPLOYMENT.md section 1). The tool refuses to run with these as origin or target.
PRODUCTION_SITE_HOSTS = {"zyphra.in", "www.zyphra.in", "api.zyphra.in"}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _now() -> float:
    return time.monotonic()


def pct(values: List[float], p: float) -> Optional[float]:
    if not values:
        return None
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round(p / 100.0 * (len(s) - 1)))))
    return s[k]


def device_bundle(user_id: str, device_id: str) -> Dict[str, Any]:
    """A real signed device bundle (Ed25519 + X25519 keys), as the app registers it."""
    def raw_pub(k):
        return _b64(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    ed = Ed25519PrivateKey.generate()
    ed_pub, curve_pub, fb_pub = raw_pub(ed), raw_pub(X25519PrivateKey.generate()), raw_pub(X25519PrivateKey.generate())
    canonical = f"zyphra-e2ee-device-v1|{user_id}|{device_id}|{ed_pub}|{curve_pub}|fb_01|{fb_pub}"
    kp = secrets.token_bytes(96)
    ref = hashlib.sha256(kp).hexdigest()
    return {
        "device_id": device_id, "device_label": f"Load {device_id[-6:]}",
        "ed25519_identity_key": ed_pub, "curve25519_identity_key": curve_pub,
        "fallback_key_id": "fb_01", "fallback_public_key": fb_pub,
        "bundle_signature": _b64(ed.sign(canonical.encode())),
        "one_time_keys": {f"otk_{i:02d}": raw_pub(X25519PrivateKey.generate()) for i in range(2)},
        "mls_key_packages": [{"package_id": f"mkp_{ref[:20]}", "ciphersuite": MLS_CIPHERSUITE_ID,
                              "key_package_b64": _b64(kp), "key_package_ref": ref}],
    }


# =================================================================================================
# Measurements
# =================================================================================================
class Stats:
    def __init__(self):
        self.api: Dict[str, List[float]] = {}
        self.api_status: Dict[str, int] = {}
        self.errors: List[str] = []
        self.dm_sent: Dict[str, Dict[str, Any]] = {}       # message_id -> {"at", "to", "from"}
        self.dm_latency: List[float] = []
        self.dm_dupe_events = 0
        self.dm_stored_counts: Dict[str, int] = {}
        self.room_sent: Dict[str, Dict[str, Any]] = {}     # client tag -> {"at", "expect"}
        self.room_latency: List[float] = []
        self.room_seen: Dict[str, set] = {}
        self.ws_rtt: List[float] = []
        self.unexpected_closes: List[str] = []
        self.refusals: Dict[str, int] = {}
        self.server_samples: List[Dict[str, Any]] = []
        self.phases: Dict[str, Any] = {}
        self.marks: Dict[str, Dict[str, int]] = {}
        self.keepalive_retries = 0

    def mark(self, name: str):
        self.marks[name] = {k: len(v) for k, v in self.api.items()}

    def between(self, start: str, end: str, groups) -> List[float]:
        a, b = self.marks.get(start, {}), self.marks.get(end)
        out: List[float] = []
        for k, v in self.api.items():
            if k in groups:
                out += v[a.get(k, 0):(b.get(k, len(v)) if b is not None else len(v))]
        return out

    def api_record(self, group: str, status: int, secs: float):
        self.api.setdefault(group, []).append(secs)
        key = f"{status // 100}xx" if status else "network_error"
        self.api_status[key] = self.api_status.get(key, 0) + 1
        if status >= 500 or status == 0:
            self.errors.append(f"{group} -> {status}")


class Member:
    def __init__(self, idx: int):
        self.idx = idx
        self.acct = Account.create()
        self.user_id = ""
        self.token = ""
        self.device_id = ""
        self.sockets: Dict[str, Any] = {}
        self.readers: Dict[str, asyncio.Task] = {}
        self.pingers: Dict[str, asyncio.Task] = {}
        self.expect_close: Dict[str, bool] = {}

    @property
    def h(self):
        return {"Authorization": f"Bearer {self.token}"}


class LoadTest:
    def __init__(self, base: str, origin: str, admin_id: str, admin_pw: str, args, server_probe=None):
        self.base = base.rstrip("/")
        self.ws_base = "ws" + self.base[4:] if self.base.startswith("http") else self.base
        self.origin = origin
        self.admin_id, self.admin_pw = admin_id, admin_pw
        self.args = args
        self.stats = Stats()
        self.admin_token = ""
        self.server_probe = server_probe  # callable -> dict (local cgroup readings) or None
        self.client: Optional[httpx.AsyncClient] = None
        self.stop = asyncio.Event()

    # ----------------------------------------------------------------- HTTP
    async def call(self, group: str, method: str, path: str, member: Optional[Member] = None, **kw) -> httpx.Response:
        headers = dict(kw.pop("headers", {}) or {})
        headers.setdefault("Origin", self.origin)
        if member is not None:
            headers.update(member.h)
        t0 = _now()
        try:
            r = await self.client.request(method, path, headers=headers, **kw)
        except (httpx.ReadError, httpx.RemoteProtocolError) as exc:
            # A kept-alive connection the server had just closed: browsers silently retry an idempotent
            # request once on a new connection, so do the same (counted separately).
            if method != "GET":
                self.stats.api_record(group, 0, _now() - t0)
                self.stats.errors.append(f"{group}: {type(exc).__name__}")
                raise
            self.stats.keepalive_retries += 1
            r = await self.client.request(method, path, headers=headers, **kw)
        except Exception as exc:
            self.stats.api_record(group, 0, _now() - t0)
            self.stats.errors.append(f"{group}: {type(exc).__name__}")
            raise
        self.stats.api_record(group, r.status_code, _now() - t0)
        return r

    async def admin_login(self):
        r = await self.call("admin", "POST", "/api/platform/admin/login",
                            json={"login_id": self.admin_id, "password": self.admin_pw})
        if r.status_code != 200:
            raise SystemExit(f"Admin login failed ({r.status_code}). Check the staging admin credentials.")
        self.admin_token = r.json()["token"]

    async def server_sample(self, label: str = ""):
        r = await self.call("admin", "GET", "/api/platform/admin/overview", headers={"X-Admin-Token": self.admin_token})
        s = {"t": time.time(), "label": label}
        if r.status_code == 200:
            s.update(r.json().get("server") or {})
            s["online"] = r.json().get("online")
        if self.server_probe:
            s["host"] = self.server_probe()
        self.stats.server_samples.append(s)
        return s

    # ----------------------------------------------------------------- setup
    async def sign_in(self, m: Member):
        r = await self.call("auth", "POST", "/api/e2ee/auth/challenge", json={"wallet_address": m.acct.address})
        r.raise_for_status()
        ch = r.json()
        sig = m.acct.sign_message(encode_defunct(text=ch["message"])).signature.hex()
        if not sig.startswith("0x"):
            sig = "0x" + sig
        r = await self.call("auth", "POST", "/api/e2ee/auth/verify",
                            json={"challenge_id": ch["challenge_id"], "wallet_address": m.acct.address, "signature": sig})
        r.raise_for_status()
        v = r.json()
        m.token, m.user_id = v["session_token"], v["user"]["user_id"]
        m.device_id = f"dev_lt_{m.idx:03d}_{secrets.token_hex(4)}"
        r = await self.call("device", "POST", "/api/e2ee/devices/register", m, json=device_bundle(m.user_id, m.device_id))
        r.raise_for_status()
        r = await self.call("admin", "POST", "/api/platform/admin/access-grants", headers={"X-Admin-Token": self.admin_token},
                            json={"user_id": m.user_id, "scope_type": "platform", "days": 1, "note": "load test (staging)"})
        r.raise_for_status()

    # ----------------------------------------------------------------- sockets
    async def open_socket(self, m: Member, ch: str) -> str:
        """Opens one socket like the app: Origin header, auth frame, wait for the welcome frame.
        Returns "ok" or the refusal ("4503", "http403", ...)."""
        try:
            ws = await ws_connect(self.ws_base + WS_PATH[ch], origin=self.origin, open_timeout=20,
                                  ping_interval=None, max_size=2**22)
        except InvalidStatus as exc:
            return f"http{exc.response.status_code}"
        except Exception as exc:
            return f"connect_error:{type(exc).__name__}"
        auth = {"e2ee": {"type": "auth", "token": m.token}, "public": {"type": "auth", "token": m.token},
                "presence": {"type": "member_online", "token": m.token}}[ch]
        try:
            await ws.send(json.dumps(auth))
            while True:
                frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=20))
                if frame.get("type") == WELCOME[ch]:
                    break
        except ConnectionClosed as exc:
            code = exc.rcvd.code if exc.rcvd else None
            return str(code)
        except asyncio.TimeoutError:
            await ws.close()
            return "welcome_timeout"
        m.sockets[ch] = ws
        m.expect_close[ch] = False
        m.readers[ch] = asyncio.ensure_future(self.reader(m, ch, ws))
        m.pingers[ch] = asyncio.ensure_future(self.pinger(m, ch, ws))
        return "ok"

    async def open_all(self, m: Member) -> Dict[str, str]:
        res = await asyncio.gather(*(self.open_socket(m, ch) for ch in CHANNELS))
        return dict(zip(CHANNELS, res))

    async def pinger(self, m: Member, ch: str, ws):
        try:
            while True:
                await asyncio.sleep(PING_SECS[ch] * random.uniform(0.9, 1.1))
                ws._lt_ping_at = _now()
                await ws.send(json.dumps({"type": "ping"}))
        except (ConnectionClosed, asyncio.CancelledError):
            pass

    async def reader(self, m: Member, ch: str, ws):
        try:
            async for raw in ws:
                at = _now()
                try:
                    ev = json.loads(raw)
                except ValueError:
                    continue
                t = ev.get("type")
                if t == "pong" and getattr(ws, "_lt_ping_at", None):
                    self.stats.ws_rtt.append(at - ws._lt_ping_at)
                    ws._lt_ping_at = None
                elif t == "dm_ciphertext" and ev.get("recipient_user_id") == m.user_id:
                    sent = self.stats.dm_sent.get(ev.get("message_id"))
                    if sent is not None:
                        if sent.get("delivered"):
                            self.stats.dm_dupe_events += 1
                        else:
                            sent["delivered"] = at
                            self.stats.dm_latency.append(at - sent["at"])
                elif t == "public_message_created":
                    content = ((ev.get("message") or {}).get("content") or "")
                    tag = content.split(" ", 1)[0]
                    sent = self.stats.room_sent.get(tag)
                    if sent is not None:
                        seen = self.stats.room_seen.setdefault(tag, set())
                        if m.user_id not in seen:
                            seen.add(m.user_id)
                            self.stats.room_latency.append(at - sent["at"])
        except ConnectionClosed as exc:
            if not getattr(ws, "_lt_expected", False) and not self.stop.is_set():
                code = exc.rcvd.code if exc.rcvd else None
                self.stats.unexpected_closes.append(f"member {m.idx} {ch} closed ({code})")
        except asyncio.CancelledError:
            pass
        finally:
            if m.sockets.get(ch) is ws:
                m.sockets.pop(ch, None)

    async def close_member(self, m: Member, abrupt: bool = False, silent: bool = False):
        """clean: close frames. abrupt: TCP reset (the server notices at once). silent: the network
        just stops (Wi-Fi lost, phone changes network): nothing is sent or read any more, the server
        only notices when its keep-alive pings go unanswered."""
        for ch in CHANNELS:
            m.expect_close[ch] = True
            ws = m.sockets.pop(ch, None)
            if ws is not None:
                ws._lt_expected = True
            for task in (m.pingers.pop(ch, None),):
                if task:
                    task.cancel()
            if ws is None:
                continue
            if silent:
                try:
                    ws.transport.pause_reading()
                    m.stale = getattr(m, "stale", []) + [ws]
                except Exception:
                    pass
            elif abrupt:
                try:
                    ws.transport.abort()  # network gone: no close frame
                except Exception:
                    pass
            else:
                await ws.close()
            r = m.readers.pop(ch, None)
            if r and not silent:
                r.cancel()

    async def reconnect_like_app(self, m: Member, deadline: float) -> Dict[str, Any]:
        """Reopens all three sockets the way the app does: 0.4 s, 0.8 s ... backoff, and 20-60 s after
        a 4503 (server full)."""
        started = _now()
        codes: List[str] = []
        attempt = {ch: 0 for ch in CHANNELS}
        pending = set(CHANNELS)
        while pending and _now() < deadline:
            results = await asyncio.gather(*(self.open_socket(m, ch) for ch in pending))
            waits = []
            for ch, res in zip(list(pending), results):
                if res == "ok":
                    pending.discard(ch)
                else:
                    codes.append(f"{ch}:{res}")
                    waits.append(random.uniform(20, 60) if res == "4503" else min(0.4 * 2 ** attempt[ch], 15) + random.uniform(0, 2))
                    attempt[ch] += 1
            if pending:
                await asyncio.sleep(min(waits))
        return {"ok": not pending, "secs": round(_now() - started, 2), "refusals": codes}

    # ----------------------------------------------------------------- traffic
    async def poll_cycle(self, m: Member):
        """What the app requests on one sidebar + active-channel refresh."""
        await asyncio.gather(
            self.call("sync", "GET", "/api/e2ee/dm/conversations", m),
            self.call("sync", "GET", f"/api/e2ee/groups/welcomes?device_id={m.device_id}&consume=false", m),
            self.call("sync", "GET", "/api/e2ee/groups/invitations", m),
            self.call("sync", "GET", "/api/e2ee/groups", m),
            self.call("sync", "GET", "/api/platform/public-chat/messages?limit=50", m),
            return_exceptions=True,
        )

    async def member_polling(self, m: Member, every: float, until: float):
        await asyncio.sleep(random.uniform(0, every))
        last_support = last_health = last_membership = 0.0
        while _now() < until and not self.stop.is_set():
            await self.poll_cycle(m)
            now = _now()
            extra = []
            if now - last_support >= 30:
                extra.append(self.call("sync", "GET", "/api/platform/support/unread", m)); last_support = now
            if now - last_health >= 60:
                extra.append(self.call("health", "GET", "/api/health")); last_health = now
            if now - last_membership >= 300:
                extra.append(self.call("membership", "GET", "/api/platform/membership/status", m)); last_membership = now
            if extra:
                await asyncio.gather(*extra, return_exceptions=True)
            await asyncio.sleep(every * random.uniform(0.95, 1.05))

    async def send_dm(self, sender: Member, recipient: Member):
        mid = "emsg_" + secrets.token_hex(12)
        body = {"message_id": mid, "recipient_user_id": recipient.user_id, "sender_device_id": sender.device_id,
                "protocol": OLM_PROTOCOL_ID, "attachment_ids": [],
                "device_ciphertexts": {recipient.device_id: {"message_type": 1, "ciphertext_b64": _b64(secrets.token_bytes(160))}}}
        self.stats.dm_sent[mid] = {"at": _now(), "to": recipient, "from": sender}
        r = await self.call("dm_send", "POST", "/api/e2ee/dm/messages", sender, json=body)
        if r.status_code != 200:
            self.stats.dm_sent.pop(mid, None)
            self.stats.errors.append(f"dm_send {r.status_code} {r.text[:80]}")
            return
        await asyncio.sleep(random.uniform(0.3, 1.0))  # the app fetches after the live event
        r = await self.call("dm_fetch", "GET",
                            f"/api/e2ee/dm/messages?peer_user_id={sender.user_id}&device_id={recipient.device_id}&after_seq=0&limit=100",
                            recipient)
        if r.status_code == 200:
            ids = [x.get("message_id") for x in r.json().get("messages", [])]
            self.stats.dm_stored_counts[mid] = ids.count(mid)

    async def member_activity(self, m: Member, members: List[Member], until: float, dm_every: float, room_every: float):
        next_dm = _now() + random.uniform(5, dm_every)
        next_room = _now() + random.uniform(5, room_every)
        while _now() < until and not self.stop.is_set():
            now = _now()
            if now >= next_dm:
                peer = random.choice([x for x in members if x is not m and x.sockets.get("e2ee")])
                await self.send_dm(m, peer)
                next_dm = now + dm_every * random.uniform(0.8, 1.2)
            if now >= next_room:
                tag = "lt" + secrets.token_hex(5)
                expect = {x.user_id for x in members if x.sockets.get("public")}
                self.stats.room_sent[tag] = {"at": _now(), "expect": expect}
                r = await self.call("room_post", "POST", "/api/platform/public-chat/messages", m,
                                    json={"content": f"{tag} load test message {m.idx}"})
                if r.status_code != 200:
                    self.stats.room_sent.pop(tag, None)
                next_room = now + room_every * random.uniform(0.8, 1.2)
            await asyncio.sleep(1.0)

    async def sampler(self, until: float, every: float = 15.0):
        while _now() < until and not self.stop.is_set():
            try:
                await self.server_sample("sustained")
            except Exception:
                pass
            await asyncio.sleep(every)

    # ----------------------------------------------------------------- scenario
    async def run(self) -> Dict[str, Any]:
        a = self.args
        limits = httpx.Limits(max_connections=200, max_keepalive_connections=200)
        async with httpx.AsyncClient(base_url=self.base, timeout=60, limits=limits) as client:
            self.client = client
            r = await client.get("/api/health?deep=1")
            health = r.json()
            if health.get("storage") != "postgresql" or health.get("database") != "ok":
                raise SystemExit(f"Target is not healthy on PostgreSQL: {health.get('storage')}/{health.get('database')}")
            await self.admin_login()
            base_sample = await self.server_sample("before")
            cap = base_sample.get("max_online_users")
            print(f"Server: capacity {cap} ({base_sample.get('capacity_source')}), pool max "
                  f"{(base_sample.get('db_pool') or {}).get('max_connections')}, RSS {base_sample.get('rss_mb')} MB")

            # 1. sign in N + 1 members (the extra one is the over-capacity member)
            members = [Member(i) for i in range(a.members + 1)]
            t0 = _now()
            sem = asyncio.Semaphore(5)

            async def one(m):
                async with sem:
                    try:
                        await self.sign_in(m)
                        return True
                    except Exception as exc:
                        self.stats.errors.append(f"sign-in {m.idx}: {exc}")
                        return False

            ok = await asyncio.gather(*(one(m) for m in members))
            self.stats.phases["sign_in"] = {"members": len(members), "ok": sum(ok), "secs": round(_now() - t0, 1)}
            print(f"Signed in {sum(ok)}/{len(members)} members (incl. 1 over-capacity member) in {_now() - t0:.0f}s")
            extra = members.pop()
            members = [m for m, good in zip(members, ok) if good]

            # 2. everyone connects at the same moment
            t0 = _now()
            results = await asyncio.gather(*(self.open_all(m) for m in members))
            est = sum(1 for r in results for v in r.values() if v == "ok")
            fails = [f"{m.idx}:{ch}:{v}" for m, r in zip(members, results) for ch, v in r.items() if v != "ok"]
            self.stats.phases["simultaneous_connect"] = {"expected": 3 * len(members), "established": est,
                                                         "secs": round(_now() - t0, 2), "failures": fails[:20]}
            print(f"Simultaneous connect: {est}/{3 * len(members)} sockets in {_now() - t0:.1f}s")
            await asyncio.sleep(3)
            await self.server_sample("connected")

            # 3. the (cap + 1)th member is refused; everyone else is unaffected
            if cap and len(members) >= cap:
                before_closes = len(self.stats.unexpected_closes)
                res = await self.open_all(extra)
                await asyncio.sleep(5)
                self.stats.phases["over_capacity_member"] = {
                    "result": res, "refused_all": all(v == "4503" for v in res.values()),
                    "others_disconnected": len(self.stats.unexpected_closes) - before_closes}
                print(f"Over-capacity member: {res}")
                await self.close_member(extra)

            # 4. sustained normal use (WebSockets healthy: the app polls every 30 s)
            until = _now() + a.minutes * 60
            self.stats.mark("sustained_start")
            print(f"Sustained normal use for {a.minutes} min ...")
            tasks = [asyncio.ensure_future(self.sampler(until))]
            tasks += [asyncio.ensure_future(self.member_polling(m, 30.0, until)) for m in members]
            tasks += [asyncio.ensure_future(self.member_activity(m, members, until, a.dm_every, a.room_every)) for m in members]

            # 4a. network interruptions, then the members reconnect like the app:
            #     at 1/3 a connection reset (server notices at once), at 1/2 a silent drop (it does not)
            async def interruption(kind: str, at_fraction: float, pool: List[Member]):
                await asyncio.sleep(a.minutes * 60 * at_fraction)
                victims = random.sample(pool, min(5, len(pool)))
                for v in victims:
                    await self.close_member(v, abrupt=(kind == "reset"), silent=(kind == "silent"))
                await asyncio.sleep(2)
                rec = await asyncio.gather(*(self.reconnect_like_app(v, _now() + 300) for v in victims))
                for v in victims:  # the dead connections of a silent drop are finally dropped by the client
                    for ws in getattr(v, "stale", []):
                        try:
                            ws.transport.abort()
                        except Exception:
                            pass
                    v.stale = []
                self.stats.phases[f"network_interruption_{kind}"] = {"members": len(victims), "results": rec}
                print(f"Interruption ({kind}): {sum(1 for x in rec if x['ok'])}/{len(victims)} members back, "
                      f"max {max(x['secs'] for x in rec)}s, refusals {[c for x in rec for c in x['refusals']][:6]}")

            # 4b. later: one member closes its app cleanly -> its slots and presence are freed
            async def clean_close():
                await asyncio.sleep(a.minutes * 60 * 0.75)
                victim = members[-1]
                before = await self.server_sample("before_clean_close")
                await self.close_member(victim)
                await asyncio.sleep(3)
                after = await self.server_sample("after_clean_close")
                cb, ca = before.get("connections") or {}, after.get("connections") or {}
                freed = {k: cb.get(k, 0) - ca.get(k, 0) for k in ("encrypted_channel", "public_chat", "member_presence")}
                res = await self.open_all(victim)
                self.stats.phases["clean_close"] = {"freed": freed, "reconnect": res}
                print(f"Clean close: freed {freed}; reconnect {res}")

            half = len(members) // 2
            tasks += [asyncio.ensure_future(interruption("reset", 1 / 3, members[:half])),
                      asyncio.ensure_future(interruption("silent", 1 / 2, members[half:-1])),
                      asyncio.ensure_future(clean_close())]
            await asyncio.gather(*tasks, return_exceptions=True)
            self.stats.mark("sustained_end")

            # 5. worst case: everyone polls every 4.5 s (as when the live connection is down)
            if a.fallback_minutes > 0:
                print(f"Fallback polling (every 4.5 s) for {a.fallback_minutes} min ...")
                mark = len(self.stats.server_samples)
                api_mark = {k: len(v) for k, v in self.stats.api.items()}
                until = _now() + a.fallback_minutes * 60
                tasks = [asyncio.ensure_future(self.sampler(until))]
                tasks += [asyncio.ensure_future(self.member_polling(m, 4.5, until)) for m in members]
                await asyncio.gather(*tasks, return_exceptions=True)
                fb_lat = [x for k, v in self.stats.api.items() if k in ("sync",) for x in v[api_mark.get(k, 0):]]
                self.stats.phases["fallback_polling"] = {
                    "requests": len(fb_lat), "p50": pct(fb_lat, 50), "p95": pct(fb_lat, 95), "max": max(fb_lat) if fb_lat else None,
                    "server": summarize_server(self.stats.server_samples[mark:])}

            await asyncio.sleep(3)
            final = await self.server_sample("end")
            self.stop.set()
            still = sum(1 for m in members for ch in CHANNELS if m.sockets.get(ch))
            for m in members:
                await self.close_member(m)
            return self.report(members, final, still)

    # ----------------------------------------------------------------- report
    def report(self, members: List[Member], final: Dict[str, Any], still_open: int) -> Dict[str, Any]:
        s = self.stats
        api_all = [x for k, v in s.api.items() if k in ("sync", "dm_send", "dm_fetch", "room_post", "membership", "health") for x in v]
        delivered = sum(1 for d in s.dm_sent.values() if d.get("delivered"))
        lost = [mid for mid, d in s.dm_sent.items() if not d.get("delivered")]
        dupes_stored = sum(1 for c in s.dm_stored_counts.values() if c > 1)
        room_expected = sum(len(v["expect"]) for v in s.room_sent.values())
        room_got = sum(len(s.room_seen.get(k, ())) for k in s.room_sent)
        sustained = [x for x in s.server_samples if x.get("label") == "sustained"]
        normal = s.between("sustained_start", "sustained_end", ("sync", "dm_send", "dm_fetch", "room_post", "membership", "health"))
        out = {
            "api_sustained_normal": {"requests": len(normal), "p50": pct(normal, 50), "p95": pct(normal, 95),
                                     "p99": pct(normal, 99), "max": max(normal) if normal else None},
            "keepalive_retries": s.keepalive_retries,
            "members": len(members),
            "sockets_open_at_end": still_open,
            "phases": s.phases,
            "api": {"requests": len(api_all), "p50": pct(api_all, 50), "p95": pct(api_all, 95), "p99": pct(api_all, 99),
                    "max": max(api_all) if api_all else None, "status": s.api_status,
                    "by_group": {k: {"n": len(v), "p95": pct(v, 95)} for k, v in s.api.items()}},
            "dm": {"sent": len(s.dm_sent), "delivered_live": delivered, "not_delivered": len(lost),
                   "p50": pct(s.dm_latency, 50), "p95": pct(s.dm_latency, 95), "max": max(s.dm_latency) if s.dm_latency else None,
                   "checked_stored": len(s.dm_stored_counts),
                   "stored_exactly_once": sum(1 for c in s.dm_stored_counts.values() if c == 1),
                   "stored_more_than_once": dupes_stored, "duplicate_live_events": s.dm_dupe_events},
            "room": {"posts": len(s.room_sent), "deliveries_expected": room_expected, "deliveries_seen": room_got,
                     "p50": pct(s.room_latency, 50), "p95": pct(s.room_latency, 95),
                     "max": max(s.room_latency) if s.room_latency else None},
            "ws_ping_rtt": {"n": len(s.ws_rtt), "p95": pct(s.ws_rtt, 95), "max": max(s.ws_rtt) if s.ws_rtt else None},
            "unexpected_disconnects": s.unexpected_closes,
            "server_errors": [e for e in s.errors][:50],
            "server": summarize_server(sustained),
            "final_server": {k: final.get(k) for k in ("pid", "uptime_secs", "rss_mb", "peak_rss_mb", "container_memory_mb", "db_pool", "connections")},
            "server_restarted": len({x.get("pid") for x in s.server_samples if x.get("pid")}) > 1,
        }
        return out


def summarize_server(samples: List[Dict[str, Any]]) -> Dict[str, Any]:
    """CPU (as % of the plan's CPU share), memory and pool waits from consecutive samples."""
    if len(samples) < 2:
        return {}
    cpu_pct = []
    plan_cpu = float(os.getenv("LOADTEST_PLAN_CPU", "0.1"))
    for a, b in zip(samples, samples[1:]):
        if a.get("cpu_secs") is None or b.get("cpu_secs") is None or b.get("pid") != a.get("pid"):
            continue
        dt = b["t"] - a["t"]
        if dt > 0:
            cpu_pct.append(100.0 * (b["cpu_secs"] - a["cpu_secs"]) / dt / plan_cpu)
    rss = [x.get("rss_mb") for x in samples if x.get("rss_mb")]
    cont = [x.get("container_memory_mb") for x in samples if x.get("container_memory_mb")]
    host = [x.get("host") or {} for x in samples]
    host_mem = [h.get("cgroup_memory_mb") for h in host if h.get("cgroup_memory_mb")]
    throttled = [h.get("throttled_pct") for h in host if h.get("throttled_pct") is not None]
    pool = samples[-1].get("db_pool") or {}
    return {
        "samples": len(samples),
        "cpu_pct_of_plan_avg": round(statistics.mean(cpu_pct), 1) if cpu_pct else None,
        "cpu_pct_of_plan_max": round(max(cpu_pct), 1) if cpu_pct else None,
        "rss_mb_avg": round(statistics.mean(rss), 1) if rss else None,
        "rss_mb_max": max(rss) if rss else None,
        "container_memory_mb_max": max(cont) if cont else None,
        "local_cgroup_memory_mb_max": max(host_mem) if host_mem else None,
        "local_cgroup_throttled_pct_max": max(throttled) if throttled else None,
        "db_pool_end": pool,
    }


# =================================================================================================
# Local server inside Render-Free-like limits
# =================================================================================================
class LocalServer:
    """A temporary copy of the backend (no .env), on a temporary PostgreSQL database, in production
    mode, optionally inside cgroups limited to 0.1 CPU and 512 MB like Render Free."""

    def __init__(self, cap: int, free_limits: bool, pg_url: str):
        self.cap, self.free_limits, self.pg_url = cap, free_limits, pg_url
        self.dir = tempfile.mkdtemp(prefix="zyphra_lt_")
        self.db = "zyphra_lt_" + secrets.token_hex(5)
        self.admin_id = "lt_" + secrets.token_hex(6)
        self.admin_pw = "Lt!" + secrets.token_urlsafe(18) + "7Q"
        self.origin = "https://loadtest.zyphra.invalid"
        self.proc = None
        self.cg = {}
        self._cpu_prev = None

    def __enter__(self):
        import psycopg2
        import psycopg2.extensions as ext

        host = (ext.parse_dsn(self.pg_url).get("host") or "localhost")
        if not (host.startswith("/") or host in ("localhost", "127.0.0.1", "::1")):
            raise SystemExit("--local only runs against a LOCAL PostgreSQL server")
        adm = psycopg2.connect(self.pg_url)
        adm.autocommit = True
        with adm.cursor() as cur:
            cur.execute(f"CREATE DATABASE {self.db};")
        adm.close()
        dsn = ext.parse_dsn(self.pg_url)
        dsn["dbname"] = self.db
        db_url = ext.make_dsn(**dsn)
        shutil.copytree(HERE, os.path.join(self.dir, "backend"),
                        ignore=shutil.ignore_patterns(".env", ".env.*", "*.sqlite3", "*.db", "__pycache__", ".pytest_cache"))
        bdir = os.path.join(self.dir, "backend")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("TESTING", "ZYPHRA_TEST", "ALLOW_", "RENDER"))}
        env.update({
            "NEON_DATABASE_URL": db_url, "ENVIRONMENT": "production", "FRONTEND_URL": self.origin,
            "APP_DOMAIN": "loadtest.zyphra.invalid", "MAX_ONLINE_USERS": str(self.cap),
            "ADMIN_LOGIN_ID": self.admin_id, "ADMIN_LOGIN_PASSWORD": self.admin_pw, "PYTHONDONTWRITEBYTECODE": "1",
        })
        subprocess.run([sys.executable, "run_migrations.py"], cwd=bdir, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.log = open(os.path.join(self.dir, "server.log"), "w")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(self.port), "--no-access-log"],
            cwd=bdir, env=env, stdout=self.log, stderr=subprocess.STDOUT)
        if self.free_limits:
            self._limit(self.proc.pid)
        deadline = time.time() + 120
        while time.time() < deadline:
            try:
                if httpx.get(f"http://127.0.0.1:{self.port}/api/health", timeout=3).status_code == 200:
                    break
            except Exception:
                time.sleep(0.5)
        else:
            raise SystemExit("local server did not start; see " + self.log.name)
        return self

    def _limit(self, pid: int):
        """0.1 CPU (10 ms per 100 ms) and 512 MB, as Render Free (cgroup v1 here)."""
        name = f"zyphra_lt_{pid}"
        try:
            for ctl in ("cpu", "cpuacct", "memory"):
                path = f"/sys/fs/cgroup/{ctl}/{name}"
                os.makedirs(path, exist_ok=True)
                self.cg[ctl] = path
            with open(self.cg["cpu"] + "/cpu.cfs_period_us", "w") as f:
                f.write("100000")
            with open(self.cg["cpu"] + "/cpu.cfs_quota_us", "w") as f:
                f.write("10000")
            with open(self.cg["memory"] + "/memory.limit_in_bytes", "w") as f:
                f.write(str(512 * 1024 * 1024))
            for ctl in ("cpu", "cpuacct", "memory"):
                with open(self.cg[ctl] + "/cgroup.procs", "w") as f:
                    f.write(str(pid))
        except OSError as exc:
            raise SystemExit(f"--free-limits needs writable cgroups ({exc})")

    def probe(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"alive": self.proc.poll() is None}
        if self.cg:
            def rd(p):
                try:
                    with open(p) as f:
                        return f.read()
                except OSError:
                    return ""
            mem = rd(self.cg["memory"] + "/memory.usage_in_bytes").strip()
            out["cgroup_memory_mb"] = round(int(mem) / 1048576, 1) if mem.isdigit() else None
            out["oom_kills"] = next((int(l.split()[1]) for l in rd(self.cg["memory"] + "/memory.oom_control").splitlines()
                                     if l.startswith("oom_kill ")), None)
            stat = dict(l.split() for l in rd(self.cg["cpu"] + "/cpu.stat").splitlines() if l.strip())
            periods, throttled = int(stat.get("nr_periods", 0)), int(stat.get("nr_throttled", 0))
            if self._cpu_prev:
                dp, dt = periods - self._cpu_prev[0], throttled - self._cpu_prev[1]
                out["throttled_pct"] = round(100.0 * dt / dp, 1) if dp > 0 else 0.0
            self._cpu_prev = (periods, throttled)
        return out

    def __exit__(self, *exc):
        import psycopg2

        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(15)
            except Exception:
                self.proc.kill()
        self.exit_code = self.proc.returncode if self.proc else None
        for ctl, path in self.cg.items():
            try:
                os.rmdir(path)
            except OSError:
                pass
        try:
            adm = psycopg2.connect(self.pg_url)
            adm.autocommit = True
            with adm.cursor() as cur:
                cur.execute(f"DROP DATABASE IF EXISTS {self.db} WITH (FORCE);")
            adm.close()
        except Exception:
            pass
        self.log.close()
        if not os.getenv("LOADTEST_KEEP_DIR"):
            shutil.rmtree(self.dir, ignore_errors=True)


# =================================================================================================
def print_report(r: Dict[str, Any]):
    f = lambda x: "-" if x is None else (f"{x * 1000:.0f} ms" if isinstance(x, float) else str(x))  # noqa: E731
    ph = r["phases"]
    print("\n================ RESULT ================")
    print(f"Members: {r['members']}  |  sign-in: {ph.get('sign_in')}")
    sc = ph.get("simultaneous_connect", {})
    print(f"Sockets: {sc.get('established')}/{sc.get('expected')} established at once ({sc.get('secs')} s); "
          f"open at end: {r['sockets_open_at_end']}")
    print(f"Unexpected disconnects: {len(r['unexpected_disconnects'])} {r['unexpected_disconnects'][:5]}")
    a = r["api"]
    n = r["api_sustained_normal"]
    print(f"API during normal use (WebSockets healthy): {n['requests']} requests, p50 {f(n['p50'])}, p95 {f(n['p95'])}, "
          f"p99 {f(n['p99'])}, max {f(n['max'])}")
    print(f"API all phases (incl. 4.5 s fallback polling): {a['requests']} requests, p50 {f(a['p50'])}, p95 {f(a['p95'])}, p99 {f(a['p99'])}, max {f(a['max'])}; status {a['status']}")
    d = r["dm"]
    print(f"DMs: {d['sent']} sent, {d['delivered_live']} live-delivered, {d['not_delivered']} not delivered; "
          f"p50 {f(d['p50'])}, p95 {f(d['p95'])}, max {f(d['max'])}; stored once {d['stored_exactly_once']}/{d['checked_stored']}, "
          f"duplicates stored {d['stored_more_than_once']}")
    rm = r["room"]
    print(f"Members' room: {rm['posts']} posts, {rm['deliveries_seen']}/{rm['deliveries_expected']} deliveries; "
          f"p50 {f(rm['p50'])}, p95 {f(rm['p95'])}, max {f(rm['max'])}")
    print(f"WebSocket ping round trip p95 {f(r['ws_ping_rtt']['p95'])} (n={r['ws_ping_rtt']['n']})")
    print(f"Server (sustained): {r['server']}")
    for k in ("over_capacity_member", "network_interruption_reset", "network_interruption_silent", "clean_close", "fallback_polling"):
        if k in ph:
            print(f"{k}: {json.dumps(ph[k], default=str)[:600]}")
    print(f"Server restarted during test: {r['server_restarted']}; 5xx/network errors: {len(r['server_errors'])}")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--local", action="store_true", help="start a temporary local server (needs ZYPHRA_TEST_POSTGRES_URL)")
    p.add_argument("--free-limits", action="store_true", help="--local: run the server inside 0.1 CPU / 512 MB cgroups")
    p.add_argument("--target", help="staging API base URL, e.g. https://zyphra-staging.onrender.com")
    p.add_argument("--origin", help="staging site origin listed in the staging FRONTEND_URL")
    p.add_argument("--confirm-staging", help="repeat the target host name to confirm it is a staging server")
    p.add_argument("--members", type=int, default=50)
    p.add_argument("--cap", type=int, default=50, help="--local: MAX_ONLINE_USERS for the server")
    p.add_argument("--minutes", type=float, default=30)
    p.add_argument("--fallback-minutes", type=float, default=5, help="extra phase with 4.5 s polling (0 = skip)")
    p.add_argument("--dm-every", type=float, default=120, help="seconds between DMs per member")
    p.add_argument("--room-every", type=float, default=180, help="seconds between members'-room posts per member")
    p.add_argument("--json", help="write the full result here")
    a = p.parse_args()

    if a.local == bool(a.target):
        p.error("choose exactly one of --local or --target")
    if a.local:
        pg = os.getenv("ZYPHRA_TEST_POSTGRES_URL", "")
        if not pg:
            p.error("--local needs ZYPHRA_TEST_POSTGRES_URL (a LOCAL PostgreSQL server)")
        with LocalServer(a.cap, a.free_limits, pg) as srv:
            print(f"Local server on port {srv.port} (production mode, PostgreSQL, MAX_ONLINE_USERS={a.cap}, "
                  f"{'0.1 CPU / 512 MB cgroups' if a.free_limits else 'no CPU/memory limits'})")
            lt = LoadTest(f"http://127.0.0.1:{srv.port}", srv.origin, srv.admin_id, srv.admin_pw, a, server_probe=srv.probe)
            result = asyncio.run(lt.run())
            result["local_server"] = {"free_limits": a.free_limits, "still_running": srv.proc.poll() is None,
                                      "oom_kills": (srv.probe() or {}).get("oom_kills")}
    else:
        host = urlsplit(a.target).hostname or ""
        if a.confirm_staging != host:
            p.error("--confirm-staging must repeat the target host name exactly (staging only, never production)")
        if not a.origin:
            p.error("--origin is required (a site origin listed in the staging FRONTEND_URL)")
        origin_host = (urlsplit(a.origin).hostname or "").lower()
        if origin_host in PRODUCTION_SITE_HOSTS or host.lower() in PRODUCTION_SITE_HOSTS:
            p.error(f"{origin_host or host} is the production site; this tool runs against staging only")
        admin_id, admin_pw = os.getenv("LOADTEST_ADMIN_ID", ""), os.getenv("LOADTEST_ADMIN_PASSWORD", "")
        if not admin_id or not admin_pw:
            p.error("set LOADTEST_ADMIN_ID and LOADTEST_ADMIN_PASSWORD (the STAGING /Admin456 login)")
        lt = LoadTest(a.target, a.origin, admin_id, admin_pw, a)
        result = asyncio.run(lt.run())
    print_report(result)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(result, f, indent=2, default=str)
        print(f"Full result: {a.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
