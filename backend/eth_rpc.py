"""
Read-Only Ethereum RPC Payment Verification Service.

Payment network
---------------
This server takes payments on exactly ONE network: the chain its ``RPC_URL`` really serves, as answered by
``eth_chainId``. It never comes from an admin setting, the database or the browser:

- ``RPC_URL`` serves Ethereum Mainnet (chain 1): Mainnet. ``ALLOW_TESTNET_PAYMENTS`` is ignored.
- ``RPC_URL`` serves Sepolia (chain 11155111): Sepolia, but only in local development or where the server
  also sets ``ALLOW_TESTNET_PAYMENTS=true``. A production server (``RENDER`` / ``ENVIRONMENT=production``)
  with a Sepolia ``RPC_URL`` and no flag refuses every payment instead.
- Anything else (unset, unreachable, another chain): Mainnet is assumed and nothing verifies (fail closed).

Memberships are stored per chain, so a membership bought with Sepolia test ETH never counts on a Mainnet
server, even when both servers share one database.

RPC endpoints (exactly two settings)
------------------------------------
- ``RPC_URL``           primary endpoint for that network (Mainnet in production, Sepolia on staging).
- ``RPC_URL_FALLBACK``  second Ethereum Mainnet endpoint. Used ONLY when the network is Mainnet and the
                        primary is unreachable or unhealthy. Never used for Sepolia, whatever it holds.

Each endpoint is asked which chain it serves (``eth_chainId``) before it is used. An endpoint serving
another chain is never used, and when no endpoint can be verified the check fails closed
(``EthereumRpcUnavailableError``). URLs carry provider API keys, so they never appear in logs, errors
or API responses: endpoints are named by their setting (``RPC_URL`` / ``RPC_URL_FALLBACK``) only.

Security Guarantees:
- Zero server-side private keys (no signing or escrow wallet on backend).
- Membership payments are verified from the transaction receipt on-chain (status, recipient, sender,
  amount, chain, confirmations); the browser's word is never trusted.
"""

import os
import re
import sys
import threading
import time
import logging
from typing import Optional, Dict, Any, Iterator, List, Sequence, Tuple
from web3 import Web3
from web3.exceptions import TransactionNotFound

logger = logging.getLogger("zyphra.eth_rpc")

MAINNET_CHAIN_ID = 1
SEPOLIA_CHAIN_ID = 11155111
NETWORK_NAMES = {MAINNET_CHAIN_ID: "mainnet", SEPOLIA_CHAIN_ID: "sepolia"}

# The two (and only two) RPC settings, by endpoint name.
ENDPOINT_ENV_VARS = {"primary": "RPC_URL", "fallback": "RPC_URL_FALLBACK"}

RPC_TIMEOUT_SECS = 10
# After an endpoint fails, it is tried after the others for this long, so payments go straight to the
# Mainnet fallback instead of waiting for a dead primary to time out on every request. It is still
# tried (last): a mark never makes the service "unavailable" on its own.
RPC_ENDPOINT_RETRY_SECS = 30.0


def is_test_environment() -> bool:
    """Single source of truth for "are we running under a test runner?".

    Covers pytest, unittest and the explicit TESTING=1 switch so every module
    (app.py, lifespan, RPC helpers) agrees on when to skip live network calls.
    """
    return (
        os.getenv("TESTING") == "1"
        or "pytest" in sys.modules
        or "unittest" in sys.modules
    )


class EthereumRpcUnavailableError(RuntimeError):
    """No verified RPC endpoint of this server's payment network could answer.

    The message is safe to log and to show an admin: it names settings, never URLs."""


class _EndpointQueryError(Exception):
    """An endpoint failed in the middle of a verification (timeout, connection reset, bad answer)."""


# ---------------------------------------------------------------------------
# The payment network: decided by the chain RPC_URL really serves
# ---------------------------------------------------------------------------
# Rule (fail closed, Mainnet by default):
#   - RPC_URL answers eth_chainId = 1 (Mainnet)  -> Mainnet. ALLOW_TESTNET_PAYMENTS is ignored, so a
#     Sepolia payment or a Sepolia membership can NEVER unlock a server whose RPC is Mainnet.
#   - RPC_URL answers eth_chainId = 11155111      -> Sepolia, but only where test payments are permitted:
#     development, or a production/staging server that ALSO sets ALLOW_TESTNET_PAYMENTS=true.
#     A production server with a Sepolia RPC_URL and no flag takes NO payments (Mainnet expected, the
#     endpoint is refused) instead of silently accepting free test ETH.
#   - RPC_URL missing, unreachable, or serving any other chain -> Mainnet (nothing verifies; the check
#     fails closed and is retried in the background).
# The browser, the database and admin settings never take part in this decision.

RPC_NETWORK_RETRY_SECS = 15.0
_rpc_chain_state: Dict[str, Any] = {"setting": None, "chain": None, "retry_at": 0.0}
_rpc_chain_lock = threading.Lock()
_rpc_chain_probing = threading.Event()


def _testnet_flag_on() -> bool:
    return os.getenv("ALLOW_TESTNET_PAYMENTS", "").strip().lower() in ("1", "true", "yes")


def testnet_payments_allowed() -> bool:
    """MAY this server take Sepolia (free test ETH) payments, if its RPC_URL is a Sepolia endpoint?

    Development: yes. Production (RENDER, or ENVIRONMENT=production): only with ALLOW_TESTNET_PAYMENTS=true.
    This is a permission, not the decision: the network actually used also requires RPC_URL to serve
    Sepolia (see expected_chain_id)."""
    import origin_policy  # same production rule as CORS / WebSockets (RENDER or ENVIRONMENT)

    if not origin_policy.is_production_env():
        return True
    return _testnet_flag_on()


def reset_network_detection() -> None:
    """Forget the detected RPC_URL chain (tests; RPC_URL itself only changes with a restart)."""
    with _rpc_chain_lock:
        _rpc_chain_state.update(setting=None, chain=None, retry_at=0.0)


def _probe_rpc_url_chain(setting: str) -> Optional[int]:
    """Asks RPC_URL which chain it serves (eth_chainId). Never raises; None when it cannot tell."""
    chain: Optional[int] = None
    try:
        w3 = _providers(("primary",)).get("primary")
        if w3 is not None:
            chain = _endpoint_chain_id("primary", w3)
    except Exception:
        chain = None
    with _rpc_chain_lock:
        if _rpc_chain_state["setting"] == setting:
            if chain is None:
                _rpc_chain_state["retry_at"] = time.monotonic() + RPC_NETWORK_RETRY_SECS
            else:
                _rpc_chain_state["chain"] = chain
    return chain


def _background_probe(setting: str) -> None:
    try:
        _probe_rpc_url_chain(setting)
    finally:
        _rpc_chain_probing.clear()


def detected_rpc_chain_id(wait: bool = False) -> Optional[int]:
    """The chain RPC_URL really serves (from eth_chainId), remembered for the current RPC_URL value.

    None while unknown. With `wait=False` (request handlers) it never blocks: an unknown chain is probed
    in the background and the caller treats it as Mainnet meanwhile. `wait=True` (startup) probes now."""
    setting = (os.getenv("RPC_URL") or "").strip()
    with _rpc_chain_lock:
        if _rpc_chain_state["setting"] != setting:
            _rpc_chain_state.update(setting=setting, chain=None, retry_at=0.0)
        known = _rpc_chain_state["chain"]
        if known is not None:
            return int(known)
        if not wait:
            if time.monotonic() < _rpc_chain_state["retry_at"] or _rpc_chain_probing.is_set():
                return None
            _rpc_chain_probing.set()
    if wait:
        return _probe_rpc_url_chain(setting)
    threading.Thread(target=_background_probe, args=(setting,), name="rpc-network-detect", daemon=True).start()
    return None


def expected_chain_id() -> int:
    """The one chain id this server verifies payments on and counts memberships for
    (1 = Mainnet, 11155111 = Sepolia).

    Sepolia ONLY when RPC_URL really serves Sepolia AND test payments are permitted here; Mainnet in every
    other case (fail closed). Cheap: no network I/O once RPC_URL's chain is known. Never from the
    database, an admin setting or anything the browser sends."""
    if detected_rpc_chain_id() == SEPOLIA_CHAIN_ID and testnet_payments_allowed():
        return SEPOLIA_CHAIN_ID
    return MAINNET_CHAIN_ID


def payment_network_problems() -> List[str]:
    """Plain-English warnings about a payment-network setup that is inconsistent or unsafe (no URLs)."""
    import origin_policy

    served = detected_rpc_chain_id()
    production = origin_policy.is_production_env()
    out: List[str] = []
    if served is None:
        if (os.getenv("RPC_URL") or "").strip():
            out.append("RPC_URL did not answer eth_chainId yet: until it does, the server assumes Ethereum Mainnet "
                       "and no payment can be verified.")
        return out
    if served == MAINNET_CHAIN_ID and _testnet_flag_on():
        out.append("ALLOW_TESTNET_PAYMENTS is set but RPC_URL is an Ethereum Mainnet endpoint: the flag is IGNORED. "
                   "Only real Mainnet ETH payments are accepted and Sepolia memberships do not count. Remove the flag.")
    elif served == SEPOLIA_CHAIN_ID and production and not _testnet_flag_on():
        out.append("RPC_URL is a Sepolia (test network) endpoint on a production server without "
                   "ALLOW_TESTNET_PAYMENTS: test payments are REFUSED and no payment can be verified. Set RPC_URL to an "
                   "Ethereum Mainnet endpoint (or, on a staging server only, set ALLOW_TESTNET_PAYMENTS=true).")
    elif served == SEPOLIA_CHAIN_ID and production:
        out.append("ALLOW_TESTNET_PAYMENTS is on and RPC_URL is Sepolia: this server takes Sepolia (free test ETH) "
                   "payments ONLY. Use this ONLY on a staging server with its own database; never on production.")
    elif served not in (MAINNET_CHAIN_ID, SEPOLIA_CHAIN_ID):
        out.append(f"RPC_URL serves chain {served}, which is neither Ethereum Mainnet nor Sepolia: no payment can be "
                   "verified.")
    return out


def network_name(chain_id: int) -> str:
    return NETWORK_NAMES.get(int(chain_id), f"chain {chain_id}")


def _endpoint_names(chain_id: int) -> Tuple[str, ...]:
    """Primary first. The fallback exists for Ethereum Mainnet only: never for Sepolia."""
    return ("primary", "fallback") if int(chain_id) == MAINNET_CHAIN_ID else ("primary",)


def _url_configured(name: str) -> bool:
    return bool((os.getenv(ENDPOINT_ENV_VARS[name]) or "").strip())


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------
def _init_provider(url: Optional[str]) -> Optional[Web3]:
    if is_test_environment():
        return None
    cleaned = (url or "").strip()
    if not cleaned:
        return None
    return Web3(Web3.HTTPProvider(cleaned, request_kwargs={"timeout": RPC_TIMEOUT_SECS}))


def _providers(names: Sequence[str] = ("primary", "fallback")) -> Dict[str, Optional[Web3]]:
    """Web3 clients for the named endpoints (no network I/O; only the endpoints asked for are built)."""
    return {name: _init_provider(os.getenv(ENDPOINT_ENV_VARS[name])) for name in names}


def _endpoint_key(name: str, w3: Web3) -> str:
    """In-memory cache key. Holds the URL but is never logged or returned."""
    return f"{name}|{getattr(getattr(w3, 'provider', None), 'endpoint_uri', '')}"


_endpoint_chain_cache: Dict[str, int] = {}
_wrong_network_logged: set = set()
_endpoint_down_until: Dict[str, float] = {}
_endpoint_state_lock = threading.Lock()


def _mark_endpoint_down(key: str) -> None:
    with _endpoint_state_lock:
        _endpoint_down_until[key] = time.monotonic() + RPC_ENDPOINT_RETRY_SECS


def _mark_endpoint_up(key: str) -> None:
    with _endpoint_state_lock:
        _endpoint_down_until.pop(key, None)


def _is_marked_down(key: str) -> bool:
    with _endpoint_state_lock:
        until = _endpoint_down_until.get(key)
    return until is not None and until > time.monotonic()


def _endpoint_chain_id(source_name: str, w3: Web3) -> Optional[int]:
    """The chain id the endpoint reports (eth_chainId), remembered per endpoint. None if unknown."""
    key = _endpoint_key(source_name, w3)
    if key in _endpoint_chain_cache:
        return _endpoint_chain_cache[key]
    try:
        served = int(w3.eth.chain_id)
    except Exception:
        return None  # not cached: asked again next time
    _endpoint_chain_cache[key] = served
    return served


def _log_wrong_network(source_name: str, served: Optional[int], wanted: int) -> None:
    """Logs once per endpoint: the setting name only, never the URL (it contains the API key)."""
    marker = (source_name, served, wanted)
    if marker in _wrong_network_logged:
        return
    _wrong_network_logged.add(marker)
    logger.error("[CONFIG] Ethereum RPC %s answers for chain %s, but this server takes payments on chain %s "
                 "(%s): it is not used. Check %s.", ENDPOINT_ENV_VARS.get(source_name, source_name), served,
                 wanted, network_name(wanted), ENDPOINT_ENV_VARS.get(source_name, source_name))


def _check_endpoint(name: str, w3: Web3, chain_id: int) -> Optional[str]:
    """None when the endpoint is reachable AND serves `chain_id`; otherwise a short, URL-free reason."""
    key = _endpoint_key(name, w3)
    try:
        if not w3.is_connected():
            _mark_endpoint_down(key)
            return "not reachable"
    except Exception as exc:
        _mark_endpoint_down(key)
        return f"not reachable ({type(exc).__name__})"
    served = _endpoint_chain_id(name, w3)
    if served is None:
        _mark_endpoint_down(key)
        return "chain id could not be read"
    if served != chain_id:
        _log_wrong_network(name, served, chain_id)
        return f"serves chain {served}, not {chain_id}"
    return None


def _require_expected_chain(target_chain_id: Optional[int]) -> int:
    """The chain to query: always this server's payment network. Asking for any other chain fails
    (there is no cross-network fallback, in either direction)."""
    expected = expected_chain_id()
    cid = expected if target_chain_id is None else int(target_chain_id)
    if cid != expected:
        raise EthereumRpcUnavailableError(
            f"This server verifies payments on {network_name(expected)} (chain {expected}) only, "
            f"not chain {cid}."
        )
    return cid


def _iter_usable_endpoints(chain_id: int, reasons: List[str]) -> Iterator[Tuple[Web3, str, str]]:
    """Yields (w3, source_label, cache_key) for each endpoint that is reachable and serves `chain_id`:
    RPC_URL first, then (Mainnet only) RPC_URL_FALLBACK. Endpoints that failed recently go last.
    Each endpoint is checked only when reached, so a healthy primary costs no fallback request.
    Every skipped endpoint adds a URL-free reason to `reasons`."""
    names = _endpoint_names(chain_id)
    provs = _providers(names)
    entries: List[Tuple[str, Web3]] = []
    for name in names:
        w3 = provs.get(name)
        if w3 is None:
            reasons.append(f"{ENDPOINT_ENV_VARS[name]} not configured")
        else:
            entries.append((name, w3))
    entries.sort(key=lambda e: _is_marked_down(_endpoint_key(e[0], e[1])))  # stable: primary stays first
    for name, w3 in entries:
        problem = _check_endpoint(name, w3, chain_id)
        if problem:
            reasons.append(f"{ENDPOINT_ENV_VARS[name]} {problem}")
            continue
        yield w3, f"rpc_{name}", _endpoint_key(name, w3)


def _unavailable(chain_id: int, reasons: List[str]) -> EthereumRpcUnavailableError:
    detail = "; ".join(reasons) if reasons else "no endpoint configured"
    return EthereumRpcUnavailableError(
        f"No verified Ethereum RPC endpoint for {network_name(chain_id)} (chain {chain_id}): {detail}"
    )


def get_w3_with_source(target_chain_id: Optional[int] = None) -> Tuple[Web3, str]:
    """
    Returns `(w3, rpc_source_label)` for this server's payment network: RPC_URL, or for Mainnet
    RPC_URL_FALLBACK when the primary is down. `target_chain_id` must be that network (or None).
    Raises EthereumRpcUnavailableError when no endpoint can be verified (fail closed).
    """
    cid = _require_expected_chain(target_chain_id)
    reasons: List[str] = []
    for w3, source, _key in _iter_usable_endpoints(cid, reasons):
        return w3, source
    raise _unavailable(cid, reasons)


def get_w3(target_chain_id: Optional[int] = None) -> Web3:
    w3, _ = get_w3_with_source(target_chain_id)
    return w3


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
def _health_shape(chain_id: int, primary: Dict[str, Any], fallback: Dict[str, Any]) -> Dict[str, Any]:
    connected = bool(primary.get("connected")) or (bool(fallback.get("enabled")) and bool(fallback.get("connected")))
    return {
        "network": network_name(chain_id),
        "chain_id": chain_id,
        "configured": bool(primary.get("configured")),
        "connected": connected,
        "primary": primary,
        "fallback": fallback,
    }


def _probe_endpoint(name: str, w3: Optional[Web3], chain_id: int) -> Dict[str, Any]:
    if w3 is None:
        return {"configured": False, "connected": False}
    problem = _check_endpoint(name, w3, chain_id)
    return {"configured": True, "connected": problem is None, "issue": problem}


def get_rpc_health_status() -> Dict[str, Any]:
    """Live probe of this server's payment-network endpoints (slow: up to RPC_TIMEOUT_SECS each).
    Prefer the cached variants below from request handlers. The Mainnet fallback is probed only when
    the network is Mainnet. Contains no URL."""
    cid = expected_chain_id()
    fallback_enabled = cid == MAINNET_CHAIN_ID
    if is_test_environment():
        return _health_shape(
            cid,
            {"configured": True, "connected": True},
            {"enabled": fallback_enabled, "configured": fallback_enabled, "connected": fallback_enabled},
        )

    provs = _providers(_endpoint_names(cid))
    primary = _probe_endpoint("primary", provs.get("primary"), cid)
    if fallback_enabled:
        fallback = {"enabled": True, **_probe_endpoint("fallback", provs.get("fallback"), cid)}
    else:
        # Sepolia: the fallback is never contacted (it is a Mainnet endpoint).
        fallback = {"enabled": False, "configured": _url_configured("fallback"), "connected": False}
    return _health_shape(cid, primary, fallback)


# ---------------------------------------------------------------------------
# Cached health (stale-while-revalidate) so polled endpoints never block on RPC.
# ---------------------------------------------------------------------------
RPC_HEALTH_TTL_SECS = 30.0
_rpc_health_cache: Dict[str, Any] = {"at": 0.0, "value": None}
_rpc_health_lock = threading.Lock()
_rpc_health_refreshing = threading.Event()


def _refresh_rpc_health() -> Dict[str, Any]:
    try:
        value = get_rpc_health_status()
        with _rpc_health_lock:
            _rpc_health_cache["value"] = value
            _rpc_health_cache["at"] = time.monotonic()
        return value
    finally:
        _rpc_health_refreshing.clear()


def _configured_only_status() -> Dict[str, Any]:
    """Cheap placeholder used before the first probe finishes (no network I/O)."""
    if is_test_environment():
        return get_rpc_health_status()
    cid = expected_chain_id()
    fallback_enabled = cid == MAINNET_CHAIN_ID
    status = _health_shape(
        cid,
        {"configured": _url_configured("primary"), "connected": False},
        {"enabled": fallback_enabled, "configured": _url_configured("fallback"), "connected": False},
    )
    status["checking"] = True
    return status


def get_cached_rpc_health_status(block_if_empty: bool = False) -> Dict[str, Any]:
    """Returns the last RPC health result, refreshing it in the background once it is older
    than RPC_HEALTH_TTL_SECS. Never blocks on the network unless `block_if_empty` is True and
    there is no result yet."""
    if is_test_environment():
        return get_rpc_health_status()

    # Read the cache and claim the single "refresher" slot atomically, so two requests arriving at
    # the same instant can never both start a probe.
    with _rpc_health_lock:
        cached = _rpc_health_cache["value"]
        age = time.monotonic() - _rpc_health_cache["at"]
        if cached is not None and age < RPC_HEALTH_TTL_SECS:
            return cached
        claimed = not _rpc_health_refreshing.is_set()
        if claimed:
            _rpc_health_refreshing.set()

    if claimed and cached is None and block_if_empty:
        return _refresh_rpc_health()
    if claimed:
        # Stale or empty: one background refresh, answer immediately.
        threading.Thread(target=_refresh_rpc_health, name="rpc-health-refresh", daemon=True).start()
    return cached if cached is not None else _configured_only_status()


def peek_rpc_health_status() -> Dict[str, Any]:
    """Last known RPC health WITHOUT any network call or refresh. For endpoints that every visitor
    polls (/api/health): reporting status must not cost an RPC request. The admin dashboard
    (get_cached_rpc_health_status) and startup are what actually probe."""
    if is_test_environment():
        return get_rpc_health_status()
    with _rpc_health_lock:
        cached = _rpc_health_cache["value"]
    return cached if cached is not None else _configured_only_status()


# ---------------------------------------------------------------------------
# Payment verification
# ---------------------------------------------------------------------------
def _mainnet_confirmations() -> int:
    """Blocks a Mainnet payment must be buried under before it counts (1 = the block itself)."""
    try:
        return max(1, min(12, int(os.getenv("PAYMENT_MAINNET_CONFIRMATIONS", "3"))))
    except ValueError:
        return 3


def _tx_chain_mismatch(tx: Any, cid: int) -> Optional[int]:
    """The chain id the transaction itself was signed for (EIP-155), when it is not `cid`."""
    raw = tx.get("chainId") if hasattr(tx, "get") else None
    if raw is None:
        return None  # legacy pre-EIP-155 transaction: the endpoint's verified chain decides
    try:
        signed_for = int(raw, 16) if isinstance(raw, str) else int(raw)
    except (TypeError, ValueError):
        return -1
    return signed_for if signed_for != cid else None


def verify_onchain_payment_transaction(
    tx_hash: str,
    chain_id: Optional[int] = None,
    expected_sender: Optional[str] = None,
    expected_recipient: Optional[str] = None,
    allowed_chain_ids: Optional[List[int]] = None,
    allowed_senders: Optional[List[str]] = None,
    allowed_recipients: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Authoritatively queries this server's payment-network RPC endpoint to verify a transaction.
    Returns authoritative payment verification details without trusting client input.

    Enforces all of:
    - the transaction's chain is this server's payment network (from the environment), and is among
      `allowed_chain_ids` when given,
    - the endpoint really serves that chain (eth_chainId),
    - on-chain transaction success (status == 1),
    - sender matches expected authenticated user wallet,
    - recipient matches server-controlled authorized payment destination,
    - Mainnet confirmations.
    Fails closed if the expected authorized recipient is missing or invalid, or if no endpoint of the
    payment network can be verified (EthereumRpcUnavailableError).
    """
    raw_hash = (tx_hash or "").strip()
    if not re.match(r"^0x[a-fA-F0-9]{64}$", raw_hash):
        raise ValueError("Invalid Ethereum transaction hash format (expected 0x followed by 64 hex characters)")

    # Fail closed if authorized recipient destination is missing or invalid
    if not expected_recipient or not Web3.is_address(expected_recipient):
        raise ValueError("Authorized payment destination is missing or invalid; verification rejected.")
    norm_expected_recipient = Web3.to_checksum_address(expected_recipient)
    # The treasury address, plus (for a short while after the admin changes it) the previous one.
    recipient_ok = {norm_expected_recipient.lower()}
    for extra in allowed_recipients or []:
        if extra and Web3.is_address(extra):
            recipient_ok.add(str(extra).lower())

    norm_expected_sender: Optional[str] = None
    if expected_sender:
        if not Web3.is_address(expected_sender):
            raise ValueError(f"Invalid expected sender wallet address: {expected_sender}")
        norm_expected_sender = Web3.to_checksum_address(expected_sender)

    # Any of the member's active linked wallets may pay (a member who signs in with a second
    # linked wallet pays from that wallet, not necessarily the primary one).
    sender_ok = set()
    if norm_expected_sender:
        sender_ok.add(norm_expected_sender.lower())
    for extra in allowed_senders or []:
        if extra and Web3.is_address(extra):
            sender_ok.add(str(extra).lower())

    # The network comes from the server environment. A caller (or the browser behind it) asking for
    # another chain is refused here, independently of the routes' own check.
    expected = expected_chain_id()
    cid = int(chain_id) if chain_id else expected
    allowed = [int(c) for c in allowed_chain_ids] if allowed_chain_ids is not None else [expected]
    if cid != expected or cid not in allowed:
        return {
            "verified": False,
            "status": "failed",
            "reason": (f"Transaction chain {cid} is not this server's payment network "
                       f"({network_name(expected)}, chain {expected})"),
            "transaction_reference": raw_hash,
            "chain_id": cid,
            "verification_source": "ethereum_rpc",
        }

    reasons: List[str] = []
    for w3, rpc_source, key in _iter_usable_endpoints(cid, reasons):
        try:
            result = _verify_on_endpoint(
                w3, rpc_source, raw_hash, cid,
                sender_ok, recipient_ok, norm_expected_sender, norm_expected_recipient,
            )
        except _EndpointQueryError as exc:
            # The endpoint answered eth_chainId but failed during the lookup: try the next one
            # (the Mainnet fallback), never an endpoint of another network.
            _mark_endpoint_down(key)
            reasons.append(f"{rpc_source} query failed ({exc})")
            logger.warning("[RPC] %s failed while verifying %s (%s); trying the next endpoint",
                           rpc_source, raw_hash, exc)
            continue
        _mark_endpoint_up(key)
        return result
    raise _unavailable(cid, reasons)


def _verify_on_endpoint(
    w3: Web3,
    rpc_source: str,
    raw_hash: str,
    cid: int,
    sender_ok: set,
    recipient_ok: set,
    norm_expected_sender: Optional[str],
    norm_expected_recipient: str,
) -> Dict[str, Any]:
    """One complete verification against ONE endpoint (so receipt, transaction and head block all come
    from the same node). Raises _EndpointQueryError when the endpoint fails mid-way."""
    try:
        return _verify_on_endpoint_inner(
            w3, rpc_source, raw_hash, cid, sender_ok, recipient_ok, norm_expected_sender, norm_expected_recipient
        )
    except _EndpointQueryError:
        raise
    except Exception as exc:
        # Only the exception class: its text can contain the endpoint URL (and API key).
        raise _EndpointQueryError(type(exc).__name__) from exc


def _verify_on_endpoint_inner(
    w3: Web3,
    rpc_source: str,
    raw_hash: str,
    cid: int,
    sender_ok: set,
    recipient_ok: set,
    norm_expected_sender: Optional[str],
    norm_expected_recipient: str,
) -> Dict[str, Any]:
    network_label = "sepolia" if cid == SEPOLIA_CHAIN_ID else "ethereum"

    def _wrong_chain(signed_for: int, sender: Optional[str], recipient: Optional[str]) -> Dict[str, Any]:
        return {
            "verified": False,
            "status": "failed",
            "reason": f"Transaction was signed for chain {signed_for}, not {cid}",
            "transaction_reference": raw_hash,
            "wallet_address": sender,
            "recipient_address": recipient,
            "chain_id": cid,
            "verification_source": rpc_source,
        }

    # Check receipt first for confirmation and status. "Not found" is an answer (not mined yet);
    # any other error is an endpoint failure and moves on to the next endpoint.
    try:
        receipt = w3.eth.get_transaction_receipt(raw_hash)
    except TransactionNotFound:
        receipt = None

    if receipt is None:
        try:
            tx = w3.eth.get_transaction(raw_hash)
        except TransactionNotFound:
            tx = None

        if tx is None:
            return {
                "verified": False,
                "status": "pending",
                "reason": "Transaction not found or not yet propagated",
                "transaction_reference": raw_hash,
                "chain_id": cid,
                "verification_source": rpc_source,
            }

        sender = Web3.to_checksum_address(tx["from"]) if tx.get("from") else None
        recipient = Web3.to_checksum_address(tx["to"]) if tx.get("to") else None
        val_wei = int(tx.get("value", 0))

        signed_for = _tx_chain_mismatch(tx, cid)
        if signed_for is not None:
            return _wrong_chain(signed_for, sender, recipient)

        # Early check even when pending: if sender or recipient mismatch, fail immediately
        if sender_ok and sender and sender.lower() not in sender_ok:
            return {
                "verified": False,
                "status": "failed",
                "reason": f"Sender mismatch (expected {norm_expected_sender}, found {sender})",
                "transaction_reference": raw_hash,
                "wallet_address": sender,
                "recipient_address": recipient,
                "chain_id": cid,
                "verification_source": rpc_source,
            }
        # A contract-creation tx (to=None) can never pay the authorized destination, so it
        # fails immediately too, exactly like the mined-path check below.
        if not recipient or recipient.lower() not in recipient_ok:
            return {
                "verified": False,
                "status": "failed",
                "reason": f"Recipient mismatch (expected {norm_expected_recipient}, found {recipient})",
                "transaction_reference": raw_hash,
                "wallet_address": sender,
                "recipient_address": recipient,
                "chain_id": cid,
                "verification_source": rpc_source,
            }

        return {
            "verified": False,
            "status": "pending",
            "reason": "Transaction pending confirmation on-chain",
            "transaction_reference": raw_hash,
            "wallet_address": sender,
            "recipient_address": recipient,
            "amount_atomic": str(val_wei),
            "amount_formatted": str(Web3.from_wei(val_wei, "ether")),
            "currency": "ETH",
            "network": network_label,
            "chain_id": cid,
            "verification_source": rpc_source,
        }

    status_code = int(receipt.get("status", 0))
    block_num = int(receipt.get("blockNumber", 0))

    tx = w3.eth.get_transaction(raw_hash)
    sender = Web3.to_checksum_address(tx["from"]) if tx.get("from") else None
    recipient = Web3.to_checksum_address(tx["to"]) if tx.get("to") else None
    val_wei = int(tx.get("value", 0))

    # 0. The transaction must have been signed for this network (EIP-155 chain id)
    signed_for = _tx_chain_mismatch(tx, cid)
    if signed_for is not None:
        result = _wrong_chain(signed_for, sender, recipient)
        result["block_number"] = block_num
        return result

    # 1. Verify sender
    if not sender or (sender_ok and sender.lower() not in sender_ok):
        return {
            "verified": False,
            "status": "failed",
            "reason": f"Sender mismatch (expected {norm_expected_sender}, found {sender})",
            "transaction_reference": raw_hash,
            "wallet_address": sender,
            "recipient_address": recipient,
            "chain_id": cid,
            "block_number": block_num,
            "verification_source": rpc_source,
        }

    # 2. Verify recipient matches authorized destination
    if not recipient or recipient.lower() not in recipient_ok:
        return {
            "verified": False,
            "status": "failed",
            "reason": f"Recipient mismatch (expected {norm_expected_recipient}, found {recipient})",
            "transaction_reference": raw_hash,
            "wallet_address": sender,
            "recipient_address": recipient,
            "chain_id": cid,
            "block_number": block_num,
            "verification_source": rpc_source,
        }

    # 3. Verify on-chain success
    if status_code == 0:
        return {
            "verified": False,
            "status": "failed",
            "reason": "Transaction reverted on-chain",
            "transaction_reference": raw_hash,
            "wallet_address": sender,
            "recipient_address": recipient,
            "chain_id": cid,
            "block_number": block_num,
            "verification_source": rpc_source,
        }

    # Real money (Ethereum Mainnet): wait until the block is a few blocks deep, because the newest
    # block is occasionally replaced. Test networks (Sepolia) need only the first confirmation.
    if cid == MAINNET_CHAIN_ID:
        need = _mainnet_confirmations()
        if need > 1:
            head = int(w3.eth.block_number)
            have = max(0, head - block_num + 1)
            if have < need:
                return {
                    "verified": False,
                    "status": "pending",
                    "reason": f"Waiting for network confirmations ({have}/{need})",
                    "transaction_reference": raw_hash,
                    "wallet_address": sender,
                    "recipient_address": recipient,
                    "amount_atomic": str(val_wei),
                    "chain_id": cid,
                    "block_number": block_num,
                    "confirmations": have,
                    "required_confirmations": need,
                    "verification_source": rpc_source,
                }

    return {
        "verified": True,
        "status": "verified",
        "wallet_address": sender,
        "recipient_address": recipient,
        "amount_atomic": str(val_wei),
        "amount_formatted": str(Web3.from_wei(val_wei, "ether")),
        "currency": "ETH",
        "network": network_label,
        "chain_id": cid,
        "block_number": block_num,
        "transaction_reference": raw_hash,
        "verification_source": rpc_source,
    }
