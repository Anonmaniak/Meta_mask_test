"""
Read-Only Ethereum RPC Payment Verification Service (Mainnet & Sepolia).

Security Guarantees:
- Zero server-side private keys (no signing or escrow wallet on backend).
- Membership payments are verified from the transaction receipt on-chain (status, recipient, sender,
  amount, chain, confirmations); the browser's word is never trusted.
- Web3 HTTPProvider with automatic Mainnet fallback and clean timeout/error handling.
"""

import os
import re
import sys
import threading
import time
import logging
from typing import Optional, Dict, Any, List, Tuple
from web3 import Web3

logger = logging.getLogger("zyphra.eth_rpc")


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
    """Raised when no configured Ethereum RPC endpoint can serve a balance query."""


def _init_provider(url: Optional[str]) -> Optional[Web3]:
    if is_test_environment():
        return None
    cleaned = (url or "").strip()
    if not cleaned:
        return None
    return Web3(Web3.HTTPProvider(cleaned, request_kwargs={"timeout": 10}))


def _providers() -> Dict[str, Optional[Web3]]:
    return {
        "mainnet_primary": _init_provider(os.getenv("RPC_URL_MAINNET")),
        "mainnet_fallback": _init_provider(os.getenv("RPC_URL_MAINNET_FALLBACK")),
        "sepolia": _init_provider(os.getenv("RPC_URL_SEPOLIA")),
        "legacy": _init_provider(os.getenv("RPC_URL")),
    }


def get_w3_with_source(target_chain_id: int = 1) -> Tuple[Web3, str]:
    """
    Returns `(w3, rpc_source_label)` for the requested EVM `target_chain_id`.
    Supports Ethereum Mainnet (1) with automatic fallback and Sepolia Testnet (11155111).
    """
    cid = int(target_chain_id or 1)
    provs = _providers()

    if cid == 1:
        candidates = [
            ("mainnet_primary", provs["mainnet_primary"]),
            ("mainnet_fallback", provs["mainnet_fallback"]),
            ("legacy_rpc", provs["legacy"]),
        ]
    elif cid == 11155111:
        candidates = [
            ("sepolia_rpc", provs["sepolia"]),
            ("legacy_rpc", provs["legacy"]),
        ]
    else:
        candidates = [
            ("legacy_rpc", provs["legacy"]),
            ("mainnet_primary", provs["mainnet_primary"]),
            ("sepolia_rpc", provs["sepolia"]),
        ]

    last_err: Optional[Exception] = None
    for source_name, w3 in candidates:
        if w3 is None:
            continue
        try:
            if not w3.is_connected():
                continue
        except Exception as exc:
            last_err = exc
            continue
        if cid in (1, 11155111):
            # The endpoint must really serve the requested network. A Sepolia URL pasted into
            # RPC_URL_MAINNET (or a Sepolia RPC_URL used as the Mainnet fallback) would otherwise
            # verify free test-network transactions as real Mainnet payments.
            served = _endpoint_chain_id(source_name, w3)
            if served != cid:
                last_err = RuntimeError(f"{source_name} serves chain {served}, not {cid}")
                _log_wrong_network(source_name, served, cid)
                continue
        return w3, source_name

    detail = f" ({last_err})" if last_err else ""
    raise EthereumRpcUnavailableError(
        f"No active Ethereum RPC provider available for chain_id={cid}{detail}"
    )


_endpoint_chain_cache: Dict[str, int] = {}
_wrong_network_logged: set = set()


def _endpoint_chain_id(source_name: str, w3: Web3) -> Optional[int]:
    """The chain id the endpoint reports (eth_chainId), remembered per endpoint. None if unknown."""
    key = f"{source_name}|{getattr(getattr(w3, 'provider', None), 'endpoint_uri', '')}"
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
    logger.error("[CONFIG] Ethereum RPC %s answers for chain %s, but chain %s was needed: it is not "
                 "used for these payments. Check the RPC_URL_* settings.", source_name, served, wanted)


def get_w3(target_chain_id: int = 1) -> Web3:
    w3, _ = get_w3_with_source(target_chain_id)
    return w3


def get_rpc_health_status() -> Dict[str, Any]:
    """Live probe of every configured RPC (slow: up to 10 s per provider). Prefer the
    cached variant below from request handlers."""
    if is_test_environment():
        return {
            "mainnet": {"configured": True, "connected": True},
            "sepolia": {"configured": True, "connected": True},
        }

    provs = _providers()
    mainnet_configured = bool(
        provs["mainnet_primary"] or provs["mainnet_fallback"] or provs["legacy"]
    )
    sepolia_configured = bool(provs["sepolia"] or provs["legacy"])

    mainnet_connected = False
    sepolia_connected = False
    if mainnet_configured:
        try:
            mainnet_connected = get_w3(1).is_connected()
        except Exception:
            mainnet_connected = False
    if sepolia_configured:
        try:
            sepolia_connected = get_w3(11155111).is_connected()
        except Exception:
            sepolia_connected = False

    return {
        "mainnet": {
            "configured": mainnet_configured,
            "connected": mainnet_connected,
        },
        "sepolia": {
            "configured": sepolia_configured,
            "connected": sepolia_connected,
        },
    }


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
    mainnet_configured = bool(
        (os.getenv("RPC_URL_MAINNET") or "").strip()
        or (os.getenv("RPC_URL_MAINNET_FALLBACK") or "").strip()
        or (os.getenv("RPC_URL") or "").strip()
    )
    sepolia_configured = bool(
        (os.getenv("RPC_URL_SEPOLIA") or "").strip() or (os.getenv("RPC_URL") or "").strip()
    )
    return {
        "mainnet": {"configured": mainnet_configured, "connected": False, "checking": True},
        "sepolia": {"configured": sepolia_configured, "connected": False, "checking": True},
    }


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


def _mainnet_confirmations() -> int:
    """Blocks a Mainnet payment must be buried under before it counts (1 = the block itself)."""
    try:
        return max(1, min(12, int(os.getenv("PAYMENT_MAINNET_CONFIRMATIONS", "3"))))
    except ValueError:
        return 3


def verify_onchain_payment_transaction(
    tx_hash: str,
    chain_id: int = 1,
    expected_sender: Optional[str] = None,
    expected_recipient: Optional[str] = None,
    allowed_chain_ids: Optional[List[int]] = None,
    allowed_senders: Optional[List[str]] = None,
    allowed_recipients: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Authoritatively queries the configured Ethereum RPC node to verify a transaction.
    Returns authoritative payment verification details without trusting client input.

    Enforces all of:
    - on-chain transaction success (status == 1),
    - sender matches expected authenticated user wallet,
    - recipient matches server-controlled authorized payment destination,
    - network chain_id is among allowed chains.
    Fails closed if the expected authorized recipient is missing or invalid.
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

    cid = int(chain_id or 1)
    allowed = list(allowed_chain_ids) if allowed_chain_ids is not None else [1, 11155111]
    if cid not in allowed:
        return {
            "verified": False,
            "status": "failed",
            "reason": f"Transaction chain {cid} is not an allowed payment network (allowed: {allowed})",
            "transaction_reference": raw_hash,
            "chain_id": cid,
            "verification_source": "ethereum_rpc",
        }

    w3, rpc_source = get_w3_with_source(cid)

    try:
        # Check receipt first for confirmation and status
        receipt = None
        try:
            receipt = w3.eth.get_transaction_receipt(raw_hash)
        except Exception:
            receipt = None

        if receipt is None:
            tx = None
            try:
                tx = w3.eth.get_transaction(raw_hash)
            except Exception:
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
                "network": "sepolia" if cid == 11155111 else "ethereum",
                "chain_id": cid,
                "verification_source": rpc_source,
            }

        status_code = int(receipt.get("status", 0))
        block_num = int(receipt.get("blockNumber", 0))

        tx = w3.eth.get_transaction(raw_hash)
        sender = Web3.to_checksum_address(tx["from"]) if tx.get("from") else None
        recipient = Web3.to_checksum_address(tx["to"]) if tx.get("to") else None
        val_wei = int(tx.get("value", 0))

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
        if cid == 1:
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

        network_name = "sepolia" if cid == 11155111 else "ethereum"
        return {
            "verified": True,
            "status": "verified",
            "wallet_address": sender,
            "recipient_address": recipient,
            "amount_atomic": str(val_wei),
            "amount_formatted": str(Web3.from_wei(val_wei, "ether")),
            "currency": "ETH",
            "network": network_name,
            "chain_id": cid,
            "block_number": block_num,
            "transaction_reference": raw_hash,
            "verification_source": rpc_source,
        }
    except EthereumRpcUnavailableError:
        raise
    except Exception as exc:
        raise EthereumRpcUnavailableError(f"RPC query error for transaction {raw_hash}: {exc}") from exc