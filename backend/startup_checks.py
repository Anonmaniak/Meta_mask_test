"""
Startup security self-check.

Runs once when the server boots and prints clear `[SECURITY]` warnings to the server log for things that are
easy to get wrong and dangerous to leave: weak admin credentials, secrets this application never uses (they
only add risk if the environment ever leaks), and an ignored short break-glass token.

It only reports NAMES and reasons - it never prints a secret value.
"""

import os
import re
from typing import List

import admin_auth

# Secrets that older versions of this project used. The current application never reads them, so having them in
# the environment can only hurt (anyone who sees the environment gets a wallet key / database login for nothing).
_UNUSED_SECRET_NAMES = ("MONGO_URL", "MONGODB_URI", "MONGO_URI")
_PRIVATE_KEY_NAME = re.compile(r"(^|_)PRIVATE_KEY$", re.IGNORECASE)

# Settings that now live ONLY in the Admin console (/Admin456) and the database. Environment values are ignored.
_ADMIN_CONSOLE_ONLY_VARS = ("AUTHORIZED_PAYMENT_DESTINATION", "PLATFORM_ENTRY_FEE_USD")

# Old RPC / network settings. Replaced by exactly two variables, RPC_URL and RPC_URL_FALLBACK; the payment
# network itself is the chain RPC_URL really serves (Sepolia only where ALLOW_TESTNET_PAYMENTS also permits it).
_OBSOLETE_RPC_VARS = ("RPC_URL_MAINNET", "RPC_URL_MAINNET_FALLBACK", "RPC_URL_SEPOLIA", "EXPECTED_CHAIN_ID")


def collect_warnings() -> List[str]:
    warnings: List[str] = []

    raw_id = (os.getenv("ADMIN_LOGIN_ID") or "").strip()
    raw_pw = os.getenv("ADMIN_LOGIN_PASSWORD") or ""
    if raw_id or raw_pw:
        problems = admin_auth.credential_problems()
        if problems:
            warnings.append(
                "Admin login is DISABLED because the configured credentials are too weak: "
                + "; ".join(problems)
                + ". Run `python generate_admin_credentials.py` and set the new values."
            )

    for name in sorted(os.environ):
        if _PRIVATE_KEY_NAME.search(name) and (os.environ.get(name) or "").strip():
            warnings.append(
                f"{name} is set but this application never uses a wallet private key. "
                "Remove it from the environment and treat that key as exposed."
            )
    for name in _UNUSED_SECRET_NAMES:
        if (os.environ.get(name) or "").strip():
            warnings.append(
                f"{name} is set but this application does not use MongoDB. "
                "Remove it and revoke that database login."
            )

    for name in _ADMIN_CONSOLE_ONLY_VARS:
        if (os.environ.get(name) or "").strip():
            warnings.append(
                f"{name} is set but is IGNORED: this setting is now managed only in the Admin console (/Admin456). "
                "Remove it from the environment so nobody thinks it has an effect."
            )

    for name in _OBSOLETE_RPC_VARS:
        if (os.environ.get(name) or "").strip():
            warnings.append(
                f"{name} is set but is IGNORED. Use RPC_URL (this server's payment network: Mainnet on "
                "production, Sepolia on staging) and, for Mainnet only, RPC_URL_FALLBACK. Remove it."
            )
    if not (os.getenv("RPC_URL") or "").strip():
        warnings.append(
            "RPC_URL is not set: no payment can be verified (payments stay pending). Set it to an Ethereum "
            "Mainnet endpoint on production, or a Sepolia endpoint on staging."
        )

    token = (os.getenv("ADMIN_TOKEN") or "").strip()
    if token and len(token) < 24:
        warnings.append("ADMIN_TOKEN is shorter than 24 characters, so it is ignored. Use a long random value or unset it.")

    if os.getenv("ENABLE_API_DOCS", "").strip().lower() in ("1", "true", "yes") and os.getenv("RENDER"):
        warnings.append("ENABLE_API_DOCS is on: /docs and /openapi.json publicly list every endpoint. Remove it on Render.")

    import origin_policy

    import eth_rpc

    # The network is decided by the chain RPC_URL really serves; flag the setups that are inconsistent.
    warnings.extend(eth_rpc.payment_network_problems())
    if origin_policy.is_production_env() and os.getenv("ALLOW_TESTNET_PAYMENTS", "").strip().lower() in ("1", "true", "yes") \
            and eth_rpc.detected_rpc_chain_id() is None:
        warnings.append(
            "ALLOW_TESTNET_PAYMENTS is on. It has an effect only if RPC_URL is a Sepolia endpoint, and then this server "
            "takes Sepolia (free test ETH) payments ONLY. Use it ONLY on a staging server with its own database."
        )
    return warnings


def payment_config_notes() -> List[str]:
    """Reads the live Admin-console settings and reports anything that stops payments from working."""
    notes: List[str] = []
    try:
        import platform_db

        platform_db.ensure_platform_tables()
        if not platform_db.get_authorized_payment_destination():
            notes.append(
                "No payment destination wallet is set, so paid membership/groups cannot be paid. "
                "Open /Admin456 -> Platform Settings and set the Treasury Destination Address."
            )
        import eth_rpc

        cid = platform_db.get_active_chain_id()
        served = eth_rpc.detected_rpc_chain_id()
        served_txt = f"RPC_URL serves chain {served}" if served is not None else "RPC_URL chain not known yet"
        if cid == platform_db.SEPOLIA_CHAIN_ID:
            notes.append(
                f"Payment network: Sepolia (chain 11155111, test network) because {served_txt} and test payments "
                "are permitted here. Real-ETH (Mainnet) payments are NOT accepted. RPC_URL_FALLBACK is never used."
            )
        else:
            notes.append(
                f"Payment network: Ethereum Mainnet (chain 1); {served_txt}. Only real Mainnet ETH payments are "
                "accepted; Sepolia payments and Sepolia memberships never count. RPC_URL and RPC_URL_FALLBACK must "
                "both be Mainnet endpoints."
            )
    except Exception as exc:  # never block startup
        notes.append(f"Could not read payment settings: {exc}")
    return notes


def log_security_report() -> List[str]:
    warnings = collect_warnings()
    for n in payment_config_notes():
        print(f"[CONFIG] {n}")
    if not warnings:
        print("[SECURITY] Startup self-check passed.")
    for w in warnings:
        print(f"[SECURITY][WARN] {w}")
    return warnings