"""
What this server process is using right now: memory, CPU time, database pool waits.

Shown to admins in /api/platform/admin/overview ("server" block) and read by the load-test tool
(loadtest_members.py) to measure a real deployment (for example Render Free: 0.1 CPU, 512 MB) without
access to the hosting dashboard. Read-only; never affects behaviour.
"""
import os
import time
from typing import Any, Dict, Optional

_STARTED = time.monotonic()


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return None


def _rss_mb() -> Optional[float]:
    """Resident memory of this process (Linux /proc), in MB."""
    raw = _read("/proc/self/status")
    if not raw:
        return None
    for line in raw.splitlines():
        if line.startswith("VmRSS:"):
            try:
                return round(int(line.split()[1]) / 1024, 1)
            except (IndexError, ValueError):
                return None
    return None


def _peak_rss_mb() -> Optional[float]:
    raw = _read("/proc/self/status")
    if not raw:
        return None
    for line in raw.splitlines():
        if line.startswith("VmHWM:"):
            try:
                return round(int(line.split()[1]) / 1024, 1)
            except (IndexError, ValueError):
                return None
    return None


def _container_memory_mb() -> Optional[float]:
    """Memory the container is charged for (what the plan's limit is enforced against), in MB."""
    for path in ("/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory/memory.usage_in_bytes"):
        raw = _read(path)
        if raw and raw.isdigit():
            return round(int(raw) / (1024 * 1024), 1)
    return None


def process_stats() -> Dict[str, Any]:
    t = os.times()
    import capacity
    import chat_db

    cap = capacity.get_capacity()
    return {
        "pid": os.getpid(),
        "uptime_secs": round(time.monotonic() - _STARTED, 1),
        "cpu_secs": round(t.user + t.system, 2),
        "rss_mb": _rss_mb(),
        "peak_rss_mb": _peak_rss_mb(),
        "container_memory_mb": _container_memory_mb(),
        "detected_cpu_cores": cap.get("detected_cpu_cores"),
        "detected_memory_mb": cap.get("detected_memory_mb"),
        "max_online_users": cap["max_online_users"] if cap.get("enforced") else None,
        "capacity_source": cap.get("source"),
        "db_pool": chat_db.pool_stats(),
    }
