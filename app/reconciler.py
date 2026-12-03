"""Background reconciliation loop for tunnel expiry, PID liveness, orphan cleanup, and DB pruning."""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
import signal
from typing import Any

from app.config import Settings
from app.db import (
    close_url_history,
    list_tunnels,
    prune_old_records,
    record_audit_event,
    update_tunnel,
    utc_now_iso,
)
from app.process import ConflictError, TunnelProcessManager

logger = logging.getLogger(__name__)


def _extract_target_url_from_args(args: list[str]) -> str | None:
    """Extract the target URL from '--url <val>' or '--url=<val>' CLI arguments."""
    for i, arg in enumerate(args):
        if arg == "--url" and i + 1 < len(args):
            return args[i + 1]
        if arg.startswith("--url="):
            return arg[len("--url=") :] or None
    return None


def _iter_proc_cloudflared(cloudflared_bin: str) -> list[tuple[int, list[str], str]]:
    """Return (pid, args, cmdline) for all running cloudflared Quick Tunnel processes in /proc."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []

    bin_name = Path(cloudflared_bin).name or "cloudflared"
    self_pid = os.getpid()
    matches: list[tuple[int, list[str], str]] = []

    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return []

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == self_pid:
            continue
        cmdline_path = entry / "cmdline"
        try:
            raw = cmdline_path.read_bytes()
        except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
            continue
        if not raw:
            continue
        args = [part for part in raw.decode("utf-8", errors="replace").split("\x00") if part]
        if not args:
            continue
        cmdline = " ".join(args)
        exe_name = Path(args[0]).name
        is_cloudflared = exe_name == bin_name or "cloudflared" in exe_name
        if is_cloudflared and "tunnel --url" in cmdline:
            matches.append((pid, args, cmdline))

    matches.sort(key=lambda item: item[0])
    return matches


def _find_orphan_cloudflared_pids(
    active_pids: set[int],
    cloudflared_bin: str,
    log_dir: str | Path | None = None,
) -> list[tuple[int, str]]:
    """Scan /proc for dashboard-owned cloudflared Quick Tunnel processes not in active_pids."""
    resolved_log_dir = str(Path(log_dir).resolve()) if log_dir is not None else None
    orphans: list[tuple[int, str]] = []
    for pid, _args, cmdline in _iter_proc_cloudflared(cloudflared_bin):
        if pid in active_pids:
            continue
        if resolved_log_dir is not None and resolved_log_dir not in cmdline:
            continue
        orphans.append((pid, cmdline))
    return orphans


def scan_os_cloudflared_processes(
    cloudflared_bin: str, db_path: str | Path
) -> list[dict[str, Any]]:
    """Scan /proc for cloudflared Quick Tunnel processes and match against DB tunnels."""
    tunnels = list_tunnels(db_path)
    pid_to_tunnel = {
        t["pid"]: t for t in tunnels if t.get("pid") is not None
    }
    results: list[dict[str, Any]] = []
    for pid, args, cmdline in _iter_proc_cloudflared(cloudflared_bin):
        tunnel = pid_to_tunnel.get(pid)
        results.append(
            {
                "pid": pid,
                "target_url": _extract_target_url_from_args(args),
                "cmdline": cmdline,
                "tracked": tunnel is not None,
                "tunnel_id": tunnel["id"] if tunnel is not None else None,
                "tunnel_name": tunnel["name"] if tunnel is not None else None,
            }
        )
    return results


async def reconcile_once(
    settings: Settings,
    process_manager: TunnelProcessManager,
    db_path: str | Path | None = None,
) -> dict[str, int]:
    """Run a single reconciliation pass over tunnels, OS processes, and old DB records."""
    effective_db = db_path if db_path is not None else settings.db_path
    now = utc_now_iso()

    expired_count = 0
    dead_count = 0
    orphan_count = 0

    # 1. Stop expired tunnels whose desired_state is 'running'.
    tunnels = list_tunnels(effective_db)
    for tunnel in tunnels:
        if tunnel["desired_state"] == "running" and tunnel["expires_at"] < now:
            tid = tunnel["id"]
            try:
                await process_manager.stop_tunnel(tid)
                record_audit_event(
                    effective_db,
                    action="expired",
                    tunnel_id=tid,
                    detail=f"Tunnel expired at {tunnel['expires_at']}",
                )
                expired_count += 1
            except ConflictError:
                logger.debug(
                    "Skipping expiry stop for tunnel %s; operation in progress", tid
                )
            except Exception:
                logger.exception("Failed to stop expired tunnel %s", tid)

    # 2. Check PID liveness for tunnels that should be running.
    tunnels = list_tunnels(effective_db)
    active_pids: set[int] = set()
    for tunnel in tunnels:
        pid = tunnel.get("pid")
        if pid is None:
            continue
        if tunnel["desired_state"] == "running":
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                tid = tunnel["id"]
                logger.warning(
                    "Tunnel %s process pid=%s exited unexpectedly", tid, pid
                )
                update_tunnel(
                    effective_db,
                    tid,
                    actual_state="error",
                    last_error="process exited",
                    pid=None,
                )
                close_url_history(effective_db, tid)
                record_audit_event(
                    effective_db,
                    action="process_exited",
                    tunnel_id=tid,
                    detail=f"PID {pid} no longer running",
                )
                dead_count += 1
                continue
            except PermissionError:
                active_pids.add(pid)
                continue
            active_pids.add(pid)
        elif tunnel["actual_state"] in ("starting", "running"):
            active_pids.add(pid)

    # 3. Kill orphan cloudflared Quick Tunnel processes not in active_pids.
    for pid, cmdline in _find_orphan_cloudflared_pids(
        active_pids, settings.cloudflared_bin, settings.log_dir
    ):
        logger.warning(
            "Killing orphan cloudflared process pid=%s cmdline=%r", pid, cmdline
        )
        try:
            os.kill(pid, signal.SIGTERM)
            orphan_count += 1
        except (ProcessLookupError, PermissionError) as exc:
            logger.debug("Could not kill orphan pid=%s: %s", pid, exc)

    # 4. Prune old url_history (>7d) and audit_events (>30d).
    pruned_history, pruned_audit = prune_old_records(
        effective_db, url_history_days=7, audit_days=30
    )

    return {
        "expired": expired_count,
        "dead": dead_count,
        "orphans": orphan_count,
        "pruned_history": pruned_history,
        "pruned_audit": pruned_audit,
    }


async def reconciler_loop(
    settings: Settings,
    process_manager: TunnelProcessManager,
    interval_seconds: float = 20.0,
) -> None:
    """Periodically run reconcile_once every `interval_seconds` without crashing."""
    while True:
        try:
            await reconcile_once(settings, process_manager, settings.db_path)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Unhandled exception in reconciler_loop")
        await asyncio.sleep(interval_seconds)
