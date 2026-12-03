"""Process management for cloudflared Quick Tunnels."""

from __future__ import annotations

from abc import ABC, abstractmethod
import asyncio
from collections import deque
from contextlib import asynccontextmanager
import json
import logging
import os
from pathlib import Path
import re
import signal
from typing import Any, AsyncIterator

from app.config import Settings
from app.db import (
    close_url_history,
    count_running_tunnels,
    get_tunnel,
    insert_url_history,
    record_audit_event,
    update_tunnel,
)

logger = logging.getLogger(__name__)

QUICK_TUNNEL_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


class ProcessManagerError(Exception):
    """Base exception for tunnel process management errors."""


class ConflictError(ProcessManagerError):
    """Raised when a concurrent operation is already in progress for a tunnel."""


class TooManyTunnelsError(ProcessManagerError):
    """Raised when MAX_TUNNELS is reached."""


class TunnelNotFoundError(ProcessManagerError):
    """Raised when a tunnel record does not exist."""


class InvalidLogPathError(ProcessManagerError):
    """Raised when a log path escapes LOG_DIR."""


def extract_tunnel_url(line: str) -> str | None:
    """Extract a trycloudflare.com Quick Tunnel URL from a JSON or plain text line."""
    if not line:
        return None
    stripped = line.strip()
    if not stripped:
        return None

    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            for val in payload.values():
                if isinstance(val, str):
                    match = QUICK_TUNNEL_URL_RE.search(val)
                    if match:
                        return match.group(0)

    match = QUICK_TUNNEL_URL_RE.search(stripped)
    return match.group(0) if match else None


class TunnelProcessManager(ABC):
    """Abstract interface for managing tunnel processes (injectable for tests)."""

    @abstractmethod
    def get_lock(self, tunnel_id: str) -> asyncio.Lock:
        """Return the per-tunnel asyncio.Lock."""

    @abstractmethod
    def try_acquire_lock(self, tunnel_id: str) -> bool:
        """Return True if the lock is currently free (not held), False otherwise."""

    @abstractmethod
    async def start_tunnel(
        self, tunnel_id: str, target_url: str, log_path: str
    ) -> dict[str, Any]:
        """Start a cloudflared Quick Tunnel process and wait for its public URL."""

    @abstractmethod
    async def stop_tunnel(self, tunnel_id: str) -> dict[str, Any]:
        """Stop a running tunnel process and update database state."""

    @abstractmethod
    async def retarget_tunnel(
        self, tunnel_id: str, new_target_url: str, log_path: str | None = None
    ) -> dict[str, Any]:
        """Stop current process (if running), update target_url, and start a new process."""

    @abstractmethod
    def read_log_tail(self, log_path: str, tail: int = 200) -> str:
        """Read the last `tail` lines of `log_path` after validating it is inside LOG_DIR."""

    async def shutdown(self) -> None:
        """Optional hook to clean up background tasks on application shutdown."""
        return None


class CloudflaredProcessManager(TunnelProcessManager):
    """Concrete TunnelProcessManager that spawns and monitors cloudflared subprocesses."""

    def __init__(
        self,
        settings: Settings,
        *,
        startup_timeout: float = 30.0,
        stop_timeout: float = 10.0,
    ) -> None:
        self.settings = settings
        self.startup_timeout = startup_timeout
        self.stop_timeout = stop_timeout
        self._locks: dict[str, asyncio.Lock] = {}
        self._procs: dict[str, asyncio.subprocess.Process] = {}
        self._drain_tasks: dict[str, asyncio.Task[None]] = {}

    def get_lock(self, tunnel_id: str) -> asyncio.Lock:
        """Return (and lazily create) the per-tunnel asyncio.Lock."""
        lock = self._locks.get(tunnel_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[tunnel_id] = lock
        return lock

    def try_acquire_lock(self, tunnel_id: str) -> bool:
        """Return True if the per-tunnel lock is currently unlocked."""
        return not self.get_lock(tunnel_id).locked()

    @asynccontextmanager
    async def _acquire_or_conflict(self, tunnel_id: str) -> AsyncIterator[None]:
        lock = self.get_lock(tunnel_id)
        if lock.locked():
            raise ConflictError(
                f"Another operation is already in progress for tunnel {tunnel_id}"
            )
        async with lock:
            yield

    def validate_log_path(self, log_path: str | Path) -> Path:
        """Ensure log_path resolves strictly inside settings.log_dir."""
        log_dir_real = os.path.realpath(self.settings.log_dir)
        target_real = os.path.realpath(log_path)
        prefix = log_dir_real.rstrip(os.sep) + os.sep
        if not target_real.startswith(prefix):
            raise InvalidLogPathError("Log path must be inside LOG_DIR")
        return Path(target_real)

    def _ensure_log_file(self, log_path: str | Path) -> Path:
        """Ensure LOG_DIR exists (0700) and log_path exists (0600) inside LOG_DIR."""
        log_dir_path = Path(self.settings.log_dir)
        log_dir_path.mkdir(parents=True, exist_ok=True)
        os.chmod(log_dir_path, 0o700)

        resolved = self.validate_log_path(log_path)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(resolved), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        os.close(fd)
        os.chmod(resolved, 0o600)
        return resolved

    def read_log_tail(self, log_path: str, tail: int = 200) -> str:
        """Validate log_path is inside LOG_DIR and return the last `tail` lines."""
        resolved = self.validate_log_path(log_path)
        if tail <= 0 or not resolved.exists():
            return ""
        with open(resolved, "r", encoding="utf-8", errors="replace") as f:
            lines = deque((line.rstrip("\r\n") for line in f), maxlen=tail)
        return "\n".join(lines)

    async def start_tunnel(
        self, tunnel_id: str, target_url: str, log_path: str
    ) -> dict[str, Any]:
        """Acquire per-tunnel lock, spawn cloudflared, and wait for public URL."""
        async with self._acquire_or_conflict(tunnel_id):
            return await self._start_tunnel_locked(tunnel_id, target_url, log_path)

    async def _start_tunnel_locked(
        self, tunnel_id: str, target_url: str, log_path: str
    ) -> dict[str, Any]:
        db_path = self.settings.db_path
        tunnel = get_tunnel(db_path, tunnel_id)
        if tunnel is None:
            raise TunnelNotFoundError(f"Tunnel {tunnel_id} not found")

        if count_running_tunnels(db_path) >= self.settings.max_tunnels:
            raise TooManyTunnelsError(
                f"Maximum concurrent tunnels ({self.settings.max_tunnels}) reached"
            )

        resolved_log = self._ensure_log_file(log_path)
        initial_offset = resolved_log.stat().st_size if resolved_log.exists() else 0

        proc = await asyncio.create_subprocess_exec(
            self.settings.cloudflared_bin,
            "tunnel",
            "--url",
            target_url,
            "--no-autoupdate",
            "--logfile",
            str(resolved_log),
            "--output",
            "json",
            start_new_session=True,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        self._procs[tunnel_id] = proc

        updated = update_tunnel(
            db_path,
            tunnel_id,
            pid=proc.pid,
            desired_state="running",
            actual_state="starting",
            public_url=None,
            last_error=None,
        )

        public_url, last_stderr = await self._wait_for_url(
            proc, resolved_log, initial_offset
        )

        if public_url is not None:
            self._start_drain_task(tunnel_id, proc)
            updated = update_tunnel(
                db_path,
                tunnel_id,
                public_url=public_url,
                actual_state="running",
                last_error=None,
            )
            insert_url_history(db_path, tunnel_id=tunnel_id, public_url=public_url)
            return updated or {}

        # Either timed out or exited before producing a URL.
        timed_out = proc.returncode is None
        await self._terminate_process(proc, proc.pid)
        self._procs.pop(tunnel_id, None)

        if timed_out:
            err_msg = "Timed out waiting for Quick Tunnel URL"
            action = "start_timeout"
        else:
            suffix = f": {last_stderr}" if last_stderr else ""
            err_msg = f"cloudflared exited with code {proc.returncode}{suffix}"[:250]
            action = "start_failed"

        updated = update_tunnel(
            db_path,
            tunnel_id,
            actual_state="error",
            last_error=err_msg,
            pid=None,
        )
        record_audit_event(
            db_path,
            action=action,
            tunnel_id=tunnel_id,
            detail=err_msg,
        )
        return updated or {}

    async def _wait_for_url(
        self,
        proc: asyncio.subprocess.Process,
        log_path: Path,
        initial_offset: int,
    ) -> tuple[str | None, str]:
        """Read stderr PIPE and tail log_path concurrently up to startup_timeout."""
        last_stderr = ""
        url_future: asyncio.Future[str | None] = (
            asyncio.get_running_loop().create_future()
        )

        async def read_stderr() -> None:
            nonlocal last_stderr
            if proc.stderr is None:
                return
            while True:
                raw = await proc.stderr.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if line:
                    last_stderr = line
                url = extract_tunnel_url(line)
                if url and not url_future.done():
                    url_future.set_result(url)
                    return

        async def tail_logfile() -> None:
            offset = initial_offset
            while not url_future.done():
                try:
                    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(offset)
                        for line in f:
                            url = extract_tunnel_url(line)
                            if url and not url_future.done():
                                url_future.set_result(url)
                                return
                        offset = f.tell()
                except OSError:
                    pass
                if proc.returncode is not None:
                    return
                await asyncio.sleep(0.1)

        async def watch_exit() -> None:
            await proc.wait()
            # Give stderr/logfile readers a brief moment to flush final lines.
            await asyncio.sleep(0.05)
            if not url_future.done():
                url_future.set_result(None)

        tasks = [
            asyncio.create_task(read_stderr()),
            asyncio.create_task(tail_logfile()),
            asyncio.create_task(watch_exit()),
        ]
        try:
            url = await asyncio.wait_for(
                asyncio.shield(url_future), timeout=self.startup_timeout
            )
            return url, last_stderr
        except asyncio.TimeoutError:
            return None, last_stderr
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def _start_drain_task(
        self, tunnel_id: str, proc: asyncio.subprocess.Process
    ) -> None:
        """Drain stderr in the background so the pipe buffer never blocks cloudflared."""
        old = self._drain_tasks.pop(tunnel_id, None)
        if old is not None and not old.done():
            old.cancel()

        async def _drain() -> None:
            try:
                if proc.stderr is not None:
                    while await proc.stderr.readline():
                        pass
                await proc.wait()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.debug("Stderr drain ended for tunnel %s", tunnel_id, exc_info=True)

        self._drain_tasks[tunnel_id] = asyncio.create_task(_drain())

    async def stop_tunnel(self, tunnel_id: str) -> dict[str, Any]:
        """Acquire per-tunnel lock, stop the process, and update DB state."""
        async with self._acquire_or_conflict(tunnel_id):
            return await self._stop_tunnel_locked(tunnel_id, set_desired_stopped=True)

    async def _stop_tunnel_locked(
        self, tunnel_id: str, *, set_desired_stopped: bool
    ) -> dict[str, Any]:
        drain = self._drain_tasks.pop(tunnel_id, None)
        if drain is not None and not drain.done():
            drain.cancel()

        db_path = self.settings.db_path
        tunnel = get_tunnel(db_path, tunnel_id)
        if tunnel is None:
            raise TunnelNotFoundError(f"Tunnel {tunnel_id} not found")

        proc = self._procs.pop(tunnel_id, None)
        pid = proc.pid if proc is not None else tunnel.get("pid")

        if pid is not None:
            await self._terminate_process(proc, pid)

        fields: dict[str, Any] = {
            "actual_state": "stopped",
            "pid": None,
        }
        if set_desired_stopped:
            fields["desired_state"] = "stopped"

        updated = update_tunnel(db_path, tunnel_id, **fields)
        close_url_history(db_path, tunnel_id)
        return updated or {}

    async def retarget_tunnel(
        self, tunnel_id: str, new_target_url: str, log_path: str | None = None
    ) -> dict[str, Any]:
        """Under per-tunnel lock, stop current process, update target_url, and start anew."""
        async with self._acquire_or_conflict(tunnel_id):
            db_path = self.settings.db_path
            tunnel = get_tunnel(db_path, tunnel_id)
            if tunnel is None:
                raise TunnelNotFoundError(f"Tunnel {tunnel_id} not found")

            old_target = tunnel["target_url"]
            is_active = (
                tunnel["actual_state"] in ("starting", "running")
                or tunnel.get("pid") is not None
                or tunnel_id in self._procs
            )
            if is_active:
                await self._stop_tunnel_locked(tunnel_id, set_desired_stopped=False)

            update_tunnel(db_path, tunnel_id, target_url=new_target_url)
            record_audit_event(
                db_path,
                action="retarget",
                tunnel_id=tunnel_id,
                detail=f"{old_target} -> {new_target_url}",
            )
            effective_log_path = log_path or tunnel["log_path"]
            return await self._start_tunnel_locked(
                tunnel_id, new_target_url, effective_log_path
            )

    async def _terminate_process(
        self, proc: asyncio.subprocess.Process | None, pid: int | None
    ) -> None:
        """Send SIGTERM, wait up to stop_timeout, then SIGKILL if still alive."""
        if proc is not None and proc.returncode is not None:
            return

        if proc is not None:
            try:
                proc.terminate()
            except ProcessLookupError:
                return
            try:
                await asyncio.wait_for(proc.wait(), timeout=self.stop_timeout)
                self._close_transport(proc)
                return
            except asyncio.TimeoutError:
                logger.warning("Process %s did not exit on SIGTERM; sending SIGKILL", proc.pid)
                try:
                    proc.kill()
                except ProcessLookupError:
                    self._close_transport(proc)
                    return
                await proc.wait()
                self._close_transport(proc)
                return

        if pid is None:
            return

        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except PermissionError:
            logger.warning("Permission denied sending SIGTERM to pid %s", pid)
            return

        deadline = asyncio.get_running_loop().time() + self.stop_timeout
        while asyncio.get_running_loop().time() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            except PermissionError:
                return
            await asyncio.sleep(0.1)

        logger.warning("Process %s did not exit on SIGTERM; sending SIGKILL", pid)
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    @staticmethod
    def _close_transport(proc: asyncio.subprocess.Process) -> None:
        """Close subprocess transport cleanly so GC after loop close does not warn."""
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            transport.close()

    async def shutdown(self) -> None:
        """Cancel background stderr drain tasks on shutdown."""
        tasks = list(self._drain_tasks.values())
        self._drain_tasks.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
