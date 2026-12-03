"""Shared pytest fixtures for tunnel-dash tests."""

from __future__ import annotations

import asyncio
from pathlib import Path
import re
from typing import Any

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.db import (
    close_url_history,
    count_running_tunnels,
    get_tunnel,
    init_db,
    insert_url_history,
    record_audit_event,
    update_tunnel,
)
from app.main import create_app
from app.process import (
    ConflictError,
    InvalidLogPathError,
    TooManyTunnelsError,
    TunnelNotFoundError,
    TunnelProcessManager,
)


class FakeProcessManager(TunnelProcessManager):
    """In-memory fake TunnelProcessManager for API and reconciler tests."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._locks: dict[str, asyncio.Lock] = {}
        self.started_calls: list[tuple[str, str, str]] = []
        self.stopped_calls: list[str] = []
        self.retarget_calls: list[tuple[str, str, str | None]] = []
        self.next_pid: int = 42000
        self.raise_on_start: Exception | None = None
        self.raise_on_stop: Exception | None = None
        self.raise_on_retarget: Exception | None = None
        self.log_contents: dict[str, str] = {}
        self.shutdown_called = False

    def get_lock(self, tunnel_id: str) -> asyncio.Lock:
        lock = self._locks.get(tunnel_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[tunnel_id] = lock
        return lock

    def try_acquire_lock(self, tunnel_id: str) -> bool:
        return not self.get_lock(tunnel_id).locked()

    async def start_tunnel(
        self, tunnel_id: str, target_url: str, log_path: str
    ) -> dict[str, Any]:
        lock = self.get_lock(tunnel_id)
        if lock.locked():
            raise ConflictError(
                f"Another operation is already in progress for tunnel {tunnel_id}"
            )
        async with lock:
            if self.raise_on_start is not None:
                raise self.raise_on_start
            tunnel = get_tunnel(self.settings.db_path, tunnel_id)
            if tunnel is None:
                raise TunnelNotFoundError(f"Tunnel {tunnel_id} not found")
            if count_running_tunnels(self.settings.db_path) >= self.settings.max_tunnels:
                raise TooManyTunnelsError(
                    f"Maximum concurrent tunnels ({self.settings.max_tunnels}) reached"
                )
            self.started_calls.append((tunnel_id, target_url, log_path))
            self.next_pid += 1
            public_url = f"https://fake-{tunnel_id[:8]}.trycloudflare.com"
            updated = update_tunnel(
                self.settings.db_path,
                tunnel_id,
                pid=self.next_pid,
                desired_state="running",
                actual_state="running",
                public_url=public_url,
                last_error=None,
            )
            insert_url_history(
                self.settings.db_path, tunnel_id=tunnel_id, public_url=public_url
            )
            return updated or {}

    async def stop_tunnel(self, tunnel_id: str) -> dict[str, Any]:
        lock = self.get_lock(tunnel_id)
        if lock.locked():
            raise ConflictError(
                f"Another operation is already in progress for tunnel {tunnel_id}"
            )
        async with lock:
            if self.raise_on_stop is not None:
                raise self.raise_on_stop
            tunnel = get_tunnel(self.settings.db_path, tunnel_id)
            if tunnel is None:
                raise TunnelNotFoundError(f"Tunnel {tunnel_id} not found")
            self.stopped_calls.append(tunnel_id)
            updated = update_tunnel(
                self.settings.db_path,
                tunnel_id,
                actual_state="stopped",
                desired_state="stopped",
                pid=None,
            )
            close_url_history(self.settings.db_path, tunnel_id)
            return updated or {}

    async def retarget_tunnel(
        self, tunnel_id: str, new_target_url: str, log_path: str | None = None
    ) -> dict[str, Any]:
        lock = self.get_lock(tunnel_id)
        if lock.locked():
            raise ConflictError(
                f"Another operation is already in progress for tunnel {tunnel_id}"
            )
        async with lock:
            if self.raise_on_retarget is not None:
                raise self.raise_on_retarget
            tunnel = get_tunnel(self.settings.db_path, tunnel_id)
            if tunnel is None:
                raise TunnelNotFoundError(f"Tunnel {tunnel_id} not found")
            self.retarget_calls.append((tunnel_id, new_target_url, log_path))
            old_target = tunnel["target_url"]
            close_url_history(self.settings.db_path, tunnel_id)
            self.next_pid += 1
            public_url = f"https://retargeted-{tunnel_id[:8]}.trycloudflare.com"
            updated = update_tunnel(
                self.settings.db_path,
                tunnel_id,
                target_url=new_target_url,
                pid=self.next_pid,
                desired_state="running",
                actual_state="running",
                public_url=public_url,
                last_error=None,
            )
            insert_url_history(
                self.settings.db_path, tunnel_id=tunnel_id, public_url=public_url
            )
            record_audit_event(
                self.settings.db_path,
                action="retarget",
                tunnel_id=tunnel_id,
                detail=f"{old_target} -> {new_target_url}",
            )
            return updated or {}

    def read_log_tail(self, log_path: str, tail: int = 200) -> str:
        log_dir_real = Path(self.settings.log_dir).resolve()
        target_real = Path(log_path).resolve()
        if log_dir_real not in target_real.parents:
            raise InvalidLogPathError("Log path must be inside LOG_DIR")
        if log_path in self.log_contents:
            lines = self.log_contents[log_path].splitlines()
            return "\n".join(lines[-tail:]) if tail > 0 else ""
        if target_real.exists():
            lines = target_real.read_text(encoding="utf-8").splitlines()
            return "\n".join(lines[-tail:]) if tail > 0 else ""
        return ""

    async def shutdown(self) -> None:
        self.shutdown_called = True


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Return isolated Settings backed by tmp_path."""
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        dashboard_password="test-secret-password",
        cloudflared_bin="cloudflared",
        db_path=str(tmp_path / "db.sqlite"),
        log_dir=str(log_dir),
        bind_host="127.0.0.1",
        bind_port=8080,
        default_ttl_seconds=7200,
        max_ttl_seconds=43200,
        max_tunnels=3,
        secret_key="unit-test-secret-key",
    )


@pytest.fixture
def db_path(test_settings: Settings) -> Path:
    """Initialize and return the SQLite DB path."""
    init_db(test_settings.db_path)
    return Path(test_settings.db_path)


@pytest.fixture
def fake_pm(test_settings: Settings) -> FakeProcessManager:
    """Return a FakeProcessManager instance."""
    return FakeProcessManager(test_settings)


@pytest.fixture
def app_instance(test_settings: Settings, fake_pm: FakeProcessManager):
    """Create a FastAPI app with FakeProcessManager."""
    return create_app(settings=test_settings, process_manager=fake_pm)


@pytest.fixture
def client(app_instance):
    """Return an unauthenticated TestClient."""
    with TestClient(app_instance) as c:
        yield c


def extract_csrf_from_html(html: str) -> str:
    """Extract CSRF token from hidden form input or meta tag in rendered HTML."""
    m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    raise AssertionError("Could not find CSRF token in HTML response")


@pytest.fixture
def authed_client(client: TestClient, test_settings: Settings):
    """Return (TestClient, csrf_token) logged in as dashboard user."""
    resp = client.post(
        "/login",
        data={"password": test_settings.dashboard_password},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    page = client.get("/")
    assert page.status_code == 200
    csrf_token = extract_csrf_from_html(page.text)
    return client, csrf_token
