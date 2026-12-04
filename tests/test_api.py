"""Tests for FastAPI API routes, startup reconciliation, and SQLite schema."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import (
    create_tunnel,
    get_conn,
    get_tunnel,
    init_db,
    list_audit_events,
    update_tunnel,
)
from app.main import create_app
from tests.conftest import FakeProcessManager, extract_csrf_from_html


class TestHealthAndSchema:
    def test_healthz_returns_expected_fields(self, client: TestClient) -> None:
        resp = client.get("/healthz")
        assert resp.status_code == 200
        data = resp.json()
        assert data["ok"] is True
        assert "cloudflared" in data
        assert "version" in data
        assert data["running_count"] == 0
        assert data["max_tunnels"] == 3

    def test_sqlite_schema_and_indexes_match_spec(self, db_path: Path) -> None:
        with closing(get_conn(db_path)) as conn:
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            assert {"tunnels", "url_history", "audit_events"}.issubset(tables)

            indexes = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            assert {
                "idx_tunnels_actual_state",
                "idx_tunnels_expires_at",
                "idx_url_history_tunnel_id",
                "idx_audit_events_at",
            }.issubset(indexes)


class TestStartupReconciliation:
    def test_startup_marks_starting_and_running_as_error(
        self, test_settings: Settings
    ) -> None:
        init_db(test_settings.db_path)
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        for tid, state in [("t-starting", "starting"), ("t-running", "running")]:
            create_tunnel(
                test_settings.db_path,
                id=tid,
                name=tid,
                target_url="http://127.0.0.1:8000",
                log_path=str(Path(test_settings.log_dir) / f"{tid}.log"),
                expires_at=future,
                desired_state="running",
                actual_state=state,
                pid=55555,
            )

        pm = FakeProcessManager(test_settings)
        app = create_app(settings=test_settings, process_manager=pm)
        with TestClient(app):
            for tid in ("t-starting", "t-running"):
                row = get_tunnel(test_settings.db_path, tid)
                assert row is not None
                assert row["actual_state"] == "error"
                assert row["last_error"] == "dashboard restarted"
                assert row["pid"] is None
                audits = list_audit_events(test_settings.db_path, tunnel_id=tid)
                assert any(a["action"] == "startup_reconcile" for a in audits)


class TestTunnelApiLifecycle:
    def test_create_list_patch_stop_start_logs_history_delete(
        self, authed_client, fake_pm: FakeProcessManager, test_settings: Settings
    ) -> None:
        client, csrf = authed_client
        headers = {"X-CSRF-Token": csrf}

        # Create
        create_resp = client.post(
            "/api/tunnels",
            json={
                "name": "web-app",
                "target_url": "http://127.0.0.1:8000",
                "ttl_seconds": 3600,
                "notes": "local dev",
            },
            headers=headers,
        )
        assert create_resp.status_code == 201
        created = create_resp.json()
        tid = created["id"]
        assert created["name"] == "web-app"
        assert created["actual_state"] == "running"
        assert created["public_url"].endswith(".trycloudflare.com")

        # List
        list_resp = client.get("/api/tunnels")
        assert list_resp.status_code == 200
        items = list_resp.json()
        assert len(items) == 1
        assert items[0]["id"] == tid

        # DB-only PATCH (name & notes)
        patch_db = client.patch(
            f"/api/tunnels/{tid}",
            json={"name": "web-app-renamed", "notes": "updated notes"},
            headers=headers,
        )
        assert patch_db.status_code == 200
        patched = patch_db.json()
        assert patched["retargeted"] is False
        assert patched["name"] == "web-app-renamed"
        assert patched["notes"] == "updated notes"
        assert len(fake_pm.retarget_calls) == 0

        # Retarget PATCH (target_url changed)
        patch_retarget = client.patch(
            f"/api/tunnels/{tid}",
            json={"target_url": "http://127.0.0.1:9000"},
            headers=headers,
        )
        assert patch_retarget.status_code == 200
        retargeted = patch_retarget.json()
        assert retargeted["retargeted"] is True
        assert retargeted["target_url"] == "http://127.0.0.1:9000"
        assert len(fake_pm.retarget_calls) == 1

        # Logs
        fake_pm.log_contents[created["log_path"]] = "line1\nline2\nline3\n"
        logs_resp = client.get(f"/api/tunnels/{tid}/logs?tail=2")
        assert logs_resp.status_code == 200
        assert logs_resp.text == "line2\nline3"

        # History (should have 2 entries: initial start + retarget)
        hist_resp = client.get(f"/api/tunnels/{tid}/history")
        assert hist_resp.status_code == 200
        history = hist_resp.json()
        assert len(history) == 2

        # Stop
        stop_resp = client.post(f"/api/tunnels/{tid}/stop", headers=headers)
        assert stop_resp.status_code == 200
        assert stop_resp.json()["actual_state"] == "stopped"

        # Start again
        start_resp = client.post(f"/api/tunnels/{tid}/start", headers=headers)
        assert start_resp.status_code == 200
        assert start_resp.json()["actual_state"] == "running"

        # Delete
        del_resp = client.delete(f"/api/tunnels/{tid}", headers=headers)
        assert del_resp.status_code == 200
        assert del_resp.json() == {"ok": True, "id": tid}
        assert client.get("/api/tunnels").json() == []

    def test_409_on_lock_conflict(
        self, authed_client, fake_pm: FakeProcessManager
    ) -> None:
        client, csrf = authed_client
        headers = {"X-CSRF-Token": csrf}

        create_resp = client.post(
            "/api/tunnels",
            json={"name": "locked-tunnel", "target_url": "http://127.0.0.1:8000"},
            headers=headers,
        )
        assert create_resp.status_code == 201
        tid = create_resp.json()["id"]

        # Simulate an in-flight operation holding the per-tunnel lock
        lock = fake_pm.get_lock(tid)

        async def _hold_and_check():
            async with lock:
                patch_resp = client.patch(
                    f"/api/tunnels/{tid}",
                    json={"name": "new-name"},
                    headers=headers,
                )
                stop_resp = client.post(
                    f"/api/tunnels/{tid}/stop",
                    headers=headers,
                )
                del_resp = client.delete(
                    f"/api/tunnels/{tid}",
                    headers=headers,
                )
                return patch_resp, stop_resp, del_resp

        import asyncio

        patch_resp, stop_resp, del_resp = asyncio.run(_hold_and_check())
        assert patch_resp.status_code == 409
        assert stop_resp.status_code == 409
        assert del_resp.status_code == 409

    def test_429_on_max_tunnels(self, authed_client, test_settings: Settings) -> None:
        client, csrf = authed_client
        headers = {"X-CSRF-Token": csrf}

        for i in range(test_settings.max_tunnels):
            resp = client.post(
                "/api/tunnels",
                json={
                    "name": f"t-{i}",
                    "target_url": f"http://127.0.0.1:{8000 + i}",
                },
                headers=headers,
            )
            assert resp.status_code == 201

        overflow = client.post(
            "/api/tunnels",
            json={"name": "overflow", "target_url": "http://127.0.0.1:8999"},
            headers=headers,
        )
        assert overflow.status_code == 429

    def test_invalid_target_url_returns_400(self, authed_client) -> None:
        client, csrf = authed_client
        resp = client.post(
            "/api/tunnels",
            json={"name": "bad", "target_url": "http://example.com:8080"},
            headers={"X-CSRF-Token": csrf},
        )
        assert resp.status_code == 400


class TestOsProcessesEndpoint:
    def test_os_processes_requires_auth(self, client: TestClient) -> None:
        resp = client.get("/api/os-processes")
        assert resp.status_code == 401

    def test_os_processes_returns_scanned_processes(self, authed_client) -> None:
        client, _csrf = authed_client
        sample = [
            {
                "pid": 555,
                "target_url": "http://127.0.0.1:9000",
                "cmdline": "cloudflared tunnel --url http://127.0.0.1:9000",
                "tracked": False,
                "tunnel_id": None,
                "tunnel_name": None,
            }
        ]
        with patch(
            "app.routes_api.scan_os_cloudflared_processes", return_value=sample
        ) as mock_scan:
            resp = client.get("/api/os-processes")

        assert resp.status_code == 200
        assert resp.json() == {"processes": sample}
        mock_scan.assert_called_once()


    def test_start_expired_tunnel_refreshes_expires_at(
        self, authed_client, test_settings
    ) -> None:
        client, csrf = authed_client
        headers = {"X-CSRF-Token": csrf}

        create_resp = client.post(
            "/api/tunnels",
            json={"name": "restarted-expired", "target_url": "http://127.0.0.1:8123"},
            headers=headers,
        )
        assert create_resp.status_code == 201
        tid = create_resp.json()["id"]

        stop_resp = client.post(f"/api/tunnels/{tid}/stop", headers=headers)
        assert stop_resp.status_code == 200

        update_tunnel(
            test_settings.db_path, tid, expires_at="2020-01-01T00:00:00Z"
        )

        start_resp = client.post(f"/api/tunnels/{tid}/start", headers=headers)
        assert start_resp.status_code == 200
        assert start_resp.json()["expires_at"] > "2020-01-01T00:00:00Z"
