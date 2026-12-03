"""Tests for background reconciler behavior."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from app.config import Settings
from app.db import (
    create_tunnel,
    get_tunnel,
    insert_url_history,
    list_audit_events,
    list_url_history,
    record_audit_event,
)
from app.process import ConflictError
from app.reconciler import (
    reconcile_once,
    reconciler_loop,
    scan_os_cloudflared_processes,
)
from tests.conftest import FakeProcessManager


def _iso_offset(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


class TestReconcileOnce:
    def test_marks_dead_pid_as_error_and_clears_pid(
        self, test_settings: Settings, db_path: Path, fake_pm: FakeProcessManager
    ) -> None:
        tid = "dead-pid-tunnel"
        create_tunnel(
            db_path,
            id=tid,
            name="dead-one",
            target_url="http://127.0.0.1:8000",
            log_path=str(Path(test_settings.log_dir) / f"{tid}.log"),
            expires_at=_iso_offset(3600),
            desired_state="running",
            actual_state="running",
            public_url="https://dead-one.trycloudflare.com",
            pid=999999,
        )
        insert_url_history(
            db_path,
            tunnel_id=tid,
            public_url="https://dead-one.trycloudflare.com",
        )

        with patch("app.reconciler.os.kill", side_effect=ProcessLookupError):
            with patch("app.reconciler._find_orphan_cloudflared_pids", return_value=[]):
                stats = asyncio.run(reconcile_once(test_settings, fake_pm, db_path))

        assert stats["dead"] == 1
        row = get_tunnel(db_path, tid)
        assert row is not None
        assert row["actual_state"] == "error"
        assert row["last_error"] == "process exited"
        assert row["pid"] is None

        history = list_url_history(db_path, tid)
        assert len(history) == 1
        assert history[0]["stopped_at"] is not None

        audits = list_audit_events(db_path, tunnel_id=tid)
        assert any(a["action"] == "process_exited" for a in audits)

    def test_stops_expired_tunnels_with_expired_audit_event(
        self, test_settings: Settings, db_path: Path, fake_pm: FakeProcessManager
    ) -> None:
        tid = "expired-tunnel"
        create_tunnel(
            db_path,
            id=tid,
            name="expiring",
            target_url="http://127.0.0.1:8000",
            log_path=str(Path(test_settings.log_dir) / f"{tid}.log"),
            expires_at=_iso_offset(-60),
            desired_state="running",
            actual_state="running",
            public_url="https://expiring.trycloudflare.com",
            pid=12345,
        )
        insert_url_history(
            db_path,
            tunnel_id=tid,
            public_url="https://expiring.trycloudflare.com",
        )

        with patch("app.reconciler._find_orphan_cloudflared_pids", return_value=[]):
            stats = asyncio.run(reconcile_once(test_settings, fake_pm, db_path))

        assert stats["expired"] == 1
        assert tid in fake_pm.stopped_calls
        row = get_tunnel(db_path, tid)
        assert row is not None
        assert row["actual_state"] == "stopped"
        assert row["desired_state"] == "stopped"
        assert row["pid"] is None

        audits = list_audit_events(db_path, tunnel_id=tid)
        assert any(a["action"] == "expired" for a in audits)

    def test_prunes_old_url_history_and_audit_events(
        self, test_settings: Settings, db_path: Path, fake_pm: FakeProcessManager
    ) -> None:
        tid = "prune-tunnel"
        old_history_ts = _iso_offset(-8 * 86400)
        recent_ts = _iso_offset(-1 * 86400)
        old_audit_ts = _iso_offset(-31 * 86400)

        h_old = insert_url_history(
            db_path,
            tunnel_id=tid,
            public_url="https://old.trycloudflare.com",
            started_at=old_history_ts,
        )
        # Close old history entry directly with old stopped_at
        from contextlib import closing
        from app.db import get_conn

        with closing(get_conn(db_path)) as conn:
            with conn:
                conn.execute(
                    "UPDATE url_history SET stopped_at = ? WHERE id = ?",
                    (old_history_ts, h_old["id"]),
                )

        insert_url_history(
            db_path,
            tunnel_id=tid,
            public_url="https://recent.trycloudflare.com",
            started_at=recent_ts,
        )
        record_audit_event(
            db_path, action="old_event", tunnel_id=tid, at=old_audit_ts
        )
        record_audit_event(
            db_path, action="recent_event", tunnel_id=tid, at=recent_ts
        )

        with patch("app.reconciler._find_orphan_cloudflared_pids", return_value=[]):
            stats = asyncio.run(reconcile_once(test_settings, fake_pm, db_path))

        assert stats["pruned_history"] == 1
        assert stats["pruned_audit"] == 1

        remaining_hist = list_url_history(db_path, tid)
        assert len(remaining_hist) == 1
        assert remaining_hist[0]["public_url"] == "https://recent.trycloudflare.com"

        remaining_audits = list_audit_events(db_path, tunnel_id=tid)
        assert len(remaining_audits) == 1
        assert remaining_audits[0]["action"] == "recent_event"

    @pytest.mark.parametrize(
        "exc",
        [ConflictError("busy"), RuntimeError("unexpected stop failure")],
    )
    def test_handles_stop_exceptions_without_crashing(
        self,
        test_settings: Settings,
        db_path: Path,
        fake_pm: FakeProcessManager,
        exc: Exception,
    ) -> None:
        tid = "error-on-stop"
        create_tunnel(
            db_path,
            id=tid,
            name="flaky",
            target_url="http://127.0.0.1:8000",
            log_path=str(Path(test_settings.log_dir) / f"{tid}.log"),
            expires_at=_iso_offset(-60),
            desired_state="running",
            actual_state="running",
            pid=None,
        )
        fake_pm.raise_on_stop = exc

        with patch("app.reconciler._find_orphan_cloudflared_pids", return_value=[]):
            stats = asyncio.run(reconcile_once(test_settings, fake_pm, db_path))

        assert stats["expired"] == 0

    def test_reconciler_loop_survives_exceptions(
        self, test_settings: Settings, db_path: Path, fake_pm: FakeProcessManager
    ) -> None:
        async def _run() -> None:
            calls = 0

            async def fake_reconcile(*_args, **_kwargs):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise RuntimeError("boom")
                raise asyncio.CancelledError()

            with patch("app.reconciler.reconcile_once", side_effect=fake_reconcile):
                with pytest.raises(asyncio.CancelledError):
                    await reconciler_loop(test_settings, fake_pm, interval_seconds=0.01)
            assert calls == 2

        asyncio.run(_run())


class TestScanOsCloudflaredProcesses:
    def test_matches_tracked_and_untracked_processes(
        self, test_settings: Settings, db_path: Path
    ) -> None:
        tid = "tracked-1"
        create_tunnel(
            db_path,
            id=tid,
            name="my-tracked-tunnel",
            target_url="http://127.0.0.1:8000",
            log_path=str(Path(test_settings.log_dir) / f"{tid}.log"),
            expires_at=_iso_offset(3600),
            desired_state="running",
            actual_state="running",
            pid=101,
        )

        fake_proc = [
            (
                101,
                ["cloudflared", "tunnel", "--url", "http://127.0.0.1:8000"],
                "cloudflared tunnel --url http://127.0.0.1:8000",
            ),
            (
                202,
                ["/usr/local/bin/cloudflared", "tunnel", "--url=http://localhost:3000"],
                "/usr/local/bin/cloudflared tunnel --url=http://localhost:3000",
            ),
        ]

        with patch("app.reconciler._iter_proc_cloudflared", return_value=fake_proc):
            results = scan_os_cloudflared_processes(
                test_settings.cloudflared_bin, db_path
            )

        assert results == [
            {
                "pid": 101,
                "target_url": "http://127.0.0.1:8000",
                "cmdline": "cloudflared tunnel --url http://127.0.0.1:8000",
                "tracked": True,
                "tunnel_id": tid,
                "tunnel_name": "my-tracked-tunnel",
            },
            {
                "pid": 202,
                "target_url": "http://localhost:3000",
                "cmdline": "/usr/local/bin/cloudflared tunnel --url=http://localhost:3000",
                "tracked": False,
                "tunnel_id": None,
                "tunnel_name": None,
            },
        ]
