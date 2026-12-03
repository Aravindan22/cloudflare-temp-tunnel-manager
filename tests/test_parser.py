"""Tests for cloudflared log URL parsing and log path traversal guards."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.config import Settings
from app.process import (
    CloudflaredProcessManager,
    InvalidLogPathError,
    extract_tunnel_url,
)


class TestExtractTunnelUrl:
    def test_extracts_from_cloudflared_json_log_line(self) -> None:
        line = json.dumps(
            {
                "level": "info",
                "time": "2026-12-03T01:00:00Z",
                "message": "Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):",
                "url": "https://bright-river-1234.trycloudflare.com",
            }
        )
        assert extract_tunnel_url(line) == "https://bright-river-1234.trycloudflare.com"

    def test_extracts_embedded_url_in_json_message(self) -> None:
        line = json.dumps(
            {
                "level": "info",
                "message": "INF |  https://quiet-meadow-98ab.trycloudflare.com  |",
            }
        )
        assert extract_tunnel_url(line) == "https://quiet-meadow-98ab.trycloudflare.com"

    def test_extracts_from_plain_text_line(self) -> None:
        line = "2026-12-03T01:00:00Z INF |  https://cool-fox-42.trycloudflare.com  |"
        assert extract_tunnel_url(line) == "https://cool-fox-42.trycloudflare.com"

    @pytest.mark.parametrize(
        "line",
        [
            "",
            "   ",
            '{"level":"info","message":"Starting tunnel"}',
            '{"level":"info","url":"https://example.com"}',
            "https://not-trycloudflare.org/test",
            "{malformed json without url",
        ],
    )
    def test_returns_none_for_non_matching_lines(self, line: str) -> None:
        assert extract_tunnel_url(line) is None


class TestLogTailAndTraversalGuard:
    def test_read_log_tail_returns_last_n_lines(self, test_settings: Settings) -> None:
        pm = CloudflaredProcessManager(test_settings)
        log_file = Path(test_settings.log_dir) / "tunnel-1.log"
        log_file.write_text(
            "\n".join(f"line-{i}" for i in range(1, 11)) + "\n", encoding="utf-8"
        )

        tail = pm.read_log_tail(str(log_file), tail=3)
        assert tail == "line-8\nline-9\nline-10"

    def test_read_log_tail_missing_file_returns_empty(
        self, test_settings: Settings
    ) -> None:
        pm = CloudflaredProcessManager(test_settings)
        log_file = Path(test_settings.log_dir) / "nonexistent.log"
        assert pm.read_log_tail(str(log_file), tail=50) == ""

    def test_rejects_directory_traversal(self, test_settings: Settings, tmp_path: Path) -> None:
        pm = CloudflaredProcessManager(test_settings)
        outside = tmp_path / "secret.txt"
        outside.write_text("top-secret\n", encoding="utf-8")

        traversal_path = str(Path(test_settings.log_dir) / ".." / "secret.txt")
        with pytest.raises(InvalidLogPathError):
            pm.read_log_tail(traversal_path)

        with pytest.raises(InvalidLogPathError):
            pm.read_log_tail("/etc/passwd")

    def test_rejects_symlink_escape(self, test_settings: Settings, tmp_path: Path) -> None:
        pm = CloudflaredProcessManager(test_settings)
        outside = tmp_path / "outside.log"
        outside.write_text("leaked\n", encoding="utf-8")
        symlink_path = Path(test_settings.log_dir) / "escape.log"
        symlink_path.symlink_to(outside)

        with pytest.raises(InvalidLogPathError):
            pm.read_log_tail(str(symlink_path))
