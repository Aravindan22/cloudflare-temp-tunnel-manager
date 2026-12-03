"""SQLite persistence layer for tunnel-dash."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from typing import Any
import uuid


_TUNNEL_UPDATABLE_FIELDS = {
    "name",
    "target_url",
    "public_url",
    "pid",
    "desired_state",
    "actual_state",
    "log_path",
    "expires_at",
    "last_error",
    "notes",
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tunnels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    public_url TEXT NULL,
    pid INTEGER NULL,
    desired_state TEXT NOT NULL,
    actual_state TEXT NOT NULL,
    log_path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_error TEXT NULL,
    notes TEXT NULL
);

CREATE TABLE IF NOT EXISTS url_history (
    id TEXT PRIMARY KEY,
    tunnel_id TEXT NOT NULL,
    public_url TEXT NOT NULL,
    started_at TEXT NOT NULL,
    stopped_at TEXT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    tunnel_id TEXT NULL,
    action TEXT NOT NULL,
    detail TEXT NULL,
    at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tunnels_actual_state ON tunnels(actual_state);
CREATE INDEX IF NOT EXISTS idx_tunnels_expires_at ON tunnels(expires_at);
CREATE INDEX IF NOT EXISTS idx_url_history_tunnel_id ON url_history(tunnel_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_at ON audit_events(at);
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO8601 format ('YYYY-MM-DDTHH:MM:SSZ')."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_conn(db_path: str | Path) -> sqlite3.Connection:
    """Open a thread-safe SQLite connection with Row factory and WAL mode."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: str | Path) -> None:
    """Initialize SQLite tables and indexes if they do not exist."""
    with closing(get_conn(db_path)) as conn:
        with conn:
            conn.executescript(_SCHEMA_SQL)


def startup_reconcile_db(db_path: str | Path) -> int:
    """Mark leftover 'starting'/'running' tunnels as 'error' on dashboard startup."""
    now = utc_now_iso()
    with closing(get_conn(db_path)) as conn:
        with conn:
            rows = conn.execute(
                "SELECT id FROM tunnels WHERE actual_state IN ('starting', 'running')"
            ).fetchall()
            if not rows:
                return 0
            tunnel_ids = [row["id"] for row in rows]
            conn.execute(
                """
                UPDATE tunnels
                SET actual_state = 'error',
                    last_error = 'dashboard restarted',
                    pid = NULL,
                    updated_at = ?
                WHERE actual_state IN ('starting', 'running')
                """,
                (now,),
            )
            for tid in tunnel_ids:
                conn.execute(
                    """
                    UPDATE url_history
                    SET stopped_at = ?
                    WHERE tunnel_id = ? AND stopped_at IS NULL
                    """,
                    (now, tid),
                )
                conn.execute(
                    """
                    INSERT INTO audit_events (id, tunnel_id, action, detail, at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        tid,
                        "startup_reconcile",
                        "dashboard restarted",
                        now,
                    ),
                )
            return len(tunnel_ids)


def create_tunnel(
    db_path: str | Path,
    *,
    id: str,
    name: str,
    target_url: str,
    log_path: str,
    expires_at: str,
    desired_state: str = "running",
    actual_state: str = "stopped",
    notes: str | None = None,
    public_url: str | None = None,
    pid: int | None = None,
    last_error: str | None = None,
) -> dict[str, Any]:
    """Insert a new tunnel row and return it as a dict."""
    now = utc_now_iso()
    with closing(get_conn(db_path)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO tunnels (
                    id, name, target_url, public_url, pid,
                    desired_state, actual_state, log_path,
                    created_at, updated_at, expires_at, last_error, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    id,
                    name,
                    target_url,
                    public_url,
                    pid,
                    desired_state,
                    actual_state,
                    log_path,
                    now,
                    now,
                    expires_at,
                    last_error,
                    notes,
                ),
            )
            row = conn.execute("SELECT * FROM tunnels WHERE id = ?", (id,)).fetchone()
            return dict(row)


def get_tunnel(db_path: str | Path, tunnel_id: str) -> dict[str, Any] | None:
    """Fetch a single tunnel row by id."""
    with closing(get_conn(db_path)) as conn:
        row = conn.execute("SELECT * FROM tunnels WHERE id = ?", (tunnel_id,)).fetchone()
        return dict(row) if row is not None else None


def list_tunnels(db_path: str | Path) -> list[dict[str, Any]]:
    """List all tunnels ordered by created_at descending."""
    with closing(get_conn(db_path)) as conn:
        rows = conn.execute(
            "SELECT * FROM tunnels ORDER BY created_at DESC, id ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def update_tunnel(
    db_path: str | Path, tunnel_id: str, **fields: Any
) -> dict[str, Any] | None:
    """Update specified columns on a tunnel row and return the updated dict."""
    invalid = set(fields.keys()) - _TUNNEL_UPDATABLE_FIELDS
    if invalid:
        raise ValueError(f"Unsupported tunnel fields: {sorted(invalid)}")

    updates = dict(fields)
    updates["updated_at"] = utc_now_iso()

    set_clause = ", ".join(f"{col} = ?" for col in updates)
    values = list(updates.values()) + [tunnel_id]

    with closing(get_conn(db_path)) as conn:
        with conn:
            cur = conn.execute(
                f"UPDATE tunnels SET {set_clause} WHERE id = ?",
                values,
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM tunnels WHERE id = ?", (tunnel_id,)
            ).fetchone()
            return dict(row) if row is not None else None


def delete_tunnel(db_path: str | Path, tunnel_id: str) -> bool:
    """Delete a tunnel row (retaining url_history and audit_events)."""
    with closing(get_conn(db_path)) as conn:
        with conn:
            cur = conn.execute("DELETE FROM tunnels WHERE id = ?", (tunnel_id,))
            return cur.rowcount > 0


def count_running_tunnels(db_path: str | Path) -> int:
    """Return count of tunnels in 'starting' or 'running' actual_state."""
    with closing(get_conn(db_path)) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM tunnels WHERE actual_state IN ('starting', 'running')"
        ).fetchone()
        return int(row["cnt"])


def insert_url_history(
    db_path: str | Path,
    *,
    tunnel_id: str,
    public_url: str,
    started_at: str | None = None,
) -> dict[str, Any]:
    """Insert a new url_history row and return it as a dict."""
    entry_id = str(uuid.uuid4())
    started = started_at or utc_now_iso()
    with closing(get_conn(db_path)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO url_history (id, tunnel_id, public_url, started_at, stopped_at)
                VALUES (?, ?, ?, ?, NULL)
                """,
                (entry_id, tunnel_id, public_url, started),
            )
            row = conn.execute(
                "SELECT * FROM url_history WHERE id = ?", (entry_id,)
            ).fetchone()
            return dict(row)


def close_url_history(
    db_path: str | Path, tunnel_id: str, stopped_at: str | None = None
) -> int:
    """Set stopped_at on any open url_history rows for tunnel_id."""
    stopped = stopped_at or utc_now_iso()
    with closing(get_conn(db_path)) as conn:
        with conn:
            cur = conn.execute(
                """
                UPDATE url_history
                SET stopped_at = ?
                WHERE tunnel_id = ? AND stopped_at IS NULL
                """,
                (stopped, tunnel_id),
            )
            return cur.rowcount


def list_url_history(db_path: str | Path, tunnel_id: str) -> list[dict[str, Any]]:
    """List url_history entries for a tunnel ordered by started_at descending."""
    with closing(get_conn(db_path)) as conn:
        rows = conn.execute(
            "SELECT * FROM url_history WHERE tunnel_id = ? ORDER BY started_at DESC",
            (tunnel_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def record_audit_event(
    db_path: str | Path,
    *,
    action: str,
    tunnel_id: str | None = None,
    detail: str | None = None,
    at: str | None = None,
) -> dict[str, Any]:
    """Record an audit event and return it as a dict."""
    event_id = str(uuid.uuid4())
    timestamp = at or utc_now_iso()
    with closing(get_conn(db_path)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO audit_events (id, tunnel_id, action, detail, at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (event_id, tunnel_id, action, detail, timestamp),
            )
            row = conn.execute(
                "SELECT * FROM audit_events WHERE id = ?", (event_id,)
            ).fetchone()
            return dict(row)


def list_audit_events(
    db_path: str | Path, tunnel_id: str | None = None, limit: int = 100
) -> list[dict[str, Any]]:
    """List recent audit events, optionally filtered by tunnel_id."""
    with closing(get_conn(db_path)) as conn:
        if tunnel_id is not None:
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE tunnel_id = ? ORDER BY at DESC LIMIT ?",
                (tunnel_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]


def prune_old_records(
    db_path: str | Path, url_history_days: int = 7, audit_days: int = 30
) -> tuple[int, int]:
    """Prune closed url_history older than url_history_days and audit_events older than audit_days."""
    now = datetime.now(timezone.utc)
    history_cutoff = (now - timedelta(days=url_history_days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    audit_cutoff = (now - timedelta(days=audit_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with closing(get_conn(db_path)) as conn:
        with conn:
            cur_hist = conn.execute(
                "DELETE FROM url_history WHERE stopped_at IS NOT NULL AND stopped_at < ?",
                (history_cutoff,),
            )
            cur_audit = conn.execute(
                "DELETE FROM audit_events WHERE at < ?",
                (audit_cutoff,),
            )
            return cur_hist.rowcount, cur_audit.rowcount
