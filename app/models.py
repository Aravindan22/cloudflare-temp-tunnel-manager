"""Pydantic models and record structures for tunnel-dash."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict


class TunnelCreate(BaseModel):
    """Request body for creating a tunnel."""

    name: str
    target_url: str
    ttl_seconds: int | None = None
    notes: str | None = None


class TunnelPatch(BaseModel):
    """Request body for updating a tunnel."""

    name: str | None = None
    target_url: str | None = None
    expires_at: str | None = None
    notes: str | None = None


class TunnelOut(BaseModel):
    """Serialized tunnel representation."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    target_url: str
    public_url: str | None = None
    pid: int | None = None
    desired_state: str
    actual_state: str
    log_path: str
    created_at: str
    updated_at: str
    expires_at: str
    last_error: str | None = None
    notes: str | None = None
    retargeted: bool | None = None


class UrlHistoryOut(BaseModel):
    """Serialized URL history entry."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    tunnel_id: str
    public_url: str
    started_at: str
    stopped_at: str | None = None


class AuditEventOut(BaseModel):
    """Serialized audit event entry."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    tunnel_id: str | None = None
    action: str
    detail: str | None = None
    at: str


@dataclass(slots=True)
class TunnelRecord:
    """Lightweight dataclass representation of a tunnel database row."""

    id: str
    name: str
    target_url: str
    public_url: str | None
    pid: int | None
    desired_state: str
    actual_state: str
    log_path: str
    created_at: str
    updated_at: str
    expires_at: str
    last_error: str | None = None
    notes: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TunnelRecord:
        return cls(
            id=data["id"],
            name=data["name"],
            target_url=data["target_url"],
            public_url=data.get("public_url"),
            pid=data.get("pid"),
            desired_state=data["desired_state"],
            actual_state=data["actual_state"],
            log_path=data["log_path"],
            created_at=data["created_at"],
            updated_at=data["updated_at"],
            expires_at=data["expires_at"],
            last_error=data.get("last_error"),
            notes=data.get("notes"),
        )
