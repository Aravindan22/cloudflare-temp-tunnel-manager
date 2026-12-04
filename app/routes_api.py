"""JSON and plain-text API routes for tunnel-dash."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse

from app.auth import require_auth_api, require_csrf
from app.db import (
    count_running_tunnels,
    create_tunnel,
    delete_tunnel,
    get_tunnel,
    list_tunnels,
    list_url_history,
    record_audit_event,
    update_tunnel,
)
from app.models import TunnelCreate, TunnelPatch
from app.process import (
    ConflictError,
    InvalidLogPathError,
    ProcessManagerError,
    TooManyTunnelsError,
    TunnelNotFoundError,
    TunnelProcessManager,
)
from app.reconciler import scan_os_cloudflared_processes
from app.validator import (
    validate_expires_at,
    validate_name,
    validate_notes,
    validate_target_url,
    validate_ttl,
)


router = APIRouter()


def _get_pm(request: Request) -> TunnelProcessManager:
    return request.app.state.process_manager


def _map_process_error(exc: ProcessManagerError) -> HTTPException:
    if isinstance(exc, ConflictError):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, TooManyTunnelsError):
        return HTTPException(status_code=429, detail=str(exc))
    if isinstance(exc, TunnelNotFoundError):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, InvalidLogPathError):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail=str(exc))


@router.get("/healthz")
def healthz(request: Request) -> dict:
    """Return service health, cloudflared availability, and running tunnel counts."""
    settings = request.app.state.settings
    running_count = count_running_tunnels(settings.db_path)
    return {
        "ok": True,
        "cloudflared": bool(getattr(request.app.state, "cloudflared_available", False)),
        "version": getattr(request.app.state, "cloudflared_version", None),
        "running_count": running_count,
        "max_tunnels": settings.max_tunnels,
    }


@router.get("/api/tunnels")
def api_list_tunnels(
    request: Request,
    _session: dict = Depends(require_auth_api),
) -> list[dict]:
    """List all tunnels (without log contents)."""
    settings = request.app.state.settings
    return list_tunnels(settings.db_path)


@router.post("/api/tunnels", status_code=status.HTTP_201_CREATED)
async def api_create_tunnel(
    body: TunnelCreate,
    request: Request,
    _session: dict = Depends(require_csrf),
) -> dict:
    """Validate input, create tunnel record, and start cloudflared process."""
    settings = request.app.state.settings
    pm = _get_pm(request)

    try:
        name = validate_name(body.name)
        target_url = validate_target_url(body.target_url)
        ttl_seconds = validate_ttl(
            body.ttl_seconds,
            settings.default_ttl_seconds,
            settings.max_ttl_seconds,
        )
        notes = validate_notes(body.notes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if count_running_tunnels(settings.db_path) >= settings.max_tunnels:
        raise HTTPException(
            status_code=429,
            detail=f"Maximum concurrent tunnels ({settings.max_tunnels}) reached",
        )

    tunnel_id = str(uuid.uuid4())
    os.makedirs(settings.log_dir, mode=0o700, exist_ok=True)
    log_path = os.path.join(os.path.realpath(settings.log_dir), f"{tunnel_id}.log")
    expires_at = (
        datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    create_tunnel(
        settings.db_path,
        id=tunnel_id,
        name=name,
        target_url=target_url,
        log_path=log_path,
        expires_at=expires_at,
        desired_state="running",
        actual_state="stopped",
        notes=notes,
    )
    record_audit_event(
        settings.db_path,
        action="create",
        tunnel_id=tunnel_id,
        detail=f"target={target_url} ttl={ttl_seconds}s",
    )

    try:
        tunnel = await pm.start_tunnel(tunnel_id, target_url, log_path)
    except ProcessManagerError as exc:
        delete_tunnel(settings.db_path, tunnel_id)
        raise _map_process_error(exc) from exc

    return tunnel


@router.patch("/api/tunnels/{tunnel_id}")
async def api_patch_tunnel(
    tunnel_id: str,
    body: TunnelPatch,
    request: Request,
    _session: dict = Depends(require_csrf),
) -> dict:
    """Update tunnel metadata in DB, or retarget and restart if target_url changed."""
    settings = request.app.state.settings
    pm = _get_pm(request)

    tunnel = get_tunnel(settings.db_path, tunnel_id)
    if tunnel is None:
        raise HTTPException(status_code=404, detail="Tunnel not found")

    provided = body.model_fields_set
    updates: dict = {}
    new_target_url: str | None = None

    try:
        if "name" in provided:
            if body.name is None:
                raise ValueError("name cannot be null")
            updates["name"] = validate_name(body.name)
        if "target_url" in provided:
            if body.target_url is None:
                raise ValueError("target_url cannot be null")
            new_target_url = validate_target_url(body.target_url)
        if "expires_at" in provided:
            if body.expires_at is None:
                raise ValueError("expires_at cannot be null")
            updates["expires_at"] = validate_expires_at(
                body.expires_at, settings.max_ttl_seconds
            )
        if "notes" in provided:
            updates["notes"] = validate_notes(body.notes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    retarget = new_target_url is not None and new_target_url != tunnel["target_url"]

    if not retarget:
        lock = pm.get_lock(tunnel_id)
        if lock.locked():
            raise HTTPException(
                status_code=409,
                detail=f"Another operation is already in progress for tunnel {tunnel_id}",
            )
        async with lock:
            updated = (
                update_tunnel(settings.db_path, tunnel_id, **updates)
                if updates
                else get_tunnel(settings.db_path, tunnel_id)
            )
            if updated is None:
                raise HTTPException(status_code=404, detail="Tunnel not found")
            if updates:
                record_audit_event(
                    settings.db_path,
                    action="update",
                    tunnel_id=tunnel_id,
                    detail=",".join(sorted(updates.keys())),
                )
            result = dict(updated)
            result["retargeted"] = False
            return result

    if updates:
        if not pm.try_acquire_lock(tunnel_id):
            raise HTTPException(
                status_code=409,
                detail=f"Another operation is already in progress for tunnel {tunnel_id}",
            )
        update_tunnel(settings.db_path, tunnel_id, **updates)

    try:
        updated = await pm.retarget_tunnel(
            tunnel_id, new_target_url, tunnel["log_path"]
        )
    except ProcessManagerError as exc:
        raise _map_process_error(exc) from exc

    result = dict(updated)
    result["retargeted"] = True
    return result


@router.delete("/api/tunnels/{tunnel_id}")
async def api_delete_tunnel(
    tunnel_id: str,
    request: Request,
    _session: dict = Depends(require_csrf),
) -> dict:
    """Stop tunnel if running and delete tunnel row while keeping audit and url_history."""
    settings = request.app.state.settings
    pm = _get_pm(request)

    tunnel = get_tunnel(settings.db_path, tunnel_id)
    if tunnel is None:
        raise HTTPException(status_code=404, detail="Tunnel not found")

    if not pm.try_acquire_lock(tunnel_id):
        raise HTTPException(
            status_code=409,
            detail=f"Another operation is already in progress for tunnel {tunnel_id}",
        )

    if tunnel["actual_state"] in ("starting", "running") or tunnel.get("pid") is not None:
        try:
            await pm.stop_tunnel(tunnel_id)
        except ProcessManagerError as exc:
            raise _map_process_error(exc) from exc

    delete_tunnel(settings.db_path, tunnel_id)
    record_audit_event(
        settings.db_path,
        action="delete",
        tunnel_id=tunnel_id,
        detail=f"name={tunnel['name']}",
    )
    return {"ok": True, "id": tunnel_id}


@router.post("/api/tunnels/{tunnel_id}/start")
async def api_start_tunnel(
    tunnel_id: str,
    request: Request,
    _session: dict = Depends(require_csrf),
) -> dict:
    """Start a stopped or errored tunnel."""
    settings = request.app.state.settings
    pm = _get_pm(request)

    tunnel = get_tunnel(settings.db_path, tunnel_id)
    if tunnel is None:
        raise HTTPException(status_code=404, detail="Tunnel not found")

    if tunnel["actual_state"] in ("starting", "running"):
        raise HTTPException(
            status_code=409,
            detail=f"Tunnel is already {tunnel['actual_state']}",
        )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if tunnel["expires_at"] <= now_iso:
        new_expires_at = (
            datetime.now(timezone.utc)
            + timedelta(seconds=settings.default_ttl_seconds)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        update_tunnel(settings.db_path, tunnel_id, expires_at=new_expires_at)

    try:
        updated = await pm.start_tunnel(
            tunnel_id, tunnel["target_url"], tunnel["log_path"]
        )
    except ProcessManagerError as exc:
        raise _map_process_error(exc) from exc

    record_audit_event(settings.db_path, action="start", tunnel_id=tunnel_id)
    return updated


@router.post("/api/tunnels/{tunnel_id}/stop")
async def api_stop_tunnel(
    tunnel_id: str,
    request: Request,
    _session: dict = Depends(require_csrf),
) -> dict:
    """Stop a running or starting tunnel."""
    settings = request.app.state.settings
    pm = _get_pm(request)

    tunnel = get_tunnel(settings.db_path, tunnel_id)
    if tunnel is None:
        raise HTTPException(status_code=404, detail="Tunnel not found")

    try:
        updated = await pm.stop_tunnel(tunnel_id)
    except ProcessManagerError as exc:
        raise _map_process_error(exc) from exc

    record_audit_event(settings.db_path, action="stop", tunnel_id=tunnel_id)
    return updated


@router.get("/api/tunnels/{tunnel_id}/logs", response_class=PlainTextResponse)
def api_tunnel_logs(
    tunnel_id: str,
    request: Request,
    tail: int = Query(default=200, ge=1, le=2000),
    _session: dict = Depends(require_auth_api),
) -> PlainTextResponse:
    """Return the last `tail` lines of the tunnel log file as plain text."""
    settings = request.app.state.settings
    pm = _get_pm(request)

    tunnel = get_tunnel(settings.db_path, tunnel_id)
    if tunnel is None:
        raise HTTPException(status_code=404, detail="Tunnel not found")

    try:
        content = pm.read_log_tail(tunnel["log_path"], tail=tail)
    except ProcessManagerError as exc:
        raise _map_process_error(exc) from exc

    return PlainTextResponse(content)


@router.get("/api/tunnels/{tunnel_id}/history")
def api_tunnel_history(
    tunnel_id: str,
    request: Request,
    _session: dict = Depends(require_auth_api),
) -> list[dict]:
    """Return URL history entries for a tunnel."""
    settings = request.app.state.settings
    tunnel = get_tunnel(settings.db_path, tunnel_id)
    if tunnel is None:
        raise HTTPException(status_code=404, detail="Tunnel not found")

    return list_url_history(settings.db_path, tunnel_id)


@router.get("/api/os-processes")
def api_os_processes(
    request: Request,
    _session: dict = Depends(require_auth_api),
) -> dict:
    """Scan OS /proc for running cloudflared tunnel processes."""
    settings = request.app.state.settings
    processes = scan_os_cloudflared_processes(
        settings.cloudflared_bin, settings.db_path
    )
    return {"processes": processes}
