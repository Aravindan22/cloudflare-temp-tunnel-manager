"""HTML UI routes for tunnel-dash."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.auth import (
    clear_session_cookie,
    create_session_cookie,
    get_client_ip,
    get_current_session,
    require_auth_ui,
    require_csrf,
    set_session_cookie,
    verify_password,
)
from app.db import count_running_tunnels, get_tunnel, list_tunnels, list_url_history


router = APIRouter()


def _base_context(request: Request, session: dict | None = None) -> dict:
    settings = request.app.state.settings
    cf_available = bool(getattr(request.app.state, "cloudflared_available", False))
    cf_version = getattr(request.app.state, "cloudflared_version", None)
    health = {
        "cloudflared": cf_available,
        "version": cf_version,
        "running_count": count_running_tunnels(settings.db_path),
        "max_tunnels": settings.max_tunnels,
    }
    return {
        "cloudflared_available": cf_available,
        "health": health,
        "csrf_token": session["csrf"] if session else "",
    }


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    """Render login page or redirect to / if already authenticated."""
    session = get_current_session(request)
    if session is not None:
        return RedirectResponse(url="/", status_code=303)

    templates = request.app.state.templates
    ctx = {
        "cloudflared_available": bool(
            getattr(request.app.state, "cloudflared_available", False)
        ),
        "csrf_token": "",
        "error": None,
    }
    return templates.TemplateResponse(request, "login.html", ctx)


@router.post("/login")
def login_submit(request: Request, password: str = Form(default="")):
    """Authenticate password with per-IP rate limiting and set session cookie."""
    settings = request.app.state.settings
    templates = request.app.state.templates
    limiter = request.app.state.rate_limiter
    ip = get_client_ip(request)

    allowed, retry_after = limiter.check_and_record(ip)
    if not allowed:
        ctx = {
            "cloudflared_available": bool(
                getattr(request.app.state, "cloudflared_available", False)
            ),
            "csrf_token": "",
            "error": f"Too many login attempts. Retry after {retry_after} seconds.",
        }
        return templates.TemplateResponse(
            request,
            "login.html",
            ctx,
            status_code=429,
            headers={"Retry-After": str(retry_after)},
        )

    if not verify_password(password, settings.dashboard_password):
        ctx = {
            "cloudflared_available": bool(
                getattr(request.app.state, "cloudflared_available", False)
            ),
            "csrf_token": "",
            "error": "Invalid password.",
        }
        return templates.TemplateResponse(
            request, "login.html", ctx, status_code=401
        )

    limiter.reset(ip)
    cookie_val, _csrf = create_session_cookie(request.app.state.secret_key)
    resp = RedirectResponse(url="/", status_code=303)
    set_session_cookie(resp, cookie_val)
    return resp


@router.post("/logout")
def logout_submit(
    _session: dict = Depends(require_csrf),
):
    """Clear session cookie and redirect to /login."""
    resp = RedirectResponse(url="/login", status_code=303)
    clear_session_cookie(resp)
    return resp


@router.get("/", response_class=HTMLResponse)
def list_page(
    request: Request,
    session: dict = Depends(require_auth_ui),
):
    """Render main tunnel list page."""
    settings = request.app.state.settings
    templates = request.app.state.templates
    ctx = _base_context(request, session)
    ctx["tunnels"] = list_tunnels(settings.db_path)
    return templates.TemplateResponse(request, "list.html", ctx)


@router.get("/tunnels/new", response_class=HTMLResponse)
def new_tunnel_page(
    request: Request,
    session: dict = Depends(require_auth_ui),
):
    """Render new tunnel creation form."""
    templates = request.app.state.templates
    ctx = _base_context(request, session)
    return templates.TemplateResponse(request, "new.html", ctx)


@router.get("/tunnels/{tunnel_id}", response_class=HTMLResponse)
def detail_tunnel_page(
    tunnel_id: str,
    request: Request,
    session: dict = Depends(require_auth_ui),
):
    """Render tunnel detail, edit form, log tail, and URL history."""
    settings = request.app.state.settings
    templates = request.app.state.templates

    tunnel = get_tunnel(settings.db_path, tunnel_id)
    if tunnel is None:
        raise HTTPException(status_code=404, detail="Tunnel not found")

    ctx = _base_context(request, session)
    ctx["tunnel"] = tunnel
    ctx["history"] = list_url_history(settings.db_path, tunnel_id)
    return templates.TemplateResponse(request, "detail.html", ctx)
