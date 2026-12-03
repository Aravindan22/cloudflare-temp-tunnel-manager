"""FastAPI application factory and lifespan management for tunnel-dash."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
import shutil
import subprocess

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.auth import LoginRateLimiter, get_secret_key
from app.config import Settings, get_settings
from app.db import init_db, startup_reconcile_db
from app.process import CloudflaredProcessManager, TunnelProcessManager
from app.reconciler import reconciler_loop
from app.routes_api import router as api_router
from app.routes_ui import router as ui_router


logger = logging.getLogger(__name__)

_APP_DIR = Path(__file__).resolve().parent


def _probe_cloudflared(cloudflared_bin: str) -> tuple[bool, str | None]:
    """Check whether cloudflared binary is available and capture its version."""
    resolved = shutil.which(cloudflared_bin)
    if not resolved:
        logger.warning(
            "cloudflared binary %r not found on PATH; tunnels cannot be started",
            cloudflared_bin,
        )
        return False, None

    try:
        proc = subprocess.run(
            [resolved, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        output = (proc.stdout or proc.stderr or "").strip()
        version = output.splitlines()[0].strip() if output else None
        return True, version
    except Exception as exc:
        logger.warning("Failed to run %r --version: %s", resolved, exc)
        return True, None


def create_app(
    settings: Settings | None = None,
    process_manager: TunnelProcessManager | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = settings or get_settings()
    pm = process_manager or CloudflaredProcessManager(cfg)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        init_db(cfg.db_path)
        os.makedirs(cfg.log_dir, mode=0o700, exist_ok=True)
        os.chmod(cfg.log_dir, 0o700)

        cf_ok, cf_ver = _probe_cloudflared(cfg.cloudflared_bin)
        application.state.cloudflared_available = cf_ok
        application.state.cloudflared_version = cf_ver

        startup_reconcile_db(cfg.db_path)

        reconcile_task = asyncio.create_task(reconciler_loop(cfg, pm))
        try:
            yield
        finally:
            reconcile_task.cancel()
            try:
                await reconcile_task
            except asyncio.CancelledError:
                pass
            await pm.shutdown()

    application = FastAPI(title="Quick Tunnel Dashboard", lifespan=lifespan)

    application.state.settings = cfg
    application.state.secret_key = get_secret_key(cfg)
    application.state.process_manager = pm
    application.state.rate_limiter = LoginRateLimiter()
    application.state.templates = Jinja2Templates(
        directory=str(_APP_DIR / "templates")
    )
    application.state.cloudflared_available = False
    application.state.cloudflared_version = None

    application.mount(
        "/static",
        StaticFiles(directory=str(_APP_DIR / "static")),
        name="static",
    )

    application.include_router(api_router)
    application.include_router(ui_router)

    return application


app = create_app()
