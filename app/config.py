"""Configuration management for tunnel-dash."""

from __future__ import annotations

from dataclasses import dataclass
import os


_DISALLOWED_BIND_HOSTS = {"", "0.0.0.0", "::", "[::]"}


@dataclass(slots=True)
class Settings:
    """Application settings loaded from environment variables or test overrides."""

    dashboard_password: str = ""
    cloudflared_bin: str = "cloudflared"
    db_path: str = "./data/db.sqlite"
    log_dir: str = "./data/logs"
    bind_host: str = "127.0.0.1"
    bind_port: int = 8080
    default_ttl_seconds: int = 7200
    max_ttl_seconds: int = 43200
    max_tunnels: int = 10
    secret_key: str | None = None

    def __post_init__(self) -> None:
        if self.bind_host.strip() in _DISALLOWED_BIND_HOSTS:
            raise ValueError(
                f"BIND_HOST must be a specific loopback/local interface, got {self.bind_host!r}"
            )
        if not (1 <= self.bind_port <= 65535):
            raise ValueError(f"BIND_PORT must be in 1..65535, got {self.bind_port}")
        if self.default_ttl_seconds < 60:
            raise ValueError(
                f"DEFAULT_TTL_SECONDS must be >= 60, got {self.default_ttl_seconds}"
            )
        if self.max_ttl_seconds < 60:
            raise ValueError(
                f"MAX_TTL_SECONDS must be >= 60, got {self.max_ttl_seconds}"
            )
        if self.max_tunnels < 1:
            raise ValueError(f"MAX_TUNNELS must be >= 1, got {self.max_tunnels}")


def get_settings() -> Settings:
    """Load Settings from environment variables."""
    secret = os.environ.get("SECRET_KEY")
    return Settings(
        dashboard_password=os.environ.get("DASHBOARD_PASSWORD", ""),
        cloudflared_bin=os.environ.get("CLOUDFLARED_BIN", "cloudflared"),
        db_path=os.environ.get("DB_PATH", "./data/db.sqlite"),
        log_dir=os.environ.get("LOG_DIR", "./data/logs"),
        bind_host=os.environ.get("BIND_HOST", "127.0.0.1"),
        bind_port=int(os.environ.get("BIND_PORT", "8080")),
        default_ttl_seconds=int(os.environ.get("DEFAULT_TTL_SECONDS", "7200")),
        max_ttl_seconds=int(os.environ.get("MAX_TTL_SECONDS", "43200")),
        max_tunnels=int(os.environ.get("MAX_TUNNELS", "10")),
        secret_key=secret if secret else None,
    )
