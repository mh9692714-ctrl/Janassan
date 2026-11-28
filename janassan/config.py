"""Runtime configuration, read from environment variables.

Variables:
    JANASSAN_HOME                 data directory (default ~/.janassan)
    JANASSAN_DB                   database file (default $JANASSAN_HOME/data/janassan.db)
    JANASSAN_SUBFINDER            path to the subfinder binary (default: found on PATH)
    JANASSAN_HTTP_TIMEOUT         HTTP timeout per request in seconds (default 60)
    JANASSAN_SUBFINDER_TIMEOUT    overall subfinder timeout in seconds (default 300)
    JANASSAN_SECURITYTRAILS_KEY   enables the securitytrails source
    JANASSAN_OTX_KEY              optional AlienVault OTX key
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from janassan import __version__
from janassan.exceptions import ConfigError


def _positive_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got '{raw}'.") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be greater than zero.")
    return value


@dataclass(frozen=True)
class Config:
    """Immutable application settings."""

    home: Path
    db_path: Path
    exports_dir: Path
    backups_dir: Path
    http_timeout: float = 60.0
    http_retries: int = 2
    http_backoff: float = 2.0
    subfinder_path: str = "subfinder"
    subfinder_timeout: float = 300.0
    securitytrails_api_key: str | None = None
    otx_api_key: str | None = None
    user_agent: str = f"Janassan/{__version__} (passive subdomain research)"

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        db_override: str | Path | None = None,
    ) -> Config:
        """Build a configuration from environment variables."""
        env = os.environ if env is None else env
        home = Path(env.get("JANASSAN_HOME") or Path.home() / ".janassan").expanduser()
        db_value = db_override or env.get("JANASSAN_DB")
        db_path = Path(db_value).expanduser() if db_value else home / "data" / "janassan.db"
        return cls(
            home=home,
            db_path=db_path,
            exports_dir=home / "exports",
            backups_dir=home / "backups",
            http_timeout=_positive_float(env, "JANASSAN_HTTP_TIMEOUT", 60.0),
            subfinder_path=env.get("JANASSAN_SUBFINDER") or "subfinder",
            subfinder_timeout=_positive_float(env, "JANASSAN_SUBFINDER_TIMEOUT", 300.0),
            securitytrails_api_key=env.get("JANASSAN_SECURITYTRAILS_KEY") or None,
            otx_api_key=env.get("JANASSAN_OTX_KEY") or None,
        )

    def ensure_directories(self) -> None:
        """Create the data, export and backup directories."""
        for directory in (self.db_path.parent, self.exports_dir, self.backups_dir):
            try:
                directory.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise ConfigError(f"Cannot create directory {directory}: {exc}") from exc
