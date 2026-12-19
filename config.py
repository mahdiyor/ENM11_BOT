"""Configuration loaded from environment variables. Nothing secret lives in source."""
from __future__ import annotations

import os
from dataclasses import dataclass


class ConfigError(RuntimeError):
    pass


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"Missing required environment variable: {name}")
    return value


@dataclass(frozen=True)
class Config:
    bot_token: str
    admin_id: int
    api_base_url: str
    api_secret: str
    log_level: str = "INFO"
    request_timeout: float = 15.0

    @classmethod
    def from_env(cls) -> "Config":
        token = _required("BOT_TOKEN")
        if ":" not in token:
            raise ConfigError("BOT_TOKEN does not look like a Telegram bot token.")
        admin_raw = _required("ADMIN_TELEGRAM_ID")
        if not admin_raw.isdigit() or int(admin_raw) <= 0:
            raise ConfigError("ADMIN_TELEGRAM_ID must be a positive numeric Telegram user id.")
        base = _required("API_BASE_URL").rstrip("/")
        if not base.startswith("https://"):
            raise ConfigError("API_BASE_URL must use HTTPS.")
        secret = _required("BOT_API_SECRET")
        if len(secret) < 32:
            raise ConfigError("BOT_API_SECRET must be at least 32 characters.")
        return cls(
            bot_token=token,
            admin_id=int(admin_raw),
            api_base_url=base,
            api_secret=secret,
            log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        )

    def __repr__(self) -> str:  # never print secrets
        return f"Config(admin_id={self.admin_id}, api_base_url={self.api_base_url!r}, secrets=<hidden>)"
