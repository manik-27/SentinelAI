from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str = "data/sentinelai.db"
    token_secret: str = "development-only-change-me"
    token_ttl_minutes: int = 60
    allow_bootstrap: bool = False
    openai_api_key: str | None = None
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4.1-mini"

    @classmethod
    def from_env(cls) -> Settings:
        try:
            ttl = int(os.getenv("SENTINEL_TOKEN_TTL_MINUTES", "60"))
        except ValueError as exc:
            raise ValueError("SENTINEL_TOKEN_TTL_MINUTES must be an integer") from exc
        if ttl < 5 or ttl > 1440:
            raise ValueError("SENTINEL_TOKEN_TTL_MINUTES must be between 5 and 1440")
        return cls(db_path=os.getenv("SENTINEL_DB_PATH", "data/sentinelai.db"),
                   token_secret=os.getenv("SENTINEL_TOKEN_SECRET", "development-only-change-me"),
                   token_ttl_minutes=ttl,
                   allow_bootstrap=os.getenv("SENTINEL_ALLOW_BOOTSTRAP", "false").lower() == "true",
                   openai_api_key=os.getenv("OPENAI_API_KEY") or None,
                   openai_base_url=os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
                   openai_model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini"))
