"""Central settings from environment variables. Safe, slow defaults by default."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./evidence/fuzz.db"
    rate_limit_rps: float = 5.0
    request_timeout_s: float = 10.0
    max_tests: int = 60
    log_level: str = "INFO"
    user_agent: str = "ApiFuzzFramework/1.0 (authorized-local-lab)"

    @classmethod
    def from_env(cls) -> "Settings":
        settings = cls(
            database_url=os.getenv("DATABASE_URL", cls.database_url),
            rate_limit_rps=float(os.getenv("RATE_LIMIT_RPS", cls.rate_limit_rps)),
            request_timeout_s=float(os.getenv("REQUEST_TIMEOUT_S", cls.request_timeout_s)),
            max_tests=int(os.getenv("MAX_TESTS", cls.max_tests)),
            log_level=os.getenv("LOG_LEVEL", cls.log_level).upper(),
            user_agent=os.getenv("USER_AGENT", cls.user_agent),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if self.rate_limit_rps <= 0:
            raise ValueError("RATE_LIMIT_RPS must be greater than zero")
        if self.request_timeout_s <= 0:
            raise ValueError("REQUEST_TIMEOUT_S must be greater than zero")
        if self.max_tests <= 0:
            raise ValueError("MAX_TESTS must be greater than zero")
        if self.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"Unsupported LOG_LEVEL: {self.log_level}")
        if not self.database_url:
            raise ValueError("DATABASE_URL must not be empty")
