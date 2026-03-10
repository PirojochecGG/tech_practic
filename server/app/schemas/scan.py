import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

CheckStatus = Literal["pass", "warn", "fail", "info"]
RiskLevel = Literal["info", "low", "medium", "high"]


class ScanRequest(BaseModel):
    target_url: str = Field(
        ...,
        min_length=1,
        examples=["https://example.com", "example.com"],
        description="Целевой URL для аудита. Поддерживаются HTTP и HTTPS.",
    )

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, value: str) -> str:
        raw = value.strip()

        if not raw:
            raise ValueError("URL не должен быть пустым.")

        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
            raw = f"https://{raw}"

        parsed = urlparse(raw)

        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("Поддерживаются только абсолютные URL с HTTP или HTTPS.")

        return raw


class ScanCheck(BaseModel):
    code: str
    title: str
    status: CheckStatus
    risk: RiskLevel
    details: str
    recommendation: str
    evidence: str | None = None


class ScanSummary(BaseModel):
    total_checks: int
    passed: int
    warnings: int
    failed: int
    informational: int
    score: int
    overall_risk: Literal["low", "medium", "high"]


class ScanMetadata(BaseModel):
    normalized_url: str
    final_url: str | None = None
    http_status: int | None = None
    server_header: str | None = None
    scanned_at: datetime


class ScanResponse(BaseModel):
    metadata: ScanMetadata
    summary: ScanSummary
    checks: list[ScanCheck]
