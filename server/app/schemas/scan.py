from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

CheckStatus = Literal["pass", "warn", "fail", "info"]
RiskLevel = Literal["info", "low", "medium", "high"]


class ScanOptions(BaseModel):
    transport_security: bool = True
    security_headers: bool = True
    cross_origin_policy: bool = True
    cookie_security: bool = True
    exposure_checks: bool = True


class ScanRequest(BaseModel):
    target_url: str = Field(
        ...,
        min_length=1,
        examples=["https://example.com", "example.com"],
        description=(
            "Целевой URL для аудита. Поддерживаются HTTP и HTTPS; локальные и "
            "внутренние адреса запрещены, если не включен режим lab-only."
        ),
    )
    options: ScanOptions = Field(default_factory=ScanOptions)

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, value: str) -> str:
        raw = value.strip()

        if not raw:
            raise ValueError("URL не должен быть пустым.")

        return raw

    @model_validator(mode="after")
    def validate_options(self) -> "ScanRequest":
        if not any(self.options.model_dump().values()):
            raise ValueError("Нужно выбрать хотя бы один параметр проверки.")

        return self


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
