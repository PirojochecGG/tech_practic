from fastapi import APIRouter, Depends, HTTPException

from app.core.config import Settings, get_settings
from app.core.url_validation import URLValidationError, normalize_target_url
from app.schemas.scan import ScanRequest, ScanResponse
from app.services.scanner import run_scan

router = APIRouter()


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/scan", response_model=ScanResponse)
async def scan_target(
    request: ScanRequest,
    settings: Settings = Depends(get_settings),
) -> ScanResponse:
    try:
        validated = normalize_target_url(
            request.target_url,
            allow_private_targets=settings.lab_only_mode,
        )
    except URLValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return await run_scan(validated.normalized_url, settings, request.options)
