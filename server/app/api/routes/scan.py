from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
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
    return await run_scan(request.target_url, settings)