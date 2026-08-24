# backend/routes/vulnerabilities.py
"""
Route handler for vulnerability retrieval and inspection.
"""

from typing import Optional
from fastapi import APIRouter, Query, HTTPException, status
from backend.models.schemas import VulnerabilitiesListResponse
from backend.services.optimizer_service import OptimizerService

router = APIRouter(
    prefix="/vulnerabilities",
    tags=["Vulnerabilities"]
)


@router.get(
    "",
    response_model=VulnerabilitiesListResponse,
    summary="List all loaded vulnerabilities",
    description="Returns the list of loaded vulnerability records enriched with risk scores, ROI, and exploit metrics."
)
async def get_vulnerabilities(
    cve_id: Optional[str] = Query(None, description="Filter by CVE identifier substring"),
    kev_only: bool = Query(False, description="Filter only vulnerabilities present in CISA KEV catalog")
) -> VulnerabilitiesListResponse:
    """
    Retrieve vulnerability dataset with optional filtering.
    """
    try:
        return OptimizerService.list_vulnerabilities(cve_id=cve_id, kev_only=kev_only)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve vulnerability records: {str(e)}"
        )
