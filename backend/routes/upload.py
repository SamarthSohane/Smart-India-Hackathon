# backend/routes/upload.py
"""
Route handler for vulnerability scanner file upload and optimization ingestion.
"""

from fastapi import APIRouter, UploadFile, File, Form, HTTPException, status
from backend.models.schemas import OptimizeResponse, VulnerabilitiesListResponse
from backend.services.optimizer_service import OptimizerService

router = APIRouter(
    tags=["File Ingestion & Enrichment"]
)


@router.post(
    "/upload-and-optimize",
    response_model=OptimizeResponse,
    status_code=status.HTTP_200_OK,
    summary="Upload vulnerability file and optimize remediation plan",
    description=(
        "Accepts a vulnerability report (CSV or JSON format from Nessus, Trivy, Qualys, etc.), "
        "enriches CVEs using NVD, FIRST EPSS, and CISA KEV catalog, calculates composite risk ROI, "
        "and executes the 0/1 Knapsack optimization algorithm against the provided time budget."
    )
)
@router.post(
    "/api/upload-and-optimize",
    response_model=OptimizeResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False
)
async def upload_and_optimize(
    file: UploadFile = File(..., description="Vulnerability scanner export file (CSV or JSON)"),
    time_budget_hours: float = Form(..., description="Total available remediation hours (>= 0.0)")
) -> OptimizeResponse:
    """
    Ingest, enrich, and optimize remediation for an uploaded scan report.
    """
    if time_budget_hours < 0.0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="time_budget_hours must be non-negative (>= 0.0)."
        )

    try:
        content = await file.read()
        filename = file.filename or "uploaded_scan"
        return OptimizerService.upload_and_optimize(
            file_bytes=content,
            filename=filename,
            time_budget_hours=time_budget_hours
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to process and optimize uploaded file: {str(e)}"
        )


@router.post(
    "/upload-preview",
    response_model=VulnerabilitiesListResponse,
    status_code=status.HTTP_200_OK,
    summary="Upload and preview enriched vulnerabilities from report",
    description="Parses and enriches an uploaded scanner file without running knapsack optimization immediately."
)
@router.post(
    "/api/upload-preview",
    response_model=VulnerabilitiesListResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False
)
async def upload_preview(
    file: UploadFile = File(..., description="Vulnerability scanner export file (CSV or JSON)")
) -> VulnerabilitiesListResponse:
    """
    Ingest and enrich an uploaded vulnerability scan file.
    """
    try:
        content = await file.read()
        filename = file.filename or "uploaded_scan"
        return OptimizerService.upload_preview(
            file_bytes=content,
            filename=filename
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to parse and enrich uploaded file: {str(e)}"
        )
