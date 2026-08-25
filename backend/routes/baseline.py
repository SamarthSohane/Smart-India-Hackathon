# backend/routes/baseline.py
"""
Route handler for baseline comparator execution.
"""

from fastapi import APIRouter, HTTPException, status
from backend.models.schemas import BaselineRequest, BaselineResponse
from backend.services.optimizer_service import OptimizerService

router = APIRouter(
    prefix="/baseline",
    tags=["Baseline"]
)


@router.post(
    "",
    response_model=BaselineResponse,
    status_code=status.HTTP_200_OK,
    summary="Execute baseline remediation strategy",
    description="Executes traditional CVSS severity-first remediation heuristic within the given time budget."
)
async def execute_baseline(request: BaselineRequest) -> BaselineResponse:
    """
    Execute baseline severity-first workflow.
    """
    if request.time_budget_hours < 0.0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="time_budget_hours must be non-negative (>= 0.0)."
        )

    try:
        return OptimizerService.run_baseline_comparator(request)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Baseline execution failed: {str(e)}"
        )
