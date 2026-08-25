# backend/routes/optimize.py
"""
Route handler for optimization execution.
"""

from fastapi import APIRouter, HTTPException, status
from backend.models.schemas import OptimizeRequest, OptimizeResponse
from backend.services.optimizer_service import OptimizerService

router = APIRouter(
    prefix="/optimize",
    tags=["Optimization"]
)


@router.post(
    "",
    response_model=OptimizeResponse,
    status_code=status.HTTP_200_OK,
    summary="Execute remediation optimization",
    description=(
        "Optimizes vulnerability remediation selection within a given time budget "
        "using Knapsack ROI maximization and provides comparative baseline metrics."
    )
)
async def optimize_remediation(request: OptimizeRequest) -> OptimizeResponse:
    """
    Execute optimization workflow.
    """
    if request.time_budget_hours < 0.0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="time_budget_hours must be non-negative (>= 0.0)."
        )

    try:
        return OptimizerService.optimize_remediation(request)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Optimization execution failed: {str(e)}"
        )
