# backend/main.py
"""
Cyber-ROI Optimizer - Main FastAPI Application Entrypoint.
Responsible for application initialization, CORS middleware, router registration,
and health check endpoints.
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError

from backend.routes.vulnerabilities import router as vulnerabilities_router
from backend.routes.optimize import router as optimize_router
from backend.routes.baseline import router as baseline_router
from backend.routes.upload import router as upload_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifespan context manager for startup and shutdown event handling.
    """
    print("[Cyber-ROI Optimizer] Backend service starting up...")
    # Pre-warm KEV catalog in memory
    try:
        from backend.services.enrichment_service import EnrichmentService
        EnrichmentService.load_kev_catalog()
    except Exception as e:
        print(f"[Cyber-ROI Optimizer] Non-critical KEV warmup note: {e}")
    yield
    print("[Cyber-ROI Optimizer] Backend service shutting down...")


app = FastAPI(
    title="Cyber-ROI Optimizer API",
    description=(
        "Production-ready backend API for the Cybersecurity Risk-Remediation "
        "Optimization Platform ('Cyber-ROI Optimizer'). Maximizes risk reduction ROI "
        "under constrained remediation time budgets with automated scanner ingestion "
        "and threat intelligence enrichment."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

# ------------------------------------------------------------------------------
# CORS Configuration
# ------------------------------------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:5173",
        "http://localhost:8080",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:8080",
        "*",  # Permissive for development & demo environments
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------------------
# Custom Exception Handlers
# ------------------------------------------------------------------------------
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """
    Standardize Pydantic validation error responses.
    """
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "Validation Error",
            "message": "Invalid request payload structure or parameters.",
            "details": exc.errors(),
        },
    )


# ------------------------------------------------------------------------------
# Health & Status Endpoints
# ------------------------------------------------------------------------------
@app.get(
    "/",
    tags=["Health"],
    summary="Root service status",
    description="Returns service name, version, and health status."
)
async def root():
    return {
        "service": "Cyber-ROI Optimizer API",
        "status": "online",
        "version": "1.0.0",
        "documentation": "/docs",
    }


@app.get(
    "/health",
    tags=["Health"],
    summary="Service health check",
    description="Endpoint for container probes and health checks."
)
async def health_check():
    return {
        "status": "healthy",
        "service": "cyber-roi-optimizer-backend"
    }


# ------------------------------------------------------------------------------
# Router Registration
# ------------------------------------------------------------------------------
app.include_router(vulnerabilities_router)
app.include_router(optimize_router)
app.include_router(baseline_router)
app.include_router(upload_router)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
