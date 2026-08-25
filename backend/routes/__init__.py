# backend/routes/__init__.py
"""
API Routes Package.
"""
from backend.routes.vulnerabilities import router as vulnerabilities_router
from backend.routes.optimize import router as optimize_router
from backend.routes.baseline import router as baseline_router
from backend.routes.upload import router as upload_router

__all__ = [
    "vulnerabilities_router",
    "optimize_router",
    "baseline_router",
    "upload_router",
]
