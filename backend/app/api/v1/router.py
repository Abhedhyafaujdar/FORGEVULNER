from fastapi import APIRouter

from backend.app.api.v1.health import router as health_router
from backend.app.api.v1.http_security import router as http_security_router
from backend.app.api.v1.network import router as network_router
from backend.app.api.v1.recon import router as recon_router
from backend.app.api.v1.scans import router as scans_router
from backend.app.api.v1.targets import router as targets_router
from backend.app.api.v1.tls import router as tls_router
from backend.app.api.v1.vulnerabilities import router as vulnerabilities_router

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health_router)
api_router.include_router(targets_router)
api_router.include_router(recon_router)
api_router.include_router(http_security_router)
api_router.include_router(network_router)
api_router.include_router(tls_router)
api_router.include_router(vulnerabilities_router)
api_router.include_router(scans_router)
