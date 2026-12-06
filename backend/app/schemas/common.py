from pydantic import BaseModel

from backend.app.core.config import ScanMode


class HealthResponse(BaseModel):
    """Health check response payload."""

    status: str
    app_name: str
    version: str
    environment: str
    scan_mode: ScanMode
    database: str
