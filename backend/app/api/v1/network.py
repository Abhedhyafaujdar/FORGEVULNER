from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import Settings, get_settings
from scanner.network.port_scanner import PortScanResult, TcpPortScanner

router = APIRouter(prefix="/network", tags=["Port Scanner (Module B)"])


class PortScanRequest(BaseModel):
    """Request payload for TCP port scanning."""

    target: str = Field(..., min_length=1, max_length=512)
    ports: list[int] | None = Field(default=None, description="Optional list of TCP ports")
    use_nmap: bool = Field(default=False, description="Use Nmap if installed on PATH")
    explicit_authorization: bool = Field(default=False)


@router.post(
    "/scan",
    response_model=PortScanResult,
    summary="Run Module B TCP port scan against an authorized target",
)
def scan_ports(
    payload: PortScanRequest,
    settings: Annotated[Settings, Depends(get_settings)],
) -> PortScanResult:
    """Scan TCP ports on an authorized target using Python sockets or Nmap."""
    authorizer = TargetAuthorizer(settings)
    scanner = TcpPortScanner(authorizer)

    try:
        return scanner.scan(
            payload.target,
            ports=payload.ports,
            explicit_authorization=payload.explicit_authorization,
            use_nmap=payload.use_nmap,
        )
    except TargetAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
