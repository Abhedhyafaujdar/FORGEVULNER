from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import Settings, get_settings
from scanner.tls.analyzer import TlsAnalysisResult, TlsAnalyzer

router = APIRouter(prefix="/tls", tags=["SSL/TLS Analyzer (Module D)"])


class TlsAnalysisRequest(BaseModel):
    """Request payload for SSL/TLS configuration analysis."""

    target: str = Field(..., min_length=1, max_length=512)
    port: int | None = Field(default=None, ge=1, le=65535)
    explicit_authorization: bool = Field(default=False)


@router.post(
    "/analyze",
    response_model=TlsAnalysisResult,
    summary="Run Module D SSL/TLS and certificate analysis",
)
def analyze_tls(
    payload: TlsAnalysisRequest,
    settings: Annotated[Settings, Depends(get_settings)],
) -> TlsAnalysisResult:
    """Inspect TLS protocol version, cipher suite, and X.509 certificate metadata."""
    authorizer = TargetAuthorizer(settings)
    analyzer = TlsAnalyzer(authorizer)

    try:
        return analyzer.analyze(
            payload.target,
            port=payload.port,
            explicit_authorization=payload.explicit_authorization,
        )
    except TargetAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"TLS connection failed: {exc}",
        ) from exc
