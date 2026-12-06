from typing import Annotated

import requests
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import Settings, get_settings
from scanner.http_client import SafeHttpClient
from scanner.vulnerabilities.engine import (
    VulnerabilityAssessmentEngine,
    VulnerabilityAssessmentResult,
)

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerability Assessment (Module E)"])


class VulnerabilityAssessmentRequest(BaseModel):
    """Request payload for controlled web vulnerability assessment."""

    target: str = Field(..., min_length=1, max_length=512)
    explicit_authorization: bool = Field(default=False)
    enable_active_probes: bool = Field(
        default=False,
        description="Enable benign non-destructive parameter reflection probes.",
    )


@router.post(
    "/assess",
    response_model=VulnerabilityAssessmentResult,
    summary="Run Module E passive and controlled vulnerability assessment",
)
def assess_vulnerabilities(
    payload: VulnerabilityAssessmentRequest,
    settings: Annotated[Settings, Depends(get_settings)],
) -> VulnerabilityAssessmentResult:
    """Assess an authorized target for common web vulnerability indicators."""
    authorizer = TargetAuthorizer(settings)
    http_client = SafeHttpClient(settings, authorizer)
    engine = VulnerabilityAssessmentEngine(authorizer, http_client)

    try:
        return engine.assess(
            payload.target,
            explicit_authorization=payload.explicit_authorization,
            enable_active_probes=payload.enable_active_probes,
        )
    except TargetAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except requests.RequestException as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Target HTTP request failed: {exc}",
        ) from exc
