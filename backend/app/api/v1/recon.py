from typing import Annotated

import requests
from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import Settings, get_settings
from backend.app.schemas.target import TargetValidationRequest
from scanner.http_client import SafeHttpClient
from scanner.reconnaissance.engine import ReconEngine, ReconResult

router = APIRouter(prefix="/recon", tags=["Reconnaissance (Module A)"])


@router.post(
    "/analyze",
    response_model=ReconResult,
    summary="Run Module A reconnaissance against an authorized target",
)
def analyze_recon(
    payload: TargetValidationRequest,
    settings: Annotated[Settings, Depends(get_settings)],
) -> ReconResult:
    """Execute DNS, banner, and technology fingerprinting on an authorized target."""
    authorizer = TargetAuthorizer(settings)
    http_client = SafeHttpClient(settings, authorizer)
    engine = ReconEngine(authorizer, http_client)

    try:
        return engine.run(
            payload.target,
            explicit_authorization=payload.explicit_authorization,
        )
    except TargetAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except requests.RequestException as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Target HTTP request failed: {exc}",
        ) from exc
