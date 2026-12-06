from typing import Annotated

import requests
from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import Settings, get_settings
from backend.app.schemas.target import TargetValidationRequest
from scanner.http.engine import HttpSecurityEngine, HttpSecurityResult
from scanner.http_client import SafeHttpClient

router = APIRouter(prefix="/http", tags=["HTTP Security (Module C)"])


@router.post(
    "/analyze",
    response_model=HttpSecurityResult,
    summary="Run Module C HTTP security header and cookie analysis",
)
def analyze_http_security(
    payload: TargetValidationRequest,
    settings: Annotated[Settings, Depends(get_settings)],
) -> HttpSecurityResult:
    """Evaluate HTTP security headers and cookie attributes on an authorized target."""
    authorizer = TargetAuthorizer(settings)
    http_client = SafeHttpClient(settings, authorizer)
    engine = HttpSecurityEngine(authorizer, http_client)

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
