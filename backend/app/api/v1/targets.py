import logging
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.authorization import TargetAuthorizer
from backend.app.core.config import Settings, get_settings
from backend.app.db.database import get_db
from backend.app.db.models import AuditEvent
from backend.app.schemas.target import TargetValidationRequest, TargetValidationResponse

router = APIRouter(prefix="/targets", tags=["Targets"])
audit_logger = logging.getLogger("forgevulner.audit")


class AuditEventItem(BaseModel):
    """Serialized audit trail record."""

    id: int
    event_type: str
    target: str
    outcome: str
    detail: str
    created_at: datetime


@router.get(
    "/audit-events",
    response_model=list[AuditEventItem],
    summary="List recent target authorization audit events",
)
def list_audit_events(db: Annotated[Session, Depends(get_db)]) -> list[AuditEventItem]:
    """Return recent target authorization audit events from SQLite."""
    events = db.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(50)).all()
    return [
        AuditEventItem(
            id=e.id,
            event_type=e.event_type,
            target=e.target,
            outcome=e.outcome,
            detail=e.detail,
            created_at=e.created_at,
        )
        for e in events
    ]


@router.post(
    "/validate",
    response_model=TargetValidationResponse,
    summary="Validate target scope and authorization",
)
def validate_target(
    payload: TargetValidationRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TargetValidationResponse:
    """Check whether a target complies with configured scope and authorization policy."""
    authorizer = TargetAuthorizer(settings)
    result = authorizer.validate(
        payload.target,
        explicit_authorization=payload.explicit_authorization,
    )

    outcome = "authorized" if result.authorized else "rejected"
    audit_logger.info(
        "target_validation | target=%s | outcome=%s | mode=%s | reason=%s",
        payload.target,
        outcome,
        result.policy_mode.value,
        result.reason,
    )

    db.add(
        AuditEvent(
            event_type="target_validation",
            target=payload.target,
            outcome=outcome,
            detail=result.reason,
        )
    )
    db.commit()

    return TargetValidationResponse(validation=result)
