from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetValidationResult


class TargetValidationRequest(BaseModel):
    """Request payload for verifying target scope and authorization."""

    target: str = Field(..., min_length=1, max_length=512, description="Target URL or hostname")
    explicit_authorization: bool = Field(
        default=False,
        description="Required confirmation for non-loopback allowlisted targets.",
    )


class TargetValidationResponse(BaseModel):
    """Response payload wrapping TargetValidationResult."""

    validation: TargetValidationResult
