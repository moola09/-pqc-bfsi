from typing import Optional
from pydantic import BaseModel, Field


class PolicyTransitionRequest(BaseModel):
    target_mode: str = Field(..., description="CLASSICAL, HYBRID, or PQC")
    actor: str = Field(default="crypto_governance_officer", min_length=1)
    reason: str = Field(default="Scheduled PQC migration stage", min_length=1)
    minimum_allowed_mode: Optional[str] = None
    allow_authorized_fallback: Optional[bool] = None
    authorized_emergency_rollback: bool = False


class FallbackTicketRequest(BaseModel):
    target_mode: str = Field(..., description="CLASSICAL or HYBRID")
    reason_code: str = Field(
        default="LEGACY_HSM_MAINTENANCE",
        description="LEGACY_HSM_MAINTENANCE, PARTNER_GATEWAY_COMPAT, or REGULATORY_CONTINUITY_WINDOW",
    )
    client_id: str = Field(default="partner-core-gateway", min_length=1)
    ttl_seconds: int = Field(default=300, ge=1, le=86400)
    max_uses: int = Field(default=1, ge=1, le=1000)
