from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class CustomerCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    email: str = Field(..., min_length=3, max_length=150)


class CustomerOut(BaseModel):
    id: int
    name: str
    email: str

    model_config = {"from_attributes": True}


class AccountCreate(BaseModel):
    customer_id: int
    account_number: Optional[str] = Field(default=None, min_length=4, max_length=20)
    initial_balance: float = Field(default=0.0, ge=0.0)


class AccountOut(BaseModel):
    id: int
    account_number: str
    balance: float
    customer_id: int

    model_config = {"from_attributes": True}


class DepositRequest(BaseModel):
    amount: float = Field(..., gt=0.0)


class TransferRequest(BaseModel):
    sender_account_number: str = Field(..., min_length=4, max_length=20)
    receiver_account_number: str = Field(..., min_length=4, max_length=20)
    amount: float = Field(..., gt=0.0)


class TransactionOut(BaseModel):
    id: int
    sender_account_id: int
    receiver_account_id: int
    amount: float
    timestamp: datetime
    status: str

    model_config = {"from_attributes": True}


class SecureTransferRequest(BaseModel):
    """Transfer payload wrapped with cryptographic agility metadata and handshake envelope."""
    sender_account_number: str = Field(..., min_length=4, max_length=20)
    receiver_account_number: str = Field(..., min_length=4, max_length=20)
    amount: float = Field(..., gt=0.0)
    requested_mode: Optional[str] = Field(
        default=None,
        description="Requested crypto mode: CLASSICAL, HYBRID, or PQC. Defaults to active policy mode.",
    )
    policy_version: Optional[int] = Field(
        default=None,
        description="Client-observed policy version for rollback/tampering validation.",
    )
    fallback_ticket: Optional[dict] = Field(
        default=None,
        description="Signed authorization ticket required for legitimate downgrade/fallback.",
    )
    client_id: Optional[str] = Field(
        default=None,
        description="Optional caller identity bound to fallback tickets.",
    )
    client_ephemeral_public_b64: Optional[str] = Field(
        default=None,
        description="Optional client X25519 ephemeral public key (base64).",
    )
    simulated_tamper: Optional[dict] = Field(
        default=None,
        description="Optional adversarial metadata flag for simulation/evaluation hooks.",
    )


class SecureTransferResponse(BaseModel):
    transaction: Optional[TransactionOut] = None
    accepted: bool
    effective_mode: Optional[str] = None
    policy_version: int
    security_event: Optional[str] = None
    reason: str
    crypto_metrics: Optional[dict] = None
