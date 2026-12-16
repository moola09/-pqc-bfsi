from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
import uuid

from crypto_layer.modes import CryptoMode
from crypto_layer.primitives import GovernanceSigner, sha256_hex

ALLOWED_FALLBACK_REASONS = frozenset(
    {
        "LEGACY_HSM_MAINTENANCE",
        "PARTNER_GATEWAY_COMPAT",
        "REGULATORY_CONTINUITY_WINDOW",
    }
)


def _migration_stage_for(mode: CryptoMode) -> str:
    return {
        CryptoMode.CLASSICAL: "PRE_MIGRATION",
        CryptoMode.HYBRID: "HYBRID_TRANSITION",
        CryptoMode.PQC: "POST_QUANTUM_ENFORCED",
    }[mode]


@dataclass
class PolicyState:
    """Signed, hash-chained cryptographic agility policy."""

    policy_version: int
    active_mode: str
    minimum_allowed_mode: str
    fallback_floor_mode: str
    migration_stage: str
    allow_authorized_fallback: bool
    prev_policy_hash: str
    updated_at: str
    updated_by: str
    reason: str
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "active_mode": self.active_mode,
            "minimum_allowed_mode": self.minimum_allowed_mode,
            "fallback_floor_mode": self.fallback_floor_mode,
            "migration_stage": self.migration_stage,
            "allow_authorized_fallback": self.allow_authorized_fallback,
            "prev_policy_hash": self.prev_policy_hash,
            "updated_at": self.updated_at,
            "updated_by": self.updated_by,
            "reason": self.reason,
        }

    def content_hash(self) -> str:
        return sha256_hex(self.signable_payload())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FallbackTicket:
    """Time-bounded, use-bounded governance ticket authorizing legitimate fallback."""

    ticket_id: str
    target_mode: str
    reason_code: str
    client_id: str
    policy_version: int
    issued_at: str
    expires_at: str
    max_uses: int
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "target_mode": self.target_mode,
            "reason_code": self.reason_code,
            "client_id": self.client_id,
            "policy_version": self.policy_version,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "max_uses": self.max_uses,
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FallbackTicket":
        return cls(
            ticket_id=str(data["ticket_id"]),
            target_mode=str(data["target_mode"]),
            reason_code=str(data["reason_code"]),
            client_id=str(data["client_id"]),
            policy_version=int(data["policy_version"]),
            issued_at=str(data["issued_at"]),
            expires_at=str(data["expires_at"]),
            max_uses=int(data["max_uses"]),
            signature=str(data.get("signature", "")),
        )


@dataclass(frozen=True)
class TransitionRecord:
    from_mode: str
    to_mode: str
    from_version: int
    to_version: int
    actor: str
    reason: str
    timestamp: str
    policy_hash: str


class PolicyManager:
    """Maintains the active signed PolicyState, history chain, and fallback ticket usage."""

    def __init__(
        self,
        signer: GovernanceSigner | None = None,
        initial_mode: CryptoMode = CryptoMode.CLASSICAL,
        allow_authorized_fallback: bool = True,
    ) -> None:
        self.signer = signer or GovernanceSigner()
        genesis = PolicyState(
            policy_version=1,
            active_mode=initial_mode.value,
            minimum_allowed_mode=initial_mode.value,
            fallback_floor_mode=CryptoMode.CLASSICAL.value,
            migration_stage=_migration_stage_for(initial_mode),
            allow_authorized_fallback=allow_authorized_fallback,
            prev_policy_hash="0" * 64,
            updated_at=datetime.now(timezone.utc).isoformat(),
            updated_by="system_bootstrap",
            reason="Initial BFSI cryptographic baseline",
        )
        genesis.signature = self.signer.sign_dict(genesis.signable_payload())
        self._current_policy: PolicyState = genesis
        self._history: list[PolicyState] = [genesis]
        self._transitions: list[TransitionRecord] = []
        self._ticket_uses: dict[str, int] = {}

    @property
    def current_policy(self) -> PolicyState:
        return self._current_policy

    @property
    def history(self) -> list[PolicyState]:
        return list(self._history)

    @property
    def transitions(self) -> list[TransitionRecord]:
        return list(self._transitions)

    def sign_policy(self, policy: PolicyState) -> PolicyState:
        policy.signature = self.signer.sign_dict(policy.signable_payload())
        return policy

    def apply_transition(
        self,
        target_mode: CryptoMode,
        actor: str,
        reason: str,
        minimum_allowed_mode: CryptoMode | None = None,
        allow_authorized_fallback: bool | None = None,
    ) -> PolicyState:
        prev = self._current_policy
        min_mode = minimum_allowed_mode or target_mode
        if min_mode.security_rank > target_mode.security_rank:
            min_mode = target_mode

        next_state = PolicyState(
            policy_version=prev.policy_version + 1,
            active_mode=target_mode.value,
            minimum_allowed_mode=min_mode.value,
            fallback_floor_mode=prev.fallback_floor_mode,
            migration_stage=_migration_stage_for(target_mode),
            allow_authorized_fallback=(
                prev.allow_authorized_fallback
                if allow_authorized_fallback is None
                else allow_authorized_fallback
            ),
            prev_policy_hash=prev.content_hash(),
            updated_at=datetime.now(timezone.utc).isoformat(),
            updated_by=actor,
            reason=reason,
        )
        self.sign_policy(next_state)

        self._current_policy = next_state
        self._history.append(next_state)
        self._transitions.append(
            TransitionRecord(
                from_mode=prev.active_mode,
                to_mode=next_state.active_mode,
                from_version=prev.policy_version,
                to_version=next_state.policy_version,
                actor=actor,
                reason=reason,
                timestamp=next_state.updated_at,
                policy_hash=next_state.content_hash(),
            )
        )
        return next_state

    def issue_fallback_ticket(
        self,
        target_mode: CryptoMode,
        reason_code: str,
        client_id: str = "partner-core-gateway",
        ttl_seconds: int = 300,
        max_uses: int = 1,
    ) -> FallbackTicket:
        if reason_code not in ALLOWED_FALLBACK_REASONS:
            raise ValueError(f"Unsupported fallback reason_code: {reason_code!r}")
        if max_uses < 1:
            raise ValueError("max_uses must be >= 1")

        now = datetime.now(timezone.utc)
        ticket = FallbackTicket(
            ticket_id=str(uuid.uuid4()),
            target_mode=target_mode.value,
            reason_code=reason_code,
            client_id=client_id,
            policy_version=self._current_policy.policy_version,
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(seconds=ttl_seconds)).isoformat(),
            max_uses=max_uses,
        )
        ticket.signature = self.signer.sign_dict(ticket.signable_payload())
        return ticket

    def get_ticket_uses(self, ticket_id: str) -> int:
        return self._ticket_uses.get(ticket_id, 0)

    def consume_ticket(self, ticket_id: str) -> int:
        new_count = self._ticket_uses.get(ticket_id, 0) + 1
        self._ticket_uses[ticket_id] = new_count
        return new_count
