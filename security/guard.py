from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from agility.policy import (
    ALLOWED_FALLBACK_REASONS,
    FallbackTicket,
    PolicyManager,
    PolicyState,
)
from crypto_layer.modes import CryptoMode


class SecurityEventType(str, Enum):
    NONE = "NONE"
    LEGITIMATE_FALLBACK = "LEGITIMATE_FALLBACK"
    DOWNGRADE_ATTACK = "DOWNGRADE_ATTACK"
    ROLLBACK_ATTACK = "ROLLBACK_ATTACK"
    POLICY_BYPASS_ATTACK = "POLICY_BYPASS_ATTACK"
    CONFIG_TAMPERING_ATTACK = "CONFIG_TAMPERING_ATTACK"


@dataclass(frozen=True)
class SecurityAlert:
    timestamp: str
    event_type: str
    severity: str
    blocked: bool
    reason: str
    policy_version: int
    requested_mode: str | None
    active_mode: str
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GuardDecision:
    allowed: bool
    effective_mode: CryptoMode | None
    event_type: SecurityEventType
    is_legitimate_fallback: bool
    reason: str
    alert: SecurityAlert | None = None


class SecurityGuard:
    """
    Detects and prevents downgrade, rollback, policy bypass, and configuration
    tampering during PQC cryptographic transitions, while permitting legitimate
    signed fallback operations.
    """

    def __init__(self, policy_manager: PolicyManager) -> None:
        self._pm = policy_manager
        self._alerts: list[SecurityAlert] = []
        self._max_seen_version: int = policy_manager.current_policy.policy_version

    @property
    def alerts(self) -> list[SecurityAlert]:
        return list(self._alerts)

    def clear_alerts(self) -> None:
        self._alerts.clear()

    def _record_alert(
        self,
        event_type: SecurityEventType,
        severity: str,
        blocked: bool,
        reason: str,
        policy: PolicyState,
        requested_mode: str | None,
        details: dict[str, Any] | None = None,
    ) -> SecurityAlert:
        alert = SecurityAlert(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type.value,
            severity=severity,
            blocked=blocked,
            reason=reason,
            policy_version=policy.policy_version,
            requested_mode=requested_mode,
            active_mode=policy.active_mode,
            details=details or {},
        )
        self._alerts.append(alert)
        return alert

    def verify_policy_integrity(self) -> tuple[bool, SecurityEventType, str]:
        """Verify Ed25519 governance signature, monotonic version, and hash chain."""
        policy = self._pm.current_policy
        history = self._pm.history

        if policy.policy_version < self._max_seen_version:
            return (
                False,
                SecurityEventType.ROLLBACK_ATTACK,
                f"Policy version regressed from {self._max_seen_version} to {policy.policy_version}.",
            )

        if not self._pm.signer.verify_dict(policy.signable_payload(), policy.signature):
            return (
                False,
                SecurityEventType.CONFIG_TAMPERING_ATTACK,
                "Active policy Ed25519 governance signature verification failed.",
            )

        if policy.policy_version > 1:
            if len(history) < 2:
                return (
                    False,
                    SecurityEventType.CONFIG_TAMPERING_ATTACK,
                    "Policy history chain missing predecessor snapshot.",
                )
            prev = history[-2]
            if policy.prev_policy_hash != prev.content_hash():
                return (
                    False,
                    SecurityEventType.CONFIG_TAMPERING_ATTACK,
                    "Policy hash chain mismatch against previous signed snapshot.",
                )

        self._max_seen_version = max(self._max_seen_version, policy.policy_version)
        return True, SecurityEventType.NONE, "Policy integrity verified."

    def validate_transition(
        self,
        target_mode: CryptoMode,
        authorized_emergency_rollback: bool = False,
    ) -> GuardDecision:
        ok, err_event, err_msg = self.verify_policy_integrity()
        policy = self._pm.current_policy
        if not ok:
            alert = self._record_alert(
                err_event, "CRITICAL", True, err_msg, policy, target_mode.value
            )
            return GuardDecision(False, None, err_event, False, err_msg, alert)

        current_mode = CryptoMode.parse(policy.active_mode)
        if target_mode.security_rank < current_mode.security_rank and not authorized_emergency_rollback:
            reason = (
                f"Unauthorized downward transition blocked: "
                f"{current_mode.value} -> {target_mode.value}."
            )
            alert = self._record_alert(
                SecurityEventType.DOWNGRADE_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
            )
            return GuardDecision(
                False, None, SecurityEventType.DOWNGRADE_ATTACK, False, reason, alert
            )

        return GuardDecision(
            True,
            target_mode,
            SecurityEventType.NONE,
            False,
            f"Transition to {target_mode.value} authorized.",
        )

    def evaluate_request(
        self,
        requested_mode: str | None = None,
        client_policy_version: int | None = None,
        fallback_ticket_data: dict[str, Any] | None = None,
        simulated_tamper: dict[str, Any] | None = None,
        client_id: str | None = None,
    ) -> GuardDecision:
        policy = self._pm.current_policy

        # 1. Policy state integrity check (catches config tampering & state rollback)
        ok, err_event, err_msg = self.verify_policy_integrity()
        if not ok:
            alert = self._record_alert(
                err_event, "CRITICAL", True, err_msg, policy, requested_mode
            )
            return GuardDecision(False, None, err_event, False, err_msg, alert)

        active_mode = CryptoMode.parse(policy.active_mode)
        min_mode = CryptoMode.parse(policy.minimum_allowed_mode)
        floor_mode = CryptoMode.parse(policy.fallback_floor_mode)

        # 2. Detect explicit bypass / tamper flags in handshake envelope
        if simulated_tamper:
            if simulated_tamper.get("bypass_policy") or simulated_tamper.get("force_plaintext"):
                reason = "Attempted policy bypass / unencrypted transaction execution."
                alert = self._record_alert(
                    SecurityEventType.POLICY_BYPASS_ATTACK,
                    "CRITICAL",
                    True,
                    reason,
                    policy,
                    requested_mode,
                    {"tamper": simulated_tamper},
                )
                return GuardDecision(
                    False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
                )
            if simulated_tamper.get("strip_pqc") or simulated_tamper.get("mode_mismatch"):
                reason = "Handshake metadata tampering detected (algorithm stripping/mismatch)."
                alert = self._record_alert(
                    SecurityEventType.CONFIG_TAMPERING_ATTACK,
                    "HIGH",
                    True,
                    reason,
                    policy,
                    requested_mode,
                    {"tamper": simulated_tamper},
                )
                return GuardDecision(
                    False,
                    None,
                    SecurityEventType.CONFIG_TAMPERING_ATTACK,
                    False,
                    reason,
                    alert,
                )

        # 3. Client policy version check (catches version rollback / version spoofing)
        if client_policy_version is not None:
            if client_policy_version < policy.policy_version:
                reason = (
                    f"Rollback detected: client presented stale policy version "
                    f"{client_policy_version} < active {policy.policy_version}."
                )
                alert = self._record_alert(
                    SecurityEventType.ROLLBACK_ATTACK,
                    "HIGH",
                    True,
                    reason,
                    policy,
                    requested_mode,
                    {"client_policy_version": client_policy_version},
                )
                return GuardDecision(
                    False, None, SecurityEventType.ROLLBACK_ATTACK, False, reason, alert
                )
            if client_policy_version > policy.policy_version:
                reason = (
                    f"Configuration tampering suspected: client policy version "
                    f"{client_policy_version} exceeds active {policy.policy_version}."
                )
                alert = self._record_alert(
                    SecurityEventType.CONFIG_TAMPERING_ATTACK,
                    "HIGH",
                    True,
                    reason,
                    policy,
                    requested_mode,
                    {"client_policy_version": client_policy_version},
                )
                return GuardDecision(
                    False,
                    None,
                    SecurityEventType.CONFIG_TAMPERING_ATTACK,
                    False,
                    reason,
                    alert,
                )

        # 4. Mode parsing (catches invalid/plaintext/null bypasses)
        if requested_mode is None:
            target_mode = active_mode
        else:
            try:
                target_mode = CryptoMode.parse(requested_mode)
            except ValueError:
                reason = f"Policy bypass attempt using unsupported mode: {requested_mode!r}."
                alert = self._record_alert(
                    SecurityEventType.POLICY_BYPASS_ATTACK,
                    "HIGH",
                    True,
                    reason,
                    policy,
                    requested_mode,
                )
                return GuardDecision(
                    False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
                )

        # 5. Normal / upgrade path (>= active_mode and >= minimum_allowed_mode)
        if (
            target_mode.security_rank >= active_mode.security_rank
            and target_mode.security_rank >= min_mode.security_rank
        ):
            return GuardDecision(
                True,
                target_mode,
                SecurityEventType.NONE,
                False,
                f"Mode {target_mode.value} satisfies active policy v{policy.policy_version}.",
            )

        # 6. Fallback / weaker mode requested: distinguish legitimate fallback vs attack
        if fallback_ticket_data is None:
            reason = (
                f"Downgrade attack blocked: requested {target_mode.value} below active "
                f"{active_mode.value} without signed fallback ticket."
            )
            alert = self._record_alert(
                SecurityEventType.DOWNGRADE_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
            )
            return GuardDecision(
                False, None, SecurityEventType.DOWNGRADE_ATTACK, False, reason, alert
            )

        if not policy.allow_authorized_fallback:
            reason = "Policy bypass blocked: authorized fallback is disabled under current policy."
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        return self._validate_fallback_ticket(
            ticket_data=fallback_ticket_data,
            target_mode=target_mode,
            floor_mode=floor_mode,
            policy=policy,
            client_id=client_id,
        )

    def _validate_fallback_ticket(
        self,
        ticket_data: dict[str, Any],
        target_mode: CryptoMode,
        floor_mode: CryptoMode,
        policy: PolicyState,
        client_id: str | None = None,
    ) -> GuardDecision:
        try:
            ticket = FallbackTicket.from_dict(ticket_data)
        except Exception as exc:
            reason = f"Malformed fallback ticket rejected: {exc}"
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        if not self._pm.signer.verify_dict(ticket.signable_payload(), ticket.signature):
            reason = "Policy bypass blocked: forged or tampered fallback ticket signature."
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "CRITICAL",
                True,
                reason,
                policy,
                target_mode.value,
                {"ticket_id": ticket.ticket_id},
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        if ticket.target_mode != target_mode.value:
            reason = (
                f"Policy bypass blocked: fallback ticket scoped to {ticket.target_mode}, "
                f"not {target_mode.value}."
            )
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
                {"ticket_id": ticket.ticket_id},
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        if client_id is not None and ticket.client_id != client_id:
            reason = (
                f"Policy bypass blocked: fallback ticket bound to {ticket.client_id!r}, "
                f"rejected for caller {client_id!r}."
            )
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "CRITICAL",
                True,
                reason,
                policy,
                target_mode.value,
                {"ticket_id": ticket.ticket_id, "caller_client_id": client_id},
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        if target_mode.security_rank < floor_mode.security_rank:
            reason = (
                f"Downgrade blocked: {target_mode.value} is below fallback floor {floor_mode.value}."
            )
            alert = self._record_alert(
                SecurityEventType.DOWNGRADE_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
            )
            return GuardDecision(
                False, None, SecurityEventType.DOWNGRADE_ATTACK, False, reason, alert
            )

        if ticket.reason_code not in ALLOWED_FALLBACK_REASONS:
            reason = f"Policy bypass blocked: unauthorized fallback reason {ticket.reason_code!r}."
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        if ticket.policy_version != policy.policy_version:
            reason = (
                f"Rollback blocked: fallback ticket issued for policy v{ticket.policy_version}, "
                f"current is v{policy.policy_version}."
            )
            alert = self._record_alert(
                SecurityEventType.ROLLBACK_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
                {"ticket_id": ticket.ticket_id},
            )
            return GuardDecision(
                False, None, SecurityEventType.ROLLBACK_ATTACK, False, reason, alert
            )

        try:
            expires_at = datetime.fromisoformat(ticket.expires_at)
        except ValueError:
            reason = "Policy bypass blocked: invalid fallback ticket expiry format."
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        if datetime.now(timezone.utc) >= expires_at:
            reason = "Policy bypass blocked: fallback ticket has expired."
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "MEDIUM",
                True,
                reason,
                policy,
                target_mode.value,
                {"ticket_id": ticket.ticket_id},
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        used = self._pm.get_ticket_uses(ticket.ticket_id)
        if used >= ticket.max_uses:
            reason = (
                f"Policy bypass blocked: fallback ticket {ticket.ticket_id} "
                f"already exhausted ({used}/{ticket.max_uses})."
            )
            alert = self._record_alert(
                SecurityEventType.POLICY_BYPASS_ATTACK,
                "HIGH",
                True,
                reason,
                policy,
                target_mode.value,
                {"ticket_id": ticket.ticket_id},
            )
            return GuardDecision(
                False, None, SecurityEventType.POLICY_BYPASS_ATTACK, False, reason, alert
            )

        self._pm.consume_ticket(ticket.ticket_id)
        reason = (
            f"Legitimate fallback to {target_mode.value} authorized "
            f"(reason={ticket.reason_code}, ticket={ticket.ticket_id})."
        )
        self._record_alert(
            SecurityEventType.LEGITIMATE_FALLBACK,
            "INFO",
            False,
            reason,
            policy,
            target_mode.value,
            {"ticket_id": ticket.ticket_id, "client_id": ticket.client_id},
        )
        return GuardDecision(
            True,
            target_mode,
            SecurityEventType.LEGITIMATE_FALLBACK,
            True,
            reason,
        )
