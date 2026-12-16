from __future__ import annotations

import base64
import threading
import time
from dataclasses import asdict, dataclass
from typing import Any

from agility.policy import FallbackTicket, PolicyManager, PolicyState
from crypto_layer.modes import CryptoMode
from crypto_layer.primitives import CryptoMetrics, execute_protected_exchange
from security.guard import GuardDecision, SecurityEventType, SecurityGuard


@dataclass(frozen=True)
class NegotiationResult:
    accepted: bool
    effective_mode: str | None
    policy_version: int
    event_type: str
    is_legitimate_fallback: bool
    reason: str
    agility_overhead_ms: float
    total_engine_ms: float
    crypto_metrics: dict[str, Any] | None
    verified_payload: dict[str, Any] | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CryptoAgilityEngine:
    """
    Orchestrates cryptographic mode transitions (CLASSICAL -> HYBRID -> PQC),
    enforces transition/fallback security via SecurityGuard, and wraps payloads
    using the selected cryptographic suite.
    """

    def __init__(
        self,
        initial_mode: CryptoMode = CryptoMode.CLASSICAL,
        allow_authorized_fallback: bool = True,
        enforce_security: bool = True,
    ) -> None:
        self.policy_manager = PolicyManager(
            initial_mode=initial_mode,
            allow_authorized_fallback=allow_authorized_fallback,
        )
        self.guard = SecurityGuard(self.policy_manager)
        self.enforce_security = enforce_security
        self._lock = threading.RLock()

    @property
    def current_policy(self) -> PolicyState:
        return self.policy_manager.current_policy

    def transition_to(
        self,
        target_mode: CryptoMode | str,
        actor: str = "crypto_governance_officer",
        reason: str = "Scheduled PQC migration stage",
        minimum_allowed_mode: CryptoMode | None = None,
        allow_authorized_fallback: bool | None = None,
        authorized_emergency_rollback: bool = False,
    ) -> tuple[bool, PolicyState, GuardDecision]:
        mode = (
            target_mode
            if isinstance(target_mode, CryptoMode)
            else CryptoMode.parse(target_mode)
        )
        with self._lock:
            if self.enforce_security:
                decision = self.guard.validate_transition(
                    mode,
                    authorized_emergency_rollback=authorized_emergency_rollback,
                )
                if not decision.allowed:
                    return False, self.policy_manager.current_policy, decision
            else:
                decision = GuardDecision(
                    True,
                    mode,
                    SecurityEventType.NONE,
                    False,
                    "Unguarded baseline transition allowed.",
                )

            new_state = self.policy_manager.apply_transition(
                target_mode=mode,
                actor=actor,
                reason=reason,
                minimum_allowed_mode=minimum_allowed_mode,
                allow_authorized_fallback=allow_authorized_fallback,
            )
            # Advance guard's watermark when a legitimate governance transition occurs
            self.guard.verify_policy_integrity()
            return True, new_state, decision

    def issue_fallback_ticket(
        self,
        target_mode: CryptoMode | str,
        reason_code: str,
        client_id: str = "partner-core-gateway",
        ttl_seconds: int = 300,
        max_uses: int = 1,
    ) -> FallbackTicket:
        mode = (
            target_mode
            if isinstance(target_mode, CryptoMode)
            else CryptoMode.parse(target_mode)
        )
        return self.policy_manager.issue_fallback_ticket(
            target_mode=mode,
            reason_code=reason_code,
            client_id=client_id,
            ttl_seconds=ttl_seconds,
            max_uses=max_uses,
        )

    def protect_and_verify_payload(
        self,
        payload: dict[str, Any],
        requested_mode: str | None = None,
        client_policy_version: int | None = None,
        fallback_ticket: dict[str, Any] | None = None,
        client_id: str | None = None,
        client_ephemeral_public_b64: str | None = None,
        simulated_tamper: dict[str, Any] | None = None,
    ) -> NegotiationResult:
        t_start = time.perf_counter_ns()
        with self._lock:
            policy = self.policy_manager.current_policy
            policy_version = policy.policy_version

            if self.enforce_security:
                decision = self.guard.evaluate_request(
                    requested_mode=requested_mode,
                    client_policy_version=client_policy_version,
                    fallback_ticket_data=fallback_ticket,
                    simulated_tamper=simulated_tamper,
                    client_id=client_id,
                )
            else:
                decision = self._unguarded_baseline_decision(
                    requested_mode=requested_mode,
                    fallback_ticket=fallback_ticket,
                    simulated_tamper=simulated_tamper,
                    policy=policy,
                )

        t_guard = time.perf_counter_ns()
        agility_overhead_ms = (t_guard - t_start) / 1_000_000.0

        if not decision.allowed or decision.effective_mode is None:
            t_end = time.perf_counter_ns()
            return NegotiationResult(
                accepted=False,
                effective_mode=None,
                policy_version=policy_version,
                event_type=decision.event_type.value,
                is_legitimate_fallback=False,
                reason=decision.reason,
                agility_overhead_ms=round(agility_overhead_ms, 4),
                total_engine_ms=round((t_end - t_start) / 1_000_000.0, 4),
                crypto_metrics=None,
                verified_payload=None,
            )

        client_pub_bytes: bytes | None = None
        if client_ephemeral_public_b64:
            client_pub_bytes = base64.b64decode(client_ephemeral_public_b64.encode("ascii"))

        verified_payload, wrapped = execute_protected_exchange(
            mode=decision.effective_mode,
            payload=payload,
            policy_version=policy_version,
            client_x25519_pub_bytes=client_pub_bytes,
        )
        t_end = time.perf_counter_ns()
        metrics: CryptoMetrics = wrapped.metrics

        return NegotiationResult(
            accepted=True,
            effective_mode=decision.effective_mode.value,
            policy_version=policy.policy_version,
            event_type=decision.event_type.value,
            is_legitimate_fallback=decision.is_legitimate_fallback,
            reason=decision.reason,
            agility_overhead_ms=round(agility_overhead_ms, 4),
            total_engine_ms=round((t_end - t_start) / 1_000_000.0, 4),
            crypto_metrics=metrics.to_dict(),
            verified_payload=verified_payload,
        )

    def _unguarded_baseline_decision(
        self,
        requested_mode: str | None,
        fallback_ticket: dict[str, Any] | None,
        simulated_tamper: dict[str, Any] | None,
        policy: PolicyState,
    ) -> GuardDecision:
        """
        Naive unguarded agility behavior (baseline for adversarial comparison):
        accepts arbitrary requested modes, stale versions, and tamper bypasses.
        """
        if simulated_tamper and (
            simulated_tamper.get("bypass_policy") or simulated_tamper.get("force_plaintext")
        ):
            # Even in baseline, fall back to CLASSICAL when forced
            return GuardDecision(
                True,
                CryptoMode.CLASSICAL,
                SecurityEventType.NONE,
                False,
                "Baseline unguarded bypass accepted.",
            )

        if requested_mode is None:
            mode = CryptoMode.parse(policy.active_mode)
        else:
            try:
                mode = CryptoMode.parse(requested_mode)
            except ValueError:
                mode = CryptoMode.CLASSICAL

        return GuardDecision(
            True,
            mode,
            SecurityEventType.LEGITIMATE_FALLBACK if fallback_ticket else SecurityEventType.NONE,
            bool(fallback_ticket),
            f"Baseline unguarded mode {mode.value} accepted.",
        )
