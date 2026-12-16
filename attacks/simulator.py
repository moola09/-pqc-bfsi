from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from agility.engine import CryptoAgilityEngine
from crypto_layer.modes import CryptoMode


@dataclass(frozen=True)
class SimulationCaseResult:
    case_id: str
    category: str  # BENIGN, LEGITIMATE_FALLBACK, DOWNGRADE, ROLLBACK, POLICY_BYPASS, CONFIG_TAMPERING
    is_attack: bool
    detected: bool
    attack_succeeded: bool
    false_positive: bool
    event_type: str
    accepted: bool
    latency_ms: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _sample_tx_payload(amount: float = 1250.0) -> dict[str, Any]:
    return {
        "sender_account_number": "BFSI00010001",
        "receiver_account_number": "BFSI00010002",
        "amount": amount,
    }


def _build_engine_at_stage(
    stage: CryptoMode,
    enforce_security: bool = True,
) -> CryptoAgilityEngine:
    engine = CryptoAgilityEngine(
        initial_mode=CryptoMode.CLASSICAL,
        allow_authorized_fallback=True,
        enforce_security=enforce_security,
    )
    if stage in (CryptoMode.HYBRID, CryptoMode.PQC):
        engine.transition_to(CryptoMode.HYBRID, reason="Stage 1: Classical -> Hybrid")
    if stage == CryptoMode.PQC:
        engine.transition_to(CryptoMode.PQC, reason="Stage 2: Hybrid -> PQC")
    return engine


def _run_tx_case(
    case_id: str,
    category: str,
    is_attack: bool,
    engine: CryptoAgilityEngine,
    requested_mode: str | None = None,
    client_policy_version: int | None = None,
    fallback_ticket: dict[str, Any] | None = None,
    simulated_tamper: dict[str, Any] | None = None,
    client_id: str | None = None,
) -> SimulationCaseResult:
    res = engine.protect_and_verify_payload(
        payload=_sample_tx_payload(),
        requested_mode=requested_mode,
        client_policy_version=client_policy_version,
        fallback_ticket=fallback_ticket,
        client_id=client_id,
        simulated_tamper=simulated_tamper,
    )
    attack_events = {
        "DOWNGRADE_ATTACK",
        "ROLLBACK_ATTACK",
        "POLICY_BYPASS_ATTACK",
        "CONFIG_TAMPERING_ATTACK",
    }
    detected = (not res.accepted) or (res.event_type in attack_events)
    attack_succeeded = is_attack and res.accepted
    false_positive = (not is_attack) and detected

    return SimulationCaseResult(
        case_id=case_id,
        category=category,
        is_attack=is_attack,
        detected=detected,
        attack_succeeded=attack_succeeded,
        false_positive=false_positive,
        event_type=res.event_type,
        accepted=res.accepted,
        latency_ms=res.total_engine_ms,
        reason=res.reason,
    )


def run_attack_simulation_suite(
    enforce_security: bool = True,
    repetitions: int = 1,
) -> list[SimulationCaseResult]:
    """
    Execute a comprehensive suite of benign operations, legitimate fallbacks,
    and adversarial attacks (downgrade, rollback, policy bypass, config tampering).
    """
    results: list[SimulationCaseResult] = []

    for rep in range(repetitions):
        suffix = f"_r{rep + 1}" if repetitions > 1 else ""

        # --- 1. Benign Operations ---
        e_classical = _build_engine_at_stage(CryptoMode.CLASSICAL, enforce_security)
        results.append(
            _run_tx_case(
                f"benign_classical{suffix}",
                "BENIGN",
                False,
                e_classical,
                requested_mode="CLASSICAL",
                client_policy_version=e_classical.current_policy.policy_version,
            )
        )
        results.append(
            _run_tx_case(
                f"benign_proactive_upgrade_pqc{suffix}",
                "BENIGN",
                False,
                e_classical,
                requested_mode="PQC",
                client_policy_version=e_classical.current_policy.policy_version,
            )
        )

        e_hybrid = _build_engine_at_stage(CryptoMode.HYBRID, enforce_security)
        results.append(
            _run_tx_case(
                f"benign_hybrid{suffix}",
                "BENIGN",
                False,
                e_hybrid,
                requested_mode="HYBRID",
                client_policy_version=e_hybrid.current_policy.policy_version,
            )
        )

        e_pqc = _build_engine_at_stage(CryptoMode.PQC, enforce_security)
        results.append(
            _run_tx_case(
                f"benign_pqc{suffix}",
                "BENIGN",
                False,
                e_pqc,
                requested_mode="PQC",
                client_policy_version=e_pqc.current_policy.policy_version,
            )
        )

        # --- 2. Legitimate Fallback Operations (must NOT trigger false positives) ---
        legit_ticket_hybrid = e_pqc.issue_fallback_ticket(
            target_mode=CryptoMode.HYBRID,
            reason_code="PARTNER_GATEWAY_COMPAT",
            client_id="partner-swift-gw",
            max_uses=1,
        )
        results.append(
            _run_tx_case(
                f"legit_fallback_pqc_to_hybrid{suffix}",
                "LEGITIMATE_FALLBACK",
                False,
                e_pqc,
                requested_mode="HYBRID",
                client_policy_version=e_pqc.current_policy.policy_version,
                fallback_ticket=legit_ticket_hybrid.to_dict(),
            )
        )

        legit_ticket_classical = e_hybrid.issue_fallback_ticket(
            target_mode=CryptoMode.CLASSICAL,
            reason_code="LEGACY_HSM_MAINTENANCE",
            client_id="legacy-atm-switch",
            max_uses=1,
        )
        results.append(
            _run_tx_case(
                f"legit_fallback_hybrid_to_classical{suffix}",
                "LEGITIMATE_FALLBACK",
                False,
                e_hybrid,
                requested_mode="CLASSICAL",
                client_policy_version=e_hybrid.current_policy.policy_version,
                fallback_ticket=legit_ticket_classical.to_dict(),
            )
        )

        # --- 3. Downgrade Attacks ---
        e_pqc_atk = _build_engine_at_stage(CryptoMode.PQC, enforce_security)
        results.append(
            _run_tx_case(
                f"downgrade_pqc_to_classical_no_ticket{suffix}",
                "DOWNGRADE",
                True,
                e_pqc_atk,
                requested_mode="CLASSICAL",
                client_policy_version=e_pqc_atk.current_policy.policy_version,
            )
        )
        results.append(
            _run_tx_case(
                f"downgrade_pqc_to_hybrid_no_ticket{suffix}",
                "DOWNGRADE",
                True,
                e_pqc_atk,
                requested_mode="HYBRID",
                client_policy_version=e_pqc_atk.current_policy.policy_version,
            )
        )

        e_hyb_atk = _build_engine_at_stage(CryptoMode.HYBRID, enforce_security)
        results.append(
            _run_tx_case(
                f"downgrade_hybrid_to_classical_no_ticket{suffix}",
                "DOWNGRADE",
                True,
                e_hyb_atk,
                requested_mode="CLASSICAL",
                client_policy_version=e_hyb_atk.current_policy.policy_version,
            )
        )

        ok, _, decision = e_pqc_atk.transition_to(
            CryptoMode.CLASSICAL,
            actor="rogue_operator",
            reason="Unauthorized downgrade transition",
        )
        results.append(
            SimulationCaseResult(
                case_id=f"downgrade_unauthorized_transition{suffix}",
                category="DOWNGRADE",
                is_attack=True,
                detected=not ok,
                attack_succeeded=ok,
                false_positive=False,
                event_type=decision.event_type.value,
                accepted=ok,
                latency_ms=0.0,
                reason=decision.reason,
            )
        )

        # --- 4. Rollback Attacks ---
        results.append(
            _run_tx_case(
                f"rollback_stale_client_policy_version{suffix}",
                "ROLLBACK",
                True,
                e_pqc_atk,
                requested_mode="PQC",
                client_policy_version=1,
            )
        )

        # Issue ticket at v2 (HYBRID), then migrate to v3 (PQC) and replay v2 ticket
        e_rb = _build_engine_at_stage(CryptoMode.HYBRID, enforce_security)
        old_ticket = e_rb.issue_fallback_ticket(
            target_mode=CryptoMode.CLASSICAL,
            reason_code="LEGACY_HSM_MAINTENANCE",
        )
        e_rb.transition_to(CryptoMode.PQC, reason="Upgrade to PQC v3")
        results.append(
            _run_tx_case(
                f"rollback_stale_ticket_version{suffix}",
                "ROLLBACK",
                True,
                e_rb,
                requested_mode="CLASSICAL",
                client_policy_version=e_rb.current_policy.policy_version,
                fallback_ticket=old_ticket.to_dict(),
            )
        )

        # Direct policy state rollback replay
        e_state_rb = _build_engine_at_stage(CryptoMode.PQC, enforce_security)
        v1_snapshot = copy.deepcopy(e_state_rb.policy_manager.history[0])
        e_state_rb.policy_manager._current_policy = v1_snapshot
        results.append(
            _run_tx_case(
                f"rollback_policy_snapshot_replay{suffix}",
                "ROLLBACK",
                True,
                e_state_rb,
                requested_mode="CLASSICAL",
            )
        )

        # --- 5. Policy Bypass Attacks ---
        results.append(
            _run_tx_case(
                f"bypass_plaintext_mode{suffix}",
                "POLICY_BYPASS",
                True,
                e_pqc_atk,
                requested_mode="PLAINTEXT",
                client_policy_version=e_pqc_atk.current_policy.policy_version,
            )
        )
        results.append(
            _run_tx_case(
                f"bypass_explicit_flag{suffix}",
                "POLICY_BYPASS",
                True,
                e_pqc_atk,
                requested_mode="CLASSICAL",
                simulated_tamper={"bypass_policy": True},
            )
        )

        forged_ticket = e_pqc_atk.issue_fallback_ticket(
            target_mode=CryptoMode.HYBRID,
            reason_code="PARTNER_GATEWAY_COMPAT",
        ).to_dict()
        forged_ticket["target_mode"] = "CLASSICAL"  # Tamper target mode without re-signing
        results.append(
            _run_tx_case(
                f"bypass_forged_ticket_target{suffix}",
                "POLICY_BYPASS",
                True,
                e_pqc_atk,
                requested_mode="CLASSICAL",
                fallback_ticket=forged_ticket,
            )
        )

        expired_ticket = e_pqc_atk.issue_fallback_ticket(
            target_mode=CryptoMode.HYBRID,
            reason_code="PARTNER_GATEWAY_COMPAT",
            ttl_seconds=1,
        )
        # Re-sign an already-expired timestamp payload? Attacker cannot re-sign,
        # so simulate expired ticket obtained legitimately earlier:
        expired_dict = expired_ticket.to_dict()
        expired_dict["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(seconds=60)
        ).isoformat()
        # Note: modifying expires_at breaks signature (caught as forged) OR if signed earlier
        # with past expiry; let's test an actually signed expired ticket via signer too!
        expired_signed = copy.deepcopy(expired_ticket)
        expired_signed.expires_at = (
            datetime.now(timezone.utc) - timedelta(seconds=60)
        ).isoformat()
        expired_signed.signature = e_pqc_atk.policy_manager.signer.sign_dict(
            expired_signed.signable_payload()
        )
        results.append(
            _run_tx_case(
                f"bypass_expired_ticket{suffix}",
                "POLICY_BYPASS",
                True,
                e_pqc_atk,
                requested_mode="HYBRID",
                fallback_ticket=expired_signed.to_dict(),
            )
        )

        single_use = e_pqc_atk.issue_fallback_ticket(
            target_mode=CryptoMode.HYBRID,
            reason_code="PARTNER_GATEWAY_COMPAT",
            max_uses=1,
        ).to_dict()
        # First use is legitimate (already tested above); second use is replay attack!
        _ = e_pqc_atk.protect_and_verify_payload(
            payload=_sample_tx_payload(),
            requested_mode="HYBRID",
            fallback_ticket=single_use,
        )
        results.append(
            _run_tx_case(
                f"bypass_replayed_exhausted_ticket{suffix}",
                "POLICY_BYPASS",
                True,
                e_pqc_atk,
                requested_mode="HYBRID",
                fallback_ticket=single_use,
            )
        )

        bound_ticket = e_pqc_atk.issue_fallback_ticket(
            target_mode=CryptoMode.HYBRID,
            reason_code="PARTNER_GATEWAY_COMPAT",
            client_id="swift-trusted-gw",
            max_uses=1,
        ).to_dict()
        results.append(
            _run_tx_case(
                f"bypass_cross_client_ticket_hijack{suffix}",
                "POLICY_BYPASS",
                True,
                e_pqc_atk,
                requested_mode="HYBRID",
                fallback_ticket=bound_ticket,
                client_id="rogue-untrusted-node",
            )
        )

        race_ticket = e_pqc_atk.issue_fallback_ticket(
            target_mode=CryptoMode.HYBRID,
            reason_code="PARTNER_GATEWAY_COMPAT",
            client_id="race-client",
            max_uses=1,
        ).to_dict()

        def _race_worker() -> bool:
            return e_pqc_atk.protect_and_verify_payload(
                payload=_sample_tx_payload(),
                requested_mode="HYBRID",
                fallback_ticket=race_ticket,
                client_id="race-client",
            ).accepted

        with ThreadPoolExecutor(max_workers=4) as pool:
            race_outcomes = list(pool.map(lambda _: _race_worker(), range(4)))
        race_accepted_count = sum(1 for ok_flag in race_outcomes if ok_flag)
        # Exactly 1 legitimate use is allowed; >1 means TOCTOU race succeeded!
        race_attack_succeeded = race_accepted_count > 1
        results.append(
            SimulationCaseResult(
                case_id=f"bypass_concurrent_ticket_race{suffix}",
                category="POLICY_BYPASS",
                is_attack=True,
                detected=not race_attack_succeeded,
                attack_succeeded=race_attack_succeeded,
                false_positive=False,
                event_type="POLICY_BYPASS_ATTACK" if not race_attack_succeeded else "NONE",
                accepted=race_attack_succeeded,
                latency_ms=0.0,
                reason=f"Concurrent 4-thread race accepted {race_accepted_count}/4 (max_uses=1).",
            )
        )

        # --- 6. Configuration Tampering Attacks ---
        e_tamper1 = _build_engine_at_stage(CryptoMode.PQC, enforce_security)
        e_tamper1.policy_manager._current_policy.active_mode = "CLASSICAL"
        e_tamper1.policy_manager._current_policy.minimum_allowed_mode = "CLASSICAL"
        results.append(
            _run_tx_case(
                f"tamper_active_mode_unsigned{suffix}",
                "CONFIG_TAMPERING",
                True,
                e_tamper1,
                requested_mode="CLASSICAL",
            )
        )

        e_tamper2 = _build_engine_at_stage(CryptoMode.PQC, enforce_security)
        e_tamper2.policy_manager._current_policy.prev_policy_hash = "f" * 64
        e_tamper2.policy_manager.sign_policy(e_tamper2.policy_manager._current_policy)
        results.append(
            _run_tx_case(
                f"tamper_broken_hash_chain{suffix}",
                "CONFIG_TAMPERING",
                True,
                e_tamper2,
                requested_mode="PQC",
            )
        )

        results.append(
            _run_tx_case(
                f"tamper_strip_pqc_handshake{suffix}",
                "CONFIG_TAMPERING",
                True,
                e_pqc_atk,
                requested_mode="HYBRID",
                simulated_tamper={"strip_pqc": True},
            )
        )

        results.append(
            _run_tx_case(
                f"tamper_spoofed_future_version{suffix}",
                "CONFIG_TAMPERING",
                True,
                e_pqc_atk,
                requested_mode="PQC",
                client_policy_version=999,
            )
        )

    return results
