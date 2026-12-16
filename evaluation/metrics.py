from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from statistics import mean
from typing import Any

from attacks.simulator import SimulationCaseResult


@dataclass(frozen=True)
class SecurityEvaluationMetrics:
    total_cases: int
    total_attacks: int
    total_benign: int
    true_positives: int
    false_negatives: int
    true_negatives: int
    false_positives: int
    attack_detection_rate: float
    false_positive_rate: float
    attack_success_rate: float
    per_category: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_security_metrics(
    results: list[SimulationCaseResult],
) -> SecurityEvaluationMetrics:
    attacks = [r for r in results if r.is_attack]
    benign = [r for r in results if not r.is_attack]

    tp = sum(1 for r in attacks if r.detected)
    fn = sum(1 for r in attacks if not r.detected)
    fp = sum(1 for r in benign if r.false_positive)
    tn = sum(1 for r in benign if not r.false_positive)
    successful_attacks = sum(1 for r in attacks if r.attack_succeeded)

    detection_rate = (tp / len(attacks)) if attacks else 0.0
    fpr = (fp / len(benign)) if benign else 0.0
    asr = (successful_attacks / len(attacks)) if attacks else 0.0

    categories: dict[str, dict[str, Any]] = {}
    for cat in sorted({r.category for r in results}):
        subset = [r for r in results if r.category == cat]
        cat_attacks = [r for r in subset if r.is_attack]
        cat_benign = [r for r in subset if not r.is_attack]
        categories[cat] = {
            "count": len(subset),
            "attacks": len(cat_attacks),
            "detected": sum(1 for r in cat_attacks if r.detected),
            "attack_successes": sum(1 for r in cat_attacks if r.attack_succeeded),
            "benign": len(cat_benign),
            "false_positives": sum(1 for r in cat_benign if r.false_positive),
        }

    return SecurityEvaluationMetrics(
        total_cases=len(results),
        total_attacks=len(attacks),
        total_benign=len(benign),
        true_positives=tp,
        false_negatives=fn,
        true_negatives=tn,
        false_positives=fp,
        attack_detection_rate=round(detection_rate, 4),
        false_positive_rate=round(fpr, 4),
        attack_success_rate=round(asr, 4),
        per_category=categories,
    )


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[int(idx)], 4)
    frac = idx - lo
    return round(ordered[lo] + frac * (ordered[hi] - ordered[lo]), 4)


def summarize_mode_performance(
    mode: str,
    api_latencies_ms: list[float],
    crypto_records: list[dict[str, Any]],
    agility_overheads_ms: list[float],
) -> dict[str, Any]:
    total_crypto = [r["total_crypto_ms"] for r in crypto_records]
    keygen_ms = [r["keygen_ms"] for r in crypto_records]
    encaps_ms = [r["encaps_or_agree_ms"] for r in crypto_records]
    decaps_ms = [r["decaps_or_agree_ms"] for r in crypto_records]
    pub_bytes = [r["public_key_bytes"] for r in crypto_records]
    hs_bytes = [r["handshake_payload_bytes"] for r in crypto_records]
    aead_bytes = [r["aead_payload_bytes"] for r in crypto_records]
    total_bytes = [r["total_comm_bytes"] for r in crypto_records]

    return {
        "mode": mode,
        "transactions": len(api_latencies_ms),
        "transaction_latency_ms": {
            "mean": round(mean(api_latencies_ms), 4),
            "p50": percentile(api_latencies_ms, 50),
            "p95": percentile(api_latencies_ms, 95),
        },
        "computational_overhead_ms": {
            "mean_total_crypto_ms": round(mean(total_crypto), 4),
            "mean_keygen_ms": round(mean(keygen_ms), 4),
            "mean_encaps_or_agree_ms": round(mean(encaps_ms), 4),
            "mean_decaps_or_agree_ms": round(mean(decaps_ms), 4),
            "mean_agility_guard_ms": round(mean(agility_overheads_ms), 4),
        },
        "communication_overhead_bytes": {
            "public_key_bytes": int(round(mean(pub_bytes))),
            "handshake_payload_bytes": int(round(mean(hs_bytes))),
            "aead_payload_bytes": int(round(mean(aead_bytes))),
            "total_comm_bytes": int(round(mean(total_bytes))),
        },
    }
