from __future__ import annotations

import csv
import json
import os
from pathlib import Path
import time
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from agility.engine import CryptoAgilityEngine
from attacks.simulator import run_attack_simulation_suite
from banking.main import create_app
from crypto_layer.modes import CryptoMode
from crypto_layer.primitives import execute_protected_exchange
from database.db import Base, get_db
from evaluation.charts import generate_svg_charts
from evaluation.metrics import compute_security_metrics, summarize_mode_performance


def run_performance_benchmark(
    transactions_per_mode: int = 30,
) -> dict[str, Any]:
    """
    Benchmark end-to-end banking transactions through FastAPI + SQLite +
    CryptoAgilityEngine across CLASSICAL, HYBRID, and PQC modes.
    """
    results_dir = Path(__file__).resolve().parent / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    eval_db_path = results_dir / "eval_benchmark.db"
    if eval_db_path.exists():
        eval_db_path.unlink()

    db_engine = create_engine(
        f"sqlite:///{eval_db_path}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=db_engine)
    Base.metadata.create_all(bind=db_engine)

    agility_engine = CryptoAgilityEngine(initial_mode=CryptoMode.CLASSICAL)
    app = create_app(agility_engine=agility_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    mode_summaries: dict[str, Any] = {}

    with TestClient(app) as client:
        c1 = client.post("/customers", json={"name": "Alice BFSI", "email": "alice@bfsi.test"}).json()
        c2 = client.post("/customers", json={"name": "Bob BFSI", "email": "bob@bfsi.test"}).json()

        a1 = client.post(
            "/accounts",
            json={
                "customer_id": c1["id"],
                "account_number": "ACC100001",
                "initial_balance": 1_000_000.0,
            },
        ).json()
        a2 = client.post(
            "/accounts",
            json={
                "customer_id": c2["id"],
                "account_number": "ACC100002",
                "initial_balance": 100_000.0,
            },
        ).json()

        for mode in (CryptoMode.CLASSICAL, CryptoMode.HYBRID, CryptoMode.PQC):
            if mode != CryptoMode.CLASSICAL:
                t_res = client.post(
                    "/agility/transition",
                    json={"target_mode": mode.value, "reason": f"Benchmark {mode.value}"},
                )
                assert t_res.status_code == 200, t_res.text

            policy_ver = client.get("/agility/policy").json()["policy_version"]
            api_latencies: list[float] = []
            crypto_records: list[dict[str, Any]] = []
            agility_overheads: list[float] = []

            for i in range(transactions_per_mode):
                t0 = time.perf_counter_ns()
                resp = client.post(
                    "/transactions/secure-transfer",
                    json={
                        "sender_account_number": a1["account_number"],
                        "receiver_account_number": a2["account_number"],
                        "amount": 10.0 + (i % 5),
                        "requested_mode": mode.value,
                        "policy_version": policy_ver,
                    },
                )
                t1 = time.perf_counter_ns()
                assert resp.status_code == 200, resp.text
                body = resp.json()
                assert body["accepted"] is True

                api_latencies.append((t1 - t0) / 1_000_000.0)
                crypto_records.append(body["crypto_metrics"])

                # Direct guard timing check for isolated agility overhead
                tg0 = time.perf_counter_ns()
                _ = agility_engine.guard.evaluate_request(
                    requested_mode=mode.value,
                    client_policy_version=policy_ver,
                )
                tg1 = time.perf_counter_ns()
                agility_overheads.append((tg1 - tg0) / 1_000_000.0)

            mode_summaries[mode.value] = summarize_mode_performance(
                mode=mode.value,
                api_latencies_ms=api_latencies,
                crypto_records=crypto_records,
                agility_overheads_ms=agility_overheads,
            )

    db_engine.dispose()
    if eval_db_path.exists():
        eval_db_path.unlink()

    classical_crypto_ms = mode_summaries["CLASSICAL"]["computational_overhead_ms"][
        "mean_total_crypto_ms"
    ]
    classical_bytes = mode_summaries["CLASSICAL"]["communication_overhead_bytes"][
        "total_comm_bytes"
    ]

    for mode_name, summary in mode_summaries.items():
        mode_crypto_ms = summary["computational_overhead_ms"]["mean_total_crypto_ms"]
        mode_bytes = summary["communication_overhead_bytes"]["total_comm_bytes"]
        summary["relative_to_classical"] = {
            "crypto_time_delta_ms": round(mode_crypto_ms - classical_crypto_ms, 4),
            "comm_bytes_delta": mode_bytes - classical_bytes,
            "comm_bytes_ratio": round(mode_bytes / classical_bytes, 2) if classical_bytes else 1.0,
        }

    return mode_summaries


def run_mlkem_sensitivity_benchmark(
    iterations: int = 20,
) -> list[dict[str, Any]]:
    """Compare NIST ML-KEM-512, ML-KEM-768, and ML-KEM-1024 in HYBRID and PQC modes."""
    sample_payload = {
        "sender_account_number": "ACC100001",
        "receiver_account_number": "ACC100002",
        "amount": 1500.0,
    }
    rows: list[dict[str, Any]] = []
    for variant in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        for mode in (CryptoMode.HYBRID, CryptoMode.PQC):
            crypto_times: list[float] = []
            pub_bytes = 0
            hs_bytes = 0
            total_bytes = 0
            for _ in range(iterations):
                _, wrapped = execute_protected_exchange(
                    mode=mode,
                    payload=sample_payload,
                    policy_version=3,
                    kem_variant=variant,
                )
                crypto_times.append(wrapped.metrics.total_crypto_ms)
                pub_bytes = wrapped.metrics.public_key_bytes
                hs_bytes = wrapped.metrics.handshake_payload_bytes
                total_bytes = wrapped.metrics.total_comm_bytes
            rows.append(
                {
                    "kem_variant": variant,
                    "mode": mode.value,
                    "mean_crypto_ms": round(sum(crypto_times) / len(crypto_times), 4),
                    "public_key_bytes": pub_bytes,
                    "handshake_payload_bytes": hs_bytes,
                    "total_comm_bytes": total_bytes,
                }
            )
    return rows


def run_all_experiments(
    attack_repetitions: int = 3,
    transactions_per_mode: int = 30,
) -> dict[str, Any]:
    baseline_cases = run_attack_simulation_suite(
        enforce_security=False, repetitions=attack_repetitions
    )
    guarded_cases = run_attack_simulation_suite(
        enforce_security=True, repetitions=attack_repetitions
    )

    baseline_metrics = compute_security_metrics(baseline_cases)
    guarded_metrics = compute_security_metrics(guarded_cases)
    performance_metrics = run_performance_benchmark(
        transactions_per_mode=transactions_per_mode
    )
    mlkem_sensitivity = run_mlkem_sensitivity_benchmark(iterations=20)

    report = {
        "security_evaluation": {
            "unguarded_baseline": baseline_metrics.to_dict(),
            "guarded_crypto_agility_framework": guarded_metrics.to_dict(),
        },
        "performance_evaluation": performance_metrics,
        "mlkem_sensitivity": mlkem_sensitivity,
        "sample_guarded_cases": [c.to_dict() for c in guarded_cases[:22]],
    }

    results_dir = Path(__file__).resolve().parent / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    json_path = results_dir / "evaluation_report.json"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_path = results_dir / "evaluation_summary.md"
    md_path.write_text(_render_markdown_summary(report), encoding="utf-8")

    _export_csv_tables(results_dir, report, guarded_cases)
    generate_svg_charts(results_dir, report)

    return report


def _export_csv_tables(
    results_dir: Path,
    report: dict[str, Any],
    guarded_cases: list[Any],
) -> None:
    sec_path = results_dir / "security_comparison.csv"
    with sec_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "system",
                "total_cases",
                "total_attacks",
                "total_benign",
                "true_positives",
                "false_negatives",
                "false_positives",
                "attack_detection_rate",
                "false_positive_rate",
                "attack_success_rate",
            ]
        )
        for name, key in (
            ("unguarded_baseline", "unguarded_baseline"),
            ("guarded_framework", "guarded_crypto_agility_framework"),
        ):
            m = report["security_evaluation"][key]
            writer.writerow(
                [
                    name,
                    m["total_cases"],
                    m["total_attacks"],
                    m["total_benign"],
                    m["true_positives"],
                    m["false_negatives"],
                    m["false_positives"],
                    m["attack_detection_rate"],
                    m["false_positive_rate"],
                    m["attack_success_rate"],
                ]
            )

    perf_path = results_dir / "mode_overhead.csv"
    with perf_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "mode",
                "transactions",
                "mean_tx_latency_ms",
                "p50_tx_latency_ms",
                "p95_tx_latency_ms",
                "mean_total_crypto_ms",
                "mean_keygen_ms",
                "mean_encaps_or_agree_ms",
                "mean_decaps_or_agree_ms",
                "mean_agility_guard_ms",
                "public_key_bytes",
                "handshake_payload_bytes",
                "aead_payload_bytes",
                "total_comm_bytes",
                "comm_bytes_ratio_vs_classical",
            ]
        )
        for mode in ("CLASSICAL", "HYBRID", "PQC"):
            m = report["performance_evaluation"][mode]
            writer.writerow(
                [
                    mode,
                    m["transactions"],
                    m["transaction_latency_ms"]["mean"],
                    m["transaction_latency_ms"]["p50"],
                    m["transaction_latency_ms"]["p95"],
                    m["computational_overhead_ms"]["mean_total_crypto_ms"],
                    m["computational_overhead_ms"]["mean_keygen_ms"],
                    m["computational_overhead_ms"]["mean_encaps_or_agree_ms"],
                    m["computational_overhead_ms"]["mean_decaps_or_agree_ms"],
                    m["computational_overhead_ms"]["mean_agility_guard_ms"],
                    m["communication_overhead_bytes"]["public_key_bytes"],
                    m["communication_overhead_bytes"]["handshake_payload_bytes"],
                    m["communication_overhead_bytes"]["aead_payload_bytes"],
                    m["communication_overhead_bytes"]["total_comm_bytes"],
                    m["relative_to_classical"]["comm_bytes_ratio"],
                ]
            )

    cases_path = results_dir / "attack_cases.csv"
    with cases_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "case_id",
                "category",
                "is_attack",
                "detected",
                "attack_succeeded",
                "false_positive",
                "event_type",
                "accepted",
                "latency_ms",
                "reason",
            ]
        )
        for c in guarded_cases:
            writer.writerow(
                [
                    c.case_id,
                    c.category,
                    c.is_attack,
                    c.detected,
                    c.attack_succeeded,
                    c.false_positive,
                    c.event_type,
                    c.accepted,
                    c.latency_ms,
                    c.reason,
                ]
            )

    kem_path = results_dir / "mlkem_variants.csv"
    with kem_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "kem_variant",
                "mode",
                "mean_crypto_ms",
                "public_key_bytes",
                "handshake_payload_bytes",
                "total_comm_bytes",
            ]
        )
        for row in report.get("mlkem_sensitivity", []):
            writer.writerow(
                [
                    row["kem_variant"],
                    row["mode"],
                    row["mean_crypto_ms"],
                    row["public_key_bytes"],
                    row["handshake_payload_bytes"],
                    row["total_comm_bytes"],
                ]
            )


def _render_markdown_summary(report: dict[str, Any]) -> str:
    base = report["security_evaluation"]["unguarded_baseline"]
    guard = report["security_evaluation"]["guarded_crypto_agility_framework"]
    perf = report["performance_evaluation"]

    lines = [
        "# PQC Crypto-Agility BFSI Evaluation Report",
        "",
        "## 1. Security Effectiveness (Baseline vs. Guarded Framework)",
        "",
        "| Metric | Unguarded Baseline | Guarded Framework |",
        "| --- | ---: | ---: |",
        f"| Total Test Cases | {base['total_cases']} | {guard['total_cases']} |",
        f"| Total Adversarial Attacks | {base['total_attacks']} | {guard['total_attacks']} |",
        f"| Total Benign & Legit Fallback Cases | {base['total_benign']} | {guard['total_benign']} |",
        f"| Attack Detection Rate | {base['attack_detection_rate'] * 100:.2f}% | {guard['attack_detection_rate'] * 100:.2f}% |",
        f"| False Positives (Count / Rate) | {base['false_positives']} ({base['false_positive_rate'] * 100:.2f}%) | {guard['false_positives']} ({guard['false_positive_rate'] * 100:.2f}%) |",
        f"| Attack Success Rate | {base['attack_success_rate'] * 100:.2f}% | {guard['attack_success_rate'] * 100:.2f}% |",
        "",
        "### Per-Category Breakdown (Guarded Framework)",
        "",
        "| Category | Cases | Detected | Attack Successes | False Positives |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]

    for cat, stats in guard["per_category"].items():
        lines.append(
            f"| {cat} | {stats['count']} | {stats['detected']} | "
            f"{stats['attack_successes']} | {stats['false_positives']} |"
        )

    lines.extend(
        [
            "",
            "## 2. Performance & Overhead Across Transition Modes",
            "",
            "| Mode | Mean Tx Latency (ms) | p95 Tx Latency (ms) | Mean Crypto Time (ms) | Guard Time (ms) | Comm Payload (bytes) | Ratio vs Classical |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for mode in ("CLASSICAL", "HYBRID", "PQC"):
        m = perf[mode]
        lines.append(
            f"| {mode} | {m['transaction_latency_ms']['mean']:.3f} | "
            f"{m['transaction_latency_ms']['p95']:.3f} | "
            f"{m['computational_overhead_ms']['mean_total_crypto_ms']:.3f} | "
            f"{m['computational_overhead_ms']['mean_agility_guard_ms']:.3f} | "
            f"{m['communication_overhead_bytes']['total_comm_bytes']} | "
            f"{m['relative_to_classical']['comm_bytes_ratio']}x |"
        )

    lines.extend(
        [
            "",
            "## 3. ML-KEM Security Level Sensitivity (512 / 768 / 1024)",
            "",
            "| ML-KEM Variant | Mode | Mean Crypto Time (ms) | Public Key (bytes) | Handshake Payload (bytes) | Total Comm (bytes) |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for row in report.get("mlkem_sensitivity", []):
        lines.append(
            f"| {row['kem_variant']} | {row['mode']} | {row['mean_crypto_ms']:.3f} | "
            f"{row['public_key_bytes']} | {row['handshake_payload_bytes']} | {row['total_comm_bytes']} |"
        )

    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    summary = run_all_experiments()
    print(_render_markdown_summary(summary))
