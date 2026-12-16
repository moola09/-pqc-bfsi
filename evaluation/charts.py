from __future__ import annotations

from pathlib import Path
from typing import Any


def _svg_bar_chart(
    title: str,
    subtitle: str,
    rows: list[tuple[str, float, str, str]],
    max_val: float,
    unit: str,
) -> str:
    width = 720
    left_pad = 190
    bar_max_w = 390
    row_h = 46
    top_pad = 78
    height = top_pad + len(rows) * row_h + 34

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" style="background:#0f172a;font-family:Segoe UI,Arial,sans-serif;">',
        f'<text x="24" y="34" fill="#f8fafc" font-size="18" font-weight="700">{title}</text>',
        f'<text x="24" y="56" fill="#94a3b8" font-size="12">{subtitle}</text>',
    ]

    denom = max_val if max_val > 0 else 1.0
    for idx, (label, val, display_val, color) in enumerate(rows):
        y = top_pad + idx * row_h
        bar_w = max(4.0, (val / denom) * bar_max_w)
        parts.append(
            f'<text x="24" y="{y + 22}" fill="#e2e8f0" font-size="13" font-weight="600">{label}</text>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y + 6}" width="{bar_max_w}" height="22" rx="6" fill="#1e293b"/>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y + 6}" width="{bar_w:.1f}" height="22" rx="6" fill="{color}"/>'
        )
        parts.append(
            f'<text x="{left_pad + bar_max_w + 14}" y="{y + 22}" fill="#cbd5e1" font-size="12" font-weight="600">'
            f'{display_val} {unit}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def generate_svg_charts(results_dir: Path, report: dict[str, Any]) -> list[Path]:
    results_dir.mkdir(parents=True, exist_ok=True)
    base = report["security_evaluation"]["unguarded_baseline"]
    guard = report["security_evaluation"]["guarded_crypto_agility_framework"]
    perf = report["performance_evaluation"]

    sec_svg = _svg_bar_chart(
        title="Security Effectiveness: Unguarded Baseline vs. Guarded Framework",
        subtitle="Attack Detection Rate and Attack Success Rate across 48 adversarial transition attacks",
        rows=[
            (
                "Baseline Detection",
                base["attack_detection_rate"] * 100,
                f"{base['attack_detection_rate'] * 100:.1f}",
                "#64748b",
            ),
            (
                "Guarded Detection",
                guard["attack_detection_rate"] * 100,
                f"{guard['attack_detection_rate'] * 100:.1f}",
                "#22c55e",
            ),
            (
                "Baseline Attack Success",
                base["attack_success_rate"] * 100,
                f"{base['attack_success_rate'] * 100:.1f}",
                "#ef4444",
            ),
            (
                "Guarded Attack Success",
                guard["attack_success_rate"] * 100,
                f"{guard['attack_success_rate'] * 100:.1f}",
                "#38bdf8",
            ),
            (
                "Guarded False Positives",
                guard["false_positive_rate"] * 100,
                f"{guard['false_positive_rate'] * 100:.1f}",
                "#f59e0b",
            ),
        ],
        max_val=100.0,
        unit="%",
    )
    sec_path = results_dir / "security_effectiveness.svg"
    sec_path.write_text(sec_svg, encoding="utf-8")

    max_lat = max(perf[m]["transaction_latency_ms"]["mean"] for m in ("CLASSICAL", "HYBRID", "PQC"))
    lat_svg = _svg_bar_chart(
        title="Mean End-to-End Banking Transaction Latency by Crypto Mode",
        subtitle="FastAPI + SQLite + Crypto-Agility Guard + Key Exchange + AES-256-GCM",
        rows=[
            (
                "CLASSICAL (X25519)",
                perf["CLASSICAL"]["transaction_latency_ms"]["mean"],
                f"{perf['CLASSICAL']['transaction_latency_ms']['mean']:.3f}",
                "#f59e0b",
            ),
            (
                "HYBRID (X25519+ML-KEM)",
                perf["HYBRID"]["transaction_latency_ms"]["mean"],
                f"{perf['HYBRID']['transaction_latency_ms']['mean']:.3f}",
                "#38bdf8",
            ),
            (
                "PQC (ML-KEM-768)",
                perf["PQC"]["transaction_latency_ms"]["mean"],
                f"{perf['PQC']['transaction_latency_ms']['mean']:.3f}",
                "#22c55e",
            ),
        ],
        max_val=max_lat,
        unit="ms",
    )
    lat_path = results_dir / "mode_latency_comparison.svg"
    lat_path.write_text(lat_svg, encoding="utf-8")

    max_bytes = max(
        perf[m]["communication_overhead_bytes"]["total_comm_bytes"]
        for m in ("CLASSICAL", "HYBRID", "PQC")
    )
    comm_svg = _svg_bar_chart(
        title="Handshake + AEAD Communication Overhead by Crypto Mode",
        subtitle="Total bytes exchanged per transaction (public keys + ciphertext + nonce/tag)",
        rows=[
            (
                "CLASSICAL (X25519)",
                float(perf["CLASSICAL"]["communication_overhead_bytes"]["total_comm_bytes"]),
                str(perf["CLASSICAL"]["communication_overhead_bytes"]["total_comm_bytes"]),
                "#f59e0b",
            ),
            (
                "HYBRID (X25519+ML-KEM)",
                float(perf["HYBRID"]["communication_overhead_bytes"]["total_comm_bytes"]),
                str(perf["HYBRID"]["communication_overhead_bytes"]["total_comm_bytes"]),
                "#38bdf8",
            ),
            (
                "PQC (ML-KEM-768)",
                float(perf["PQC"]["communication_overhead_bytes"]["total_comm_bytes"]),
                str(perf["PQC"]["communication_overhead_bytes"]["total_comm_bytes"]),
                "#22c55e",
            ),
        ],
        max_val=float(max_bytes),
        unit="bytes",
    )
    comm_path = results_dir / "mode_communication_overhead.svg"
    comm_path.write_text(comm_svg, encoding="utf-8")

    return [sec_path, lat_path, comm_path]
