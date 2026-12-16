# PQC Crypto-Agility BFSI Evaluation Report

## 1. Security Effectiveness (Baseline vs. Guarded Framework)

| Metric | Unguarded Baseline | Guarded Framework |
| --- | ---: | ---: |
| Total Test Cases | 72 | 72 |
| Total Adversarial Attacks | 54 | 54 |
| Total Benign & Legit Fallback Cases | 18 | 18 |
| Attack Detection Rate | 0.00% | 100.00% |
| False Positives (Count / Rate) | 0 (0.00%) | 0 (0.00%) |
| Attack Success Rate | 100.00% | 0.00% |

### Per-Category Breakdown (Guarded Framework)

| Category | Cases | Detected | Attack Successes | False Positives |
| --- | ---: | ---: | ---: | ---: |
| BENIGN | 12 | 0 | 0 | 0 |
| CONFIG_TAMPERING | 12 | 12 | 0 | 0 |
| DOWNGRADE | 12 | 12 | 0 | 0 |
| LEGITIMATE_FALLBACK | 6 | 0 | 0 | 0 |
| POLICY_BYPASS | 21 | 21 | 0 | 0 |
| ROLLBACK | 9 | 9 | 0 | 0 |

## 2. Performance & Overhead Across Transition Modes

| Mode | Mean Tx Latency (ms) | p95 Tx Latency (ms) | Mean Crypto Time (ms) | Guard Time (ms) | Comm Payload (bytes) | Ratio vs Classical |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CLASSICAL | 18.279 | 33.928 | 0.462 | 0.365 | 181 | 1.0x |
| HYBRID | 62.883 | 88.420 | 37.373 | 0.355 | 2453 | 13.55x |
| PQC | 27.263 | 30.701 | 13.728 | 0.250 | 2389 | 13.2x |

## 3. ML-KEM Security Level Sensitivity (512 / 768 / 1024)

| ML-KEM Variant | Mode | Mean Crypto Time (ms) | Public Key (bytes) | Handshake Payload (bytes) | Total Comm (bytes) |
| --- | --- | ---: | ---: | ---: | ---: |
| ML-KEM-512 | HYBRID | 9.199 | 832 | 800 | 1751 |
| ML-KEM-512 | PQC | 8.918 | 800 | 768 | 1687 |
| ML-KEM-768 | HYBRID | 14.014 | 1216 | 1120 | 2455 |
| ML-KEM-768 | PQC | 13.568 | 1184 | 1088 | 2391 |
| ML-KEM-1024 | HYBRID | 20.658 | 1600 | 1600 | 3319 |
| ML-KEM-1024 | PQC | 19.191 | 1568 | 1568 | 3255 |
