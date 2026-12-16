# Security Testing of Cryptographic Agility During PQC Migration in BFSI Systems

An experimental security framework and simulated BFSI banking environment for evaluating cryptographic transitions from **Classical (`X25519`)** to **Hybrid (`X25519 + ML-KEM-768`)** and **Post-Quantum Cryptography (`ML-KEM-768`)** under adversarial conditions.

## Architecture

- **`crypto_layer/`** — Cryptographic suites (`CLASSICAL`, `HYBRID`, `PQC`) using `X25519`, `ML-KEM-768` (`kyber-py`), `HKDF-SHA256`, `AES-256-GCM`, and `Ed25519` governance signing, with per-operation timing and byte-overhead instrumentation.
- **`agility/`** — `PolicyManager` (Ed25519-signed, hash-chained `PolicyState` and time/use-bounded `FallbackTicket` artifacts) and `CryptoAgilityEngine` managing `CLASSICAL → HYBRID → PQC` transitions.
- **`security/`** — `SecurityGuard` enforcing policy signature & hash-chain integrity, monotonic version checks, and fallback ticket verification to distinguish legitimate authorized fallback from downgrade, rollback, policy bypass, and configuration tampering attacks.
- **`banking/`** — Simulated core banking FastAPI service (`banking/main.py`, `banking/models.py`, `banking/schemas.py`, `banking/service.py`) backed by SQLite (`database/db.py`, `banking.db`), plus an interactive research dashboard (`banking/dashboard.html`).
- **`attacks/`** — Adversarial simulation suite (`attacks/simulator.py`) covering downgrade, rollback, policy bypass, config tampering, normal traffic, and legitimate fallback scenarios.
- **`evaluation/`** — Experimental harness (`evaluation/run_experiments.py`, `evaluation/metrics.py`) measuring attack detection rate, false positives, attack success rate, transaction latency, computational overhead, and communication overhead.

## Quick Start

### 1. Run Unit & Integration Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 2. Run Full Evaluation Benchmark
```powershell
.\.venv\Scripts\python.exe -m evaluation.run_experiments
```
Outputs are saved to `evaluation/results/evaluation_report.json` and `evaluation/results/evaluation_summary.md`.

### 3. Start the Banking API & Research Dashboard
```powershell
.\.venv\Scripts\uvicorn.exe banking.main:app --host 127.0.0.1 --port 8000
```
- **Research Dashboard:** `http://127.0.0.1:8000/`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`

### 4. Run the Live End-to-End Demo Script
With the server running:
```powershell
.\.venv\Scripts\python.exe demo.py
```

## Key API Endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /` | Interactive PQC Crypto-Agility Research Dashboard |
| `GET /health` | Server health and active crypto policy summary |
| `GET /customers`, `POST /customers`, `GET /customers/{id}` | Customer onboarding & lookup |
| `GET /accounts`, `POST /accounts`, `GET /accounts/{num}`, `POST /accounts/{num}/deposit` | Account management & deposits |
| `POST /transactions/transfer`, `POST /transactions/secure-transfer`, `GET /transactions` | Policy-enforced & agility-negotiated transfers |
| `GET /agility/policy`, `GET /agility/history`, `POST /agility/transition` | Signed policy inspection & stage transitions |
| `POST /agility/fallback-ticket` | Issue signed, bounded authorization ticket for legitimate fallback |
| `GET /security/alerts` | Security guard audit alerts |
| `POST /attacks/run-suite`, `GET /evaluation/report` | Live attack simulation & benchmark report |
