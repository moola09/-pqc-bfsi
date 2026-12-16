from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from agility.engine import CryptoAgilityEngine
from attacks.simulator import run_attack_simulation_suite
from banking.main import create_app
from crypto_layer.modes import CryptoMode
from crypto_layer.primitives import execute_protected_exchange
from database.db import Base, get_db
from evaluation.metrics import compute_security_metrics


@pytest.fixture()
def test_client(tmp_path: Path):
    db_file = tmp_path / "test_banking.db"
    db_engine = create_engine(
        f"sqlite:///{db_file}",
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

    with TestClient(app) as client:
        yield client, agility_engine

    db_engine.dispose()


def test_crypto_modes_roundtrip_and_overhead_ordering():
    payload = {"sender": "A1", "receiver": "A2", "amount": 500.0}
    _, w_cls = execute_protected_exchange(CryptoMode.CLASSICAL, payload, policy_version=1)
    dec_hyb, w_hyb = execute_protected_exchange(CryptoMode.HYBRID, payload, policy_version=2)
    dec_pqc, w_pqc = execute_protected_exchange(CryptoMode.PQC, payload, policy_version=3)

    assert dec_hyb == payload
    assert dec_pqc == payload
    assert w_cls.metrics.total_comm_bytes < w_pqc.metrics.total_comm_bytes < w_hyb.metrics.total_comm_bytes
    assert w_pqc.metrics.public_key_bytes == 1184
    assert w_hyb.metrics.public_key_bytes == 32 + 1184

    dec_512, w_512 = execute_protected_exchange(
        CryptoMode.PQC, payload, policy_version=3, kem_variant="ML-KEM-512"
    )
    dec_1024, w_1024 = execute_protected_exchange(
        CryptoMode.PQC, payload, policy_version=3, kem_variant="ML-KEM-1024"
    )
    assert dec_512 == payload and dec_1024 == payload
    assert w_512.metrics.public_key_bytes == 800
    assert w_1024.metrics.public_key_bytes == 1568


def test_banking_api_lifecycle_and_transfers(test_client):
    client, _ = test_client

    c1 = client.post("/customers", json={"name": "Alice", "email": "alice@bank.test"})
    c2 = client.post("/customers", json={"name": "Bob", "email": "bob@bank.test"})
    assert c1.status_code == 201 and c2.status_code == 201

    a1 = client.post(
        "/accounts",
        json={"customer_id": c1.json()["id"], "account_number": "ACC001", "initial_balance": 1000.0},
    )
    a2 = client.post(
        "/accounts",
        json={"customer_id": c2.json()["id"], "account_number": "ACC002", "initial_balance": 200.0},
    )
    assert a1.status_code == 201 and a2.status_code == 201

    dep = client.post("/accounts/ACC001/deposit", json={"amount": 500.0})
    assert dep.status_code == 200
    assert dep.json()["balance"] == 1500.0

    tx = client.post(
        "/transactions/transfer",
        json={
            "sender_account_number": "ACC001",
            "receiver_account_number": "ACC002",
            "amount": 350.0,
        },
    )
    assert tx.status_code == 200
    assert tx.json()["accepted"] is True
    assert tx.json()["effective_mode"] == "CLASSICAL"

    assert client.get("/accounts/ACC001").json()["balance"] == 1150.0
    assert client.get("/accounts/ACC002").json()["balance"] == 550.0

    # Insufficient funds rejected cleanly
    bad_tx = client.post(
        "/transactions/transfer",
        json={
            "sender_account_number": "ACC001",
            "receiver_account_number": "ACC002",
            "amount": 99999.0,
        },
    )
    assert bad_tx.status_code == 400


def test_agility_transitions_legitimate_fallback_and_attack_blocking(test_client):
    client, engine = test_client

    c1 = client.post("/customers", json={"name": "Alice", "email": "a@bfsi.io"}).json()
    c2 = client.post("/customers", json={"name": "Bob", "email": "b@bfsi.io"}).json()
    client.post(
        "/accounts",
        json={"customer_id": c1["id"], "account_number": "BFSI01", "initial_balance": 5000.0},
    )
    client.post(
        "/accounts",
        json={"customer_id": c2["id"], "account_number": "BFSI02", "initial_balance": 100.0},
    )

    # Migrate CLASSICAL -> HYBRID -> PQC
    assert client.post("/agility/transition", json={"target_mode": "HYBRID"}).status_code == 200
    assert client.post("/agility/transition", json={"target_mode": "PQC"}).status_code == 200
    assert client.get("/agility/policy").json()["policy_version"] == 3

    # 1. Unauthorized downward transition blocked
    down_t = client.post("/agility/transition", json={"target_mode": "CLASSICAL"})
    assert down_t.status_code == 403
    assert down_t.json()["security_event"] == "DOWNGRADE_ATTACK"

    # 2. Downgrade transaction without fallback ticket blocked
    downgrade_tx = client.post(
        "/transactions/secure-transfer",
        json={
            "sender_account_number": "BFSI01",
            "receiver_account_number": "BFSI02",
            "amount": 100.0,
            "requested_mode": "CLASSICAL",
            "policy_version": 3,
        },
    )
    assert downgrade_tx.status_code == 403
    assert downgrade_tx.json()["security_event"] == "DOWNGRADE_ATTACK"

    # 3. Rollback via stale policy_version blocked
    rollback_tx = client.post(
        "/transactions/secure-transfer",
        json={
            "sender_account_number": "BFSI01",
            "receiver_account_number": "BFSI02",
            "amount": 100.0,
            "requested_mode": "PQC",
            "policy_version": 1,
        },
    )
    assert rollback_tx.status_code == 403
    assert rollback_tx.json()["security_event"] == "ROLLBACK_ATTACK"

    # 4. Legitimate fallback with signed ticket succeeds (no false positive!)
    ticket_resp = client.post(
        "/agility/fallback-ticket",
        json={
            "target_mode": "HYBRID",
            "reason_code": "PARTNER_GATEWAY_COMPAT",
            "max_uses": 1,
        },
    )
    assert ticket_resp.status_code == 200
    ticket = ticket_resp.json()

    legit_fb = client.post(
        "/transactions/secure-transfer",
        json={
            "sender_account_number": "BFSI01",
            "receiver_account_number": "BFSI02",
            "amount": 250.0,
            "requested_mode": "HYBRID",
            "policy_version": 3,
            "fallback_ticket": ticket,
        },
    )
    assert legit_fb.status_code == 200
    assert legit_fb.json()["accepted"] is True
    assert legit_fb.json()["effective_mode"] == "HYBRID"
    assert legit_fb.json()["security_event"] == "LEGITIMATE_FALLBACK"

    # 5. Replaying exhausted single-use ticket is blocked as policy bypass
    replay_fb = client.post(
        "/transactions/secure-transfer",
        json={
            "sender_account_number": "BFSI01",
            "receiver_account_number": "BFSI02",
            "amount": 250.0,
            "requested_mode": "HYBRID",
            "policy_version": 3,
            "fallback_ticket": ticket,
        },
    )
    assert replay_fb.status_code == 403
    assert replay_fb.json()["security_event"] == "POLICY_BYPASS_ATTACK"

    # 5b. Cross-client fallback ticket hijack blocked
    bound_ticket = client.post(
        "/agility/fallback-ticket",
        json={
            "target_mode": "HYBRID",
            "reason_code": "PARTNER_GATEWAY_COMPAT",
            "client_id": "swift-core-node",
            "max_uses": 1,
        },
    ).json()
    hijack_fb = client.post(
        "/transactions/secure-transfer",
        json={
            "sender_account_number": "BFSI01",
            "receiver_account_number": "BFSI02",
            "amount": 100.0,
            "requested_mode": "HYBRID",
            "policy_version": 3,
            "fallback_ticket": bound_ticket,
            "client_id": "rogue-edge-node",
        },
    )
    assert hijack_fb.status_code == 403
    assert hijack_fb.json()["security_event"] == "POLICY_BYPASS_ATTACK"

    # 6. Unsigned config tampering detected and blocked
    engine.policy_manager._current_policy.active_mode = "CLASSICAL"
    tamper_tx = client.post(
        "/transactions/secure-transfer",
        json={
            "sender_account_number": "BFSI01",
            "receiver_account_number": "BFSI02",
            "amount": 50.0,
            "requested_mode": "CLASSICAL",
        },
    )
    assert tamper_tx.status_code == 403
    assert tamper_tx.json()["security_event"] == "CONFIG_TAMPERING_ATTACK"
    assert len(client.get("/security/alerts").json()) >= 5


def test_simulation_suite_security_metrics():
    baseline = compute_security_metrics(
        run_attack_simulation_suite(enforce_security=False, repetitions=1)
    )
    guarded = compute_security_metrics(
        run_attack_simulation_suite(enforce_security=True, repetitions=1)
    )

    assert baseline.attack_success_rate > 0.8
    assert guarded.attack_detection_rate == 1.0
    assert guarded.false_positives == 0
    assert guarded.attack_success_rate == 0.0


def test_dashboard_list_and_live_suite_endpoints(test_client):
    client, _ = test_client

    dash = client.get("/")
    assert dash.status_code == 200
    assert "BFSI PQC Crypto-Agility" in dash.text

    c = client.post("/customers", json={"name": "Carol", "email": "carol@bank.test"}).json()
    client.post(
        "/accounts",
        json={"customer_id": c["id"], "account_number": "CAROL01", "initial_balance": 300.0},
    )

    assert len(client.get("/customers").json()) == 1
    assert len(client.get("/accounts").json()) == 1
    assert len(client.get("/agility/history").json()) == 1

    suite = client.post("/attacks/run-suite?repetitions=1")
    assert suite.status_code == 200
    assert suite.json()["guarded_metrics"]["attack_detection_rate"] == 1.0
    assert suite.json()["guarded_metrics"]["false_positives"] == 0

    report = client.get("/evaluation/report")
    assert report.status_code == 200
    assert "performance_evaluation" in report.json()

    # Verify SQLite audit persistence for transitions and blocked attacks
    assert client.post("/agility/transition", json={"target_mode": "HYBRID"}).status_code == 200
    c2 = client.post("/customers", json={"name": "Dave", "email": "dave@bank.test"}).json()
    client.post(
        "/accounts",
        json={"customer_id": c2["id"], "account_number": "DAVE01", "initial_balance": 100.0},
    )
    atk = client.post(
        "/transactions/secure-transfer",
        json={
            "sender_account_number": "CAROL01",
            "receiver_account_number": "DAVE01",
            "amount": 50.0,
            "requested_mode": "CLASSICAL",
            "policy_version": 2,
        },
    )
    assert atk.status_code == 403
    alerts = client.get("/security/alerts").json()
    assert len(alerts) == 1
    assert alerts[0]["event_type"] == "DOWNGRADE_ATTACK"
