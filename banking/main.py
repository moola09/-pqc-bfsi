from __future__ import annotations

from contextlib import asynccontextmanager
import json
from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session

from agility.engine import CryptoAgilityEngine
from agility.schemas import FallbackTicketRequest, PolicyTransitionRequest
from attacks.simulator import run_attack_simulation_suite
from banking import models, service
from banking.schemas import (
    AccountCreate,
    AccountOut,
    CustomerCreate,
    CustomerOut,
    DepositRequest,
    SecureTransferRequest,
    SecureTransferResponse,
    TransactionOut,
    TransferRequest,
)
from crypto_layer.modes import CryptoMode
from database.db import Base, engine, get_db
from evaluation.metrics import compute_security_metrics
from security.models import PolicyAuditRecord, SecurityAlertRecord


def create_app(agility_engine: CryptoAgilityEngine | None = None) -> FastAPI:
    crypto_engine = agility_engine or CryptoAgilityEngine(initial_mode=CryptoMode.CLASSICAL)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        Base.metadata.create_all(bind=engine)
        yield

    app = FastAPI(
        title="BFSI PQC Crypto-Agility Testbed API",
        version="1.0.0",
        description=(
            "Simulated banking API integrated with Classical, Hybrid, and PQC "
            "cryptographic agility and adversarial transition security."
        ),
        lifespan=lifespan,
    )
    app.state.agility_engine = crypto_engine

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard():
        html_path = Path(__file__).resolve().parent / "dashboard.html"
        if not html_path.exists():
            return HTMLResponse("<h1>Dashboard template missing</h1>", status_code=404)
        return HTMLResponse(html_path.read_text(encoding="utf-8"))

    @app.get("/health")
    def health():
        policy = crypto_engine.current_policy
        return {
            "status": "ok",
            "active_mode": policy.active_mode,
            "policy_version": policy.policy_version,
            "migration_stage": policy.migration_stage,
        }

    # --- Customer & Account Endpoints ---

    @app.get("/customers", response_model=list[CustomerOut])
    def list_customers(limit: int = 100, db: Session = Depends(get_db)):
        return service.list_customers(db, limit=limit)

    @app.post("/customers", response_model=CustomerOut, status_code=201)
    def create_customer(payload: CustomerCreate, db: Session = Depends(get_db)):
        try:
            return service.create_customer(db, payload.name, payload.email)
        except service.BankingError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/customers/{customer_id}", response_model=CustomerOut)
    def get_customer(customer_id: int, db: Session = Depends(get_db)):
        try:
            return service.get_customer(db, customer_id)
        except service.BankingError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/accounts", response_model=list[AccountOut])
    def list_accounts(limit: int = 100, db: Session = Depends(get_db)):
        return service.list_accounts(db, limit=limit)

    @app.post("/accounts", response_model=AccountOut, status_code=201)
    def create_account(payload: AccountCreate, db: Session = Depends(get_db)):
        try:
            return service.create_account(
                db,
                customer_id=payload.customer_id,
                account_number=payload.account_number,
                initial_balance=payload.initial_balance,
            )
        except service.BankingError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/accounts/{account_number}", response_model=AccountOut)
    def get_account(account_number: str, db: Session = Depends(get_db)):
        try:
            return service.get_account_by_number(db, account_number)
        except service.BankingError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.post("/accounts/{account_number}/deposit", response_model=AccountOut)
    def deposit(
        account_number: str,
        payload: DepositRequest,
        db: Session = Depends(get_db),
    ):
        try:
            return service.deposit_funds(db, account_number, payload.amount)
        except service.BankingError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    # --- Transaction Endpoints ---

    @app.post("/transactions/transfer", response_model=SecureTransferResponse)
    def standard_transfer(payload: TransferRequest, db: Session = Depends(get_db)):
        secure_req = SecureTransferRequest(
            sender_account_number=payload.sender_account_number,
            receiver_account_number=payload.receiver_account_number,
            amount=payload.amount,
        )
        return _handle_secure_transfer(secure_req, db)

    @app.post("/transactions/secure-transfer", response_model=SecureTransferResponse)
    def secure_transfer(payload: SecureTransferRequest, db: Session = Depends(get_db)):
        return _handle_secure_transfer(payload, db)

    def _sync_new_alerts(db: Session, start_idx: int) -> None:
        new_alerts = crypto_engine.guard.alerts[start_idx:]
        for alert in new_alerts:
            db.add(
                SecurityAlertRecord(
                    timestamp=alert.timestamp,
                    event_type=alert.event_type,
                    severity=alert.severity,
                    blocked=alert.blocked,
                    reason=alert.reason,
                    policy_version=alert.policy_version,
                    requested_mode=alert.requested_mode,
                    active_mode=alert.active_mode,
                    details_json=json.dumps(alert.details),
                )
            )
        if new_alerts:
            db.commit()

    def _handle_secure_transfer(
        payload: SecureTransferRequest,
        db: Session,
    ) -> SecureTransferResponse | JSONResponse:
        tx_envelope = {
            "sender_account_number": payload.sender_account_number,
            "receiver_account_number": payload.receiver_account_number,
            "amount": payload.amount,
        }
        alert_idx_before = len(crypto_engine.guard.alerts)
        neg = crypto_engine.protect_and_verify_payload(
            payload=tx_envelope,
            requested_mode=payload.requested_mode,
            client_policy_version=payload.policy_version,
            fallback_ticket=payload.fallback_ticket,
            client_id=payload.client_id,
            client_ephemeral_public_b64=payload.client_ephemeral_public_b64,
            simulated_tamper=payload.simulated_tamper,
        )
        _sync_new_alerts(db, alert_idx_before)

        if not neg.accepted or neg.verified_payload is None:
            resp = SecureTransferResponse(
                transaction=None,
                accepted=False,
                effective_mode=neg.effective_mode,
                policy_version=neg.policy_version,
                security_event=neg.event_type,
                reason=neg.reason,
                crypto_metrics=None,
            )
            return JSONResponse(status_code=403, content=resp.model_dump())

        try:
            tx = service.execute_transfer(
                db=db,
                sender_account_number=neg.verified_payload["sender_account_number"],
                receiver_account_number=neg.verified_payload["receiver_account_number"],
                amount=neg.verified_payload["amount"],
            )
        except service.BankingError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        return SecureTransferResponse(
            transaction=TransactionOut.model_validate(tx),
            accepted=True,
            effective_mode=neg.effective_mode,
            policy_version=neg.policy_version,
            security_event=neg.event_type,
            reason=neg.reason,
            crypto_metrics=neg.crypto_metrics,
        )

    @app.get("/transactions", response_model=list[TransactionOut])
    def list_transactions(limit: int = 100, db: Session = Depends(get_db)):
        return service.list_transactions(db, limit=limit)

    # --- Crypto-Agility & Security Endpoints ---

    @app.get("/agility/policy")
    def get_policy():
        return crypto_engine.current_policy.to_dict()

    @app.post("/agility/transition")
    def transition_policy(payload: PolicyTransitionRequest, db: Session = Depends(get_db)):
        alert_idx_before = len(crypto_engine.guard.alerts)
        try:
            min_mode = (
                CryptoMode.parse(payload.minimum_allowed_mode)
                if payload.minimum_allowed_mode
                else None
            )
            ok, state, decision = crypto_engine.transition_to(
                target_mode=payload.target_mode,
                actor=payload.actor,
                reason=payload.reason,
                minimum_allowed_mode=min_mode,
                allow_authorized_fallback=payload.allow_authorized_fallback,
                authorized_emergency_rollback=payload.authorized_emergency_rollback,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        _sync_new_alerts(db, alert_idx_before)
        if not ok:
            return JSONResponse(
                status_code=403,
                content={
                    "accepted": False,
                    "security_event": decision.event_type.value,
                    "reason": decision.reason,
                    "policy": state.to_dict(),
                },
            )

        db.add(
            PolicyAuditRecord(
                policy_version=state.policy_version,
                active_mode=state.active_mode,
                minimum_allowed_mode=state.minimum_allowed_mode,
                migration_stage=state.migration_stage,
                prev_policy_hash=state.prev_policy_hash,
                policy_hash=state.content_hash(),
                updated_by=state.updated_by,
                reason=state.reason,
                signature=state.signature,
            )
        )
        db.commit()

        return {
            "accepted": True,
            "security_event": decision.event_type.value,
            "reason": decision.reason,
            "policy": state.to_dict(),
        }

    @app.post("/agility/fallback-ticket")
    def issue_fallback_ticket(payload: FallbackTicketRequest):
        try:
            ticket = crypto_engine.issue_fallback_ticket(
                target_mode=payload.target_mode,
                reason_code=payload.reason_code,
                client_id=payload.client_id,
                ttl_seconds=payload.ttl_seconds,
                max_uses=payload.max_uses,
            )
            return ticket.to_dict()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/security/alerts")
    def get_security_alerts(limit: int = 200, db: Session = Depends(get_db)):
        rows = (
            db.query(SecurityAlertRecord)
            .order_by(SecurityAlertRecord.id.asc())
            .limit(limit)
            .all()
        )
        if rows:
            return [
                {
                    "timestamp": r.timestamp,
                    "event_type": r.event_type,
                    "severity": r.severity,
                    "blocked": r.blocked,
                    "reason": r.reason,
                    "policy_version": r.policy_version,
                    "requested_mode": r.requested_mode,
                    "active_mode": r.active_mode,
                    "details": json.loads(r.details_json),
                }
                for r in rows
            ]
        return [alert.to_dict() for alert in crypto_engine.guard.alerts]

    @app.get("/agility/history")
    def get_agility_history():
        return [
            {
                "policy_version": p.policy_version,
                "active_mode": p.active_mode,
                "migration_stage": p.migration_stage,
                "updated_at": p.updated_at,
                "updated_by": p.updated_by,
                "reason": p.reason,
                "prev_policy_hash": p.prev_policy_hash,
            }
            for p in crypto_engine.policy_manager.history
        ]

    @app.post("/attacks/run-suite")
    def run_attacks_endpoint(repetitions: int = 1):
        reps = max(1, min(repetitions, 5))
        baseline = run_attack_simulation_suite(enforce_security=False, repetitions=reps)
        guarded = run_attack_simulation_suite(enforce_security=True, repetitions=reps)
        return {
            "baseline_metrics": compute_security_metrics(baseline).to_dict(),
            "guarded_metrics": compute_security_metrics(guarded).to_dict(),
            "cases": [c.to_dict() for c in guarded],
        }

    @app.get("/evaluation/report")
    def get_evaluation_report():
        report_path = (
            Path(__file__).resolve().parent.parent
            / "evaluation"
            / "results"
            / "evaluation_report.json"
        )
        if not report_path.exists():
            raise HTTPException(status_code=404, detail="Evaluation report not generated yet.")
        return json.loads(report_path.read_text(encoding="utf-8"))

    return app


app = create_app()
