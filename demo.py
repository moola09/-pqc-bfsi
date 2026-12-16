from __future__ import annotations

import json
import sys
import uuid
import httpx

BASE_URL = "http://127.0.0.1:8000"


def main() -> int:
    tag = uuid.uuid4().hex[:6].upper()
    with httpx.Client(base_url=BASE_URL, timeout=15.0) as client:
        print("=== 1. Health Check ===")
        print(json.dumps(client.get("/health").json(), indent=2))

        print("\n=== 2. Create Customers & Accounts ===")
        c1 = client.post(
            "/customers",
            json={"name": f"Alice-{tag}", "email": f"alice.{tag.lower()}@bfsi.demo"},
        ).json()
        c2 = client.post(
            "/customers",
            json={"name": f"Bob-{tag}", "email": f"bob.{tag.lower()}@bfsi.demo"},
        ).json()
        a1 = client.post(
            "/accounts",
            json={
                "customer_id": c1["id"],
                "account_number": f"DEMO-A-{tag}",
                "initial_balance": 10000.0,
            },
        ).json()
        a2 = client.post(
            "/accounts",
            json={
                "customer_id": c2["id"],
                "account_number": f"DEMO-B-{tag}",
                "initial_balance": 2000.0,
            },
        ).json()
        print(f"Created {a1['account_number']} (balance={a1['balance']}) and {a2['account_number']} (balance={a2['balance']})")

        print("\n=== 3. Classical Transfer & Migration: CLASSICAL -> HYBRID -> PQC ===")
        tx_cls = client.post(
            "/transactions/transfer",
            json={
                "sender_account_number": a1["account_number"],
                "receiver_account_number": a2["account_number"],
                "amount": 500.0,
            },
        ).json()
        print(f"Transfer in {tx_cls['effective_mode']} (v{tx_cls['policy_version']}): accepted={tx_cls['accepted']}, comm={tx_cls['crypto_metrics']['total_comm_bytes']}B")

        for mode in ("HYBRID", "PQC"):
            cur = client.get("/agility/policy").json()
            if cur["active_mode"] != mode and not (cur["active_mode"] == "PQC" and mode == "HYBRID"):
                tr = client.post(
                    "/agility/transition",
                    json={"target_mode": mode, "reason": f"Live demo transition to {mode}"},
                ).json()
                print(f"Transitioned -> {tr['policy']['active_mode']} (v{tr['policy']['policy_version']})")

        policy = client.get("/agility/policy").json()
        tx_pqc = client.post(
            "/transactions/secure-transfer",
            json={
                "sender_account_number": a1["account_number"],
                "receiver_account_number": a2["account_number"],
                "amount": 750.0,
                "requested_mode": "PQC",
                "policy_version": policy["policy_version"],
            },
        ).json()
        print(f"Transfer in {tx_pqc['effective_mode']} (v{tx_pqc['policy_version']}): accepted={tx_pqc['accepted']}, comm={tx_pqc['crypto_metrics']['total_comm_bytes']}B")

        print("\n=== 4. Legitimate Signed Fallback (PQC -> HYBRID) ===")
        ticket = client.post(
            "/agility/fallback-ticket",
            json={
                "target_mode": "HYBRID",
                "reason_code": "PARTNER_GATEWAY_COMPAT",
                "client_id": "swift-legacy-gateway",
                "max_uses": 1,
            },
        ).json()
        fb_resp = client.post(
            "/transactions/secure-transfer",
            json={
                "sender_account_number": a1["account_number"],
                "receiver_account_number": a2["account_number"],
                "amount": 250.0,
                "requested_mode": "HYBRID",
                "policy_version": policy["policy_version"],
                "fallback_ticket": ticket,
            },
        )
        fb_json = fb_resp.json()
        print(f"Status={fb_resp.status_code}, accepted={fb_json['accepted']}, event={fb_json['security_event']}, mode={fb_json['effective_mode']}")

        print("\n=== 5. Adversarial Attacks (Downgrade, Rollback, Ticket Replay Bypass) ===")
        attacks = [
            (
                "Downgrade (no ticket)",
                {
                    "sender_account_number": a1["account_number"],
                    "receiver_account_number": a2["account_number"],
                    "amount": 100.0,
                    "requested_mode": "CLASSICAL",
                    "policy_version": policy["policy_version"],
                },
            ),
            (
                "Rollback (stale policy v1)",
                {
                    "sender_account_number": a1["account_number"],
                    "receiver_account_number": a2["account_number"],
                    "amount": 100.0,
                    "requested_mode": "PQC",
                    "policy_version": 1,
                },
            ),
            (
                "Policy Bypass (exhausted ticket replay)",
                {
                    "sender_account_number": a1["account_number"],
                    "receiver_account_number": a2["account_number"],
                    "amount": 100.0,
                    "requested_mode": "HYBRID",
                    "policy_version": policy["policy_version"],
                    "fallback_ticket": ticket,
                },
            ),
        ]
        for label, payload in attacks:
            r = client.post("/transactions/secure-transfer", json=payload)
            b = r.json()
            print(f"{label}: HTTP {r.status_code}, accepted={b['accepted']}, event={b['security_event']}")

        print("\n=== 6. Final Account Balances & Security Alerts ===")
        b1 = client.get(f"/accounts/{a1['account_number']}").json()["balance"]
        b2 = client.get(f"/accounts/{a2['account_number']}").json()["balance"]
        alerts = client.get("/security/alerts").json()
        print(f"{a1['account_number']} balance={b1}, {a2['account_number']} balance={b2}")
        print(f"Total security alerts recorded: {len(alerts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
