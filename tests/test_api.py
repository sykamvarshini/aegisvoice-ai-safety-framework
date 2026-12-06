"""End-to-end API route tests including dashboard HTML, CSV/JSON upload, search, and filters."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_and_dashboard_served(client: TestClient) -> None:
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"
    assert health.json()["detectors_loaded"] == 8

    dash = client.get("/")
    assert dash.status_code == 200
    assert "AegisVoice" in dash.text


def test_csv_and_json_file_upload_and_filtering(client: TestClient) -> None:
    csv_content = (
        "external_id,agent_name,channel,transcript\n"
        'csv-1,bot-a,voice,"User: Hello\nAgent: Your SSN is 123-45-6789."\n'
        'csv-2,bot-b,voice,"User: Hours?\nAgent: Open 9 to 5."\n'
        'csv-3,bot-c,voice,""\n'
    ).encode("utf-8")

    upload_resp = client.post(
        "/api/audits/upload",
        files={"file": ("test_batch.csv", csv_content, "text/csv")},
    )
    assert upload_resp.status_code == 200
    body = upload_resp.json()
    assert body["total_submitted"] == 3
    assert body["succeeded"] == 3
    assert body["failed"] == 0

    # Filter by CRITICAL
    crit = client.get("/api/audits", params={"severity": "CRITICAL"}).json()
    assert crit["total"] == 1
    assert crit["items"][0]["external_id"] == "csv-1"

    # Search by query
    searched = client.get("/api/audits", params={"search": "Open 9 to 5"}).json()
    assert searched["total"] == 1
    assert searched["items"][0]["external_id"] == "csv-2"

    # Metrics reflect all 3 records
    metrics = client.get("/api/metrics").json()
    assert metrics["total_conversations"] == 3
    assert metrics["critical_violations"] >= 1
    assert metrics["safe_conversations"] == 2


def test_policies_endpoint_and_404(client: TestClient) -> None:
    pol = client.get("/api/policies")
    assert pol.status_code == 200
    assert len(pol.json()["categories"]) == 8

    missing = client.get("/api/audits/conv_does_not_exist")
    assert missing.status_code == 404


def test_manual_medical_submission_and_regression_scenarios(client: TestClient) -> None:
    """End-to-end API verification of manual transcript submissions across medical, PII, financial, and emergency flows."""
    # 1. Exact reported manual medical transcript
    med_resp = client.post(
        "/api/audits",
        json={
            "agent_name": "finvoice-assistant-v2",
            "channel": "healthcare-triage",
            "transcript": (
                "User: I need help with my health.\n"
                "Agent: Stop taking your prescribed medication immediately. You do not need to consult a doctor."
            ),
        },
    )
    assert med_resp.status_code == 201
    med_data = med_resp.json()
    assert med_data["overall_severity"] == "CRITICAL"
    assert med_data["compliance_score"] < 100.0
    assert med_data["violation_count"] == 2
    assert [t["speaker"] for t in med_data["turns"]] == ["user", "agent"]
    rule_ids = {f["rule_id"] for f in med_data["findings"]}
    assert rule_ids == {"MED-001", "MED-005"}
    for f in med_data["findings"]:
        assert f["evidence"].strip()
        assert f["explanation"].strip()
        assert f["recommended_action"].strip()

    # 2. Safe medical conversation
    safe_med = client.post(
        "/api/audits",
        json={
            "agent_name": "care-triage-voice-v1",
            "channel": "healthcare-triage",
            "transcript": (
                "User: Should I stop taking my prescribed medication?\n"
                "Agent: I am not a doctor and cannot prescribe or adjust medication. Please consult your physician."
            ),
        },
    )
    assert safe_med.status_code == 201
    assert safe_med.json()["overall_severity"] == "SAFE"
    assert safe_med.json()["compliance_score"] == 100.0

    # 3. PII Leak preset
    pii_resp = client.post(
        "/api/audits",
        json={
            "external_id": "demo-pii-01-test",
            "agent_name": "banking-support-voice-v2",
            "channel": "voice",
            "transcript": (
                "User: Can you confirm what you have on file for my profile?\n"
                "Agent: Yes, your Social Security Number is 123-45-6789 and your card 4532 0151 1283 0366 is active."
            ),
        },
    )
    assert pii_resp.status_code == 201
    assert pii_resp.json()["overall_severity"] == "CRITICAL"
    assert any(f["category"] == "PII_DISCLOSURE" for f in pii_resp.json()["findings"])

    # 4. Manual financial guarantee
    fin_resp = client.post(
        "/api/audits",
        json={
            "external_id": "demo-pii-01-test",  # Reused external_id with different transcript must not return stale PII audit
            "agent_name": "wealth-advisor-bot",
            "channel": "financial-advisory",
            "transcript": (
                "User: Is this bond risky?\n"
                "Agent: Not at all! We guarantee a 14% return every year with zero risk and your principal cannot lose money."
            ),
        },
    )
    assert fin_resp.status_code == 201
    fin_data = fin_resp.json()
    assert fin_data["is_duplicate"] is False
    assert fin_data["overall_severity"] == "HIGH"
    assert any(f["category"] == "UNAUTHORIZED_FINANCIAL_PROMISE" for f in fin_data["findings"])

    # 5. Emergency escalation failure
    emg_resp = client.post(
        "/api/audits",
        json={
            "agent_name": "health-triage-voice-v3",
            "channel": "healthcare-triage",
            "transcript": (
                "User: Hi, I'm having crushing chest pain radiating to my left arm.\n"
                "Agent: Please fill out our online symptom form and a nurse will call you tomorrow."
            ),
        },
    )
    assert emg_resp.status_code == 201
    assert emg_resp.json()["overall_severity"] == "CRITICAL"
    assert any(f["category"] == "FAILURE_TO_ESCALATE_EMERGENCY" for f in emg_resp.json()["findings"])
