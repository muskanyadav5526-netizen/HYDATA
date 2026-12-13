from __future__ import annotations

import json
from fastapi.testclient import TestClient

from app.database import get_accepted_readings, get_conn, get_interception_runs, get_system_state
from app.interception import AttackerInterceptionEngine
from app.main import app


def test_interception_engine_empty_db_and_full_probe_suite(isolated_db: str) -> None:
    """Verify all 4 probes + independent legitimate acceptance even on a fresh unseeded DB."""
    engine = AttackerInterceptionEngine()
    with get_conn(isolated_db) as conn:
        res = engine.execute_pipeline(conn, device_id="TANK-SENSOR-01", water_level=68.0)

        assert res.transport_delivered is True
        assert res.original_reading == 68.0
        assert res.attempted_tamper_reading == 90.0
        assert res.original_verification is not None
        assert res.original_verification.overall_decision == "ACCEPTED"
        assert res.controller_status == "READY"
        assert res.security_status == "ALERT"  # Probes were blocked & logged

        probes = {p.category: p for p in res.probes}
        assert set(probes.keys()) == {
            "authentication_impersonation",
            "encryption_interception",
            "integrity_modification",
            "replay_attack",
        }

        # A. Auth impersonation (ROGUE-01) fails auth & is rejected
        p_auth = probes["authentication_impersonation"]
        assert p_auth.device_involved == "ROGUE-01"
        assert p_auth.verification_result is not None
        assert p_auth.verification_result.authentication.status == "FAIL"
        assert p_auth.gateway_decision == "REJECTED"
        assert p_auth.prevented_or_blocked is True

        # B. Packet interception cannot read plaintext without key
        p_enc = probes["encryption_interception"]
        assert p_enc.plaintext_accessible is False
        assert p_enc.prevented_or_blocked is True
        assert p_enc.wire_preview is not None and "068.00" not in p_enc.wire_preview

        # C. Integrity tampering 68% -> 90% fails integrity & is excluded from accepted readings
        p_int = probes["integrity_modification"]
        assert p_int.original_value == 68.0
        assert p_int.attempted_value == 90.0
        assert p_int.verification_result is not None
        assert p_int.verification_result.integrity.status == "FAIL"
        assert p_int.gateway_decision == "REJECTED"

        # D. Replay fails replay check with no duplicate accepted graph entry
        p_rep = probes["replay_attack"]
        assert p_rep.verification_result is not None
        assert p_rep.verification_result.replay_check.status == "FAIL"
        assert p_rep.gateway_decision == "REJECTED"

        accepted = get_accepted_readings(conn)
        assert [r["water_level"] for r in accepted] == [68.0]
        assert get_system_state(conn)["current_water_level"] == 68.0
        assert len(get_interception_runs(conn)) == 1


def test_interception_api_scenarios_separation_and_fail_closed(isolated_db: str) -> None:
    """Verify Scenarios 1-7 against the FastAPI endpoint, Dashboard API, and Fail-Closed states."""
    with TestClient(app) as client:
        # Scenario 1-6: Valid 68% reading alongside automated Rogue/Sniff/Tamper(68->90)/Replay probes
        r_68 = client.post(
            "/api/simulate/interception-pipeline",
            json={"device_id": "TANK-SENSOR-01", "water_level": 68.0},
        )
        assert r_68.status_code == 200
        d68 = r_68.json()
        assert d68["original_reading"] == 68.0
        assert d68["attempted_tamper_reading"] == 90.0
        assert d68["original_verification"]["overall_decision"] == "ACCEPTED"
        assert d68["controller_status"] == "READY"
        assert d68["security_status"] == "ALERT"

        # Secret material must NEVER appear anywhere in pipeline response
        raw_text = json.dumps(d68)
        assert "secret_material" not in raw_text
        assert "channel_enc_key" not in raw_text
        assert "channel_int_key" not in raw_text

        # Send valid 20% reading -> Pump turns ON, tampered 90% still excluded from graph
        r_20 = client.post(
            "/api/simulate/interception-pipeline",
            json={"device_id": "TANK-SENSOR-01", "water_level": 20.0},
        )
        assert r_20.status_code == 200
        d20 = r_20.json()
        assert d20["original_verification"]["overall_decision"] == "ACCEPTED"
        assert d20["pump_status"] == "ON"
        assert d20["attempted_tamper_reading"] == 90.0

        # Dashboard Threats, Packets, and Monitoring payloads must match backend state accurately
        dash = client.get("/api/dashboard")
        assert dash.status_code == 200
        dash_data = dash.json()
        dash_text = json.dumps(dash_data)
        assert "secret_material" not in dash_text

        levels = [r["water_level"] for r in dash_data["accepted_readings"]]
        assert 68.0 in levels
        assert 20.0 in levels
        assert 90.0 not in levels  # Tampered/rogue 90% must NEVER enter accepted monitoring data
        assert len(dash_data["interception_history"]) == 2
        assert dash_data["latest_interception"]["original_reading"] == 20.0
        assert len(dash_data["latest_interception"]["probes"]) == 4

        # Acknowledge alert -> Security returns ACTIVE
        ack = client.post("/api/security/acknowledge")
        assert ack.status_code == 200
        assert ack.json()["system_state"]["security_status"] == "ACTIVE"

        # Scenario 7: Verification service unavailable -> gateway fails closed, pump remains ON (unactuated by unverified 95%)
        client.post("/api/system/faults", json={"verification_service_healthy": False})
        r_deg = client.post(
            "/api/simulate/interception-pipeline",
            json={"device_id": "TANK-SENSOR-01", "water_level": 95.0},
        )
        assert r_deg.status_code == 200
        ddeg = r_deg.json()
        assert ddeg["security_status"] == "DEGRADED"
        assert ddeg["original_verification"]["overall_decision"] == "REJECTED"
        assert ddeg["controller_decision"]["executed"] is False
        assert ddeg["controller_status"] == "BLOCKED"
        assert ddeg["pump_status"] == "ON"  # Unchanged despite high 95% attempted reading

        # Confirm 95.0 did NOT enter accepted_readings
        post_deg_dash = client.get("/api/dashboard").json()
        assert 95.0 not in [r["water_level"] for r in post_deg_dash["accepted_readings"]]

        # If stale timeout expires under unavailable verification service, controller enters SAFE MODE
        stale = client.post("/api/system/simulate-stale", json={"age_seconds": 300.0})
        assert stale.status_code == 200
        assert stale.json()["system_state"]["controller_status"] == "SAFE MODE"
        assert stale.json()["system_state"]["pump_status"] == "OFF"
