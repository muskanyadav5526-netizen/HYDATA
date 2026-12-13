from __future__ import annotations

import json
from fastapi.testclient import TestClient

from app.main import app


def test_end_to_end_api_and_no_secret_leakage(isolated_db: str) -> None:
    with TestClient(app) as client:
        # 1. Health & dashboard
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["security_mode"] == "experimental"
        assert health.json()["is_experimental"] is True

        dash = client.get("/api/dashboard")
        assert dash.status_code == 200
        dash_text = json.dumps(dash.json())
        assert "secret_material" not in dash_text

        # 2. Register a new device and verify secret is not exposed
        reg = client.post(
            "/api/devices/register",
            json={
                "device_id": "TANK-SENSOR-03",
                "device_name": "Auxiliary Overflow Sensor",
                "tank_id": "SMART-TANK-A",
            },
        )
        assert reg.status_code == 200
        assert "secret_material" not in json.dumps(reg.json())

        # 3. Run valid low water reading -> motor turns ON
        sim_ok = client.post(
            "/api/simulate/run",
            json={
                "device_id": "TANK-SENSOR-03",
                "water_level": 18.0,
                "scenario": "normal",
            },
        )
        assert sim_ok.status_code == 200
        sim_ok_data = sim_ok.json()
        assert sim_ok_data["verification"]["overall_decision"] == "ACCEPTED"
        assert sim_ok_data["controller_decision"]["new_motor_state"] == "ON"

        # 4. Run tampered reading (18% -> 94%) -> must reject and preserve motor ON
        sim_tamper = client.post(
            "/api/simulate/run",
            json={
                "device_id": "TANK-SENSOR-03",
                "water_level": 18.0,
                "modified_water_level": 94.0,
                "scenario": "modified_reading",
            },
        )
        assert sim_tamper.status_code == 200
        t_data = sim_tamper.json()
        assert t_data["verification"]["integrity"]["status"] == "FAIL"
        assert t_data["verification"]["overall_decision"] == "REJECTED"
        assert t_data["controller_decision"]["new_motor_state"] == "ON"

        # 5. Inspect message log endpoint
        log_id = t_data["log_id"]
        msg_resp = client.get(f"/api/messages/{log_id}")
        assert msg_resp.status_code == 200
        assert msg_resp.json()["message"]["recovered_reading"] == 94.0
        assert "secret_material" not in json.dumps(msg_resp.json())

        # 6. Raw /api/gateway/ingest verification with spoofed seq=999 invalid packet
        bad_packet = t_data["gateway_received_packet"]
        bad_packet["sequence_number"] = 999
        bad_packet["message_id"] = "MSG-DIRECT-BAD"
        ingest = client.post("/api/gateway/ingest", json=bad_packet)
        assert ingest.status_code == 200
        assert ingest.json()["verification"]["overall_decision"] == "REJECTED"

        # Ensure seq=999 was NOT committed to device's last_accepted_seq
        devices_resp = client.get("/api/devices").json()["devices"]
        s3 = [d for d in devices_resp if d["device_id"] == "TANK-SENSOR-03"][0]
        assert s3["last_accepted_seq"] == 1

        # 7. Independent 3-property combination checks via API
        combo_resp = client.post(
            "/api/simulate/run",
            json={
                "device_id": "TANK-SENSOR-03",
                "water_level": 20.0,
                "modified_water_level": 90.0,
                "scenario": "custom",
                "auth_mode": "unregistered",
                "encryption_mode": "protected",
                "integrity_mode": "tampered",
            },
        )
        assert combo_resp.status_code == 200
        cv = combo_resp.json()["verification"]
        assert cv["authentication"]["status"] == "FAIL"
        assert cv["encryption"]["status"] == "PASS"
        assert cv["integrity"]["status"] == "FAIL"
        assert cv["overall_decision"] == "REJECTED"

        # 8. Update controller config and verify protocol switch + connection cycle endpoint
        cfg_bad = client.put(
            "/api/controller/config",
            json={"low_threshold": 80.0, "high_threshold": 20.0, "security_mode": "experimental"},
        )
        assert cfg_bad.status_code == 400

        cfg_ok = client.put(
            "/api/controller/config",
            json={"low_threshold": 30.0, "high_threshold": 75.0, "security_mode": "standard_optional"},
        )
        assert cfg_ok.status_code == 200
        assert cfg_ok.json()["protocol_info"]["mode_name"] == "standard_optional"

        cycle = client.post("/api/simulate/connection-cycle?device_id=TANK-SENSOR-03&water_level=28.0")
        assert cycle.status_code == 200
        assert cycle.json()["final_device_status"] == "ONLINE"
        assert cycle.json()["verification"]["overall_decision"] == "ACCEPTED"
        assert cycle.json()["controller_decision"]["new_motor_state"] == "ON"

        # 9. Reset endpoint works cleanly
        reset_resp = client.post("/api/system/reset")
        assert reset_resp.status_code == 200
        after_reset = client.get("/api/dashboard").json()
        assert after_reset["stats"]["total_messages"] == 1
        assert after_reset["stats"]["accepted_messages"] == 1
        assert after_reset["stats"]["rejected_messages"] == 0
        assert after_reset["system_state"]["security_status"] == "ACTIVE"
        assert after_reset["system_state"]["controller_status"] == "READY"
        assert after_reset["system_state"]["pump_status"] == "OFF"


def test_dynamic_security_controller_and_failsafe_states(isolated_db: str) -> None:
    with TestClient(app) as client:
        # Root route provides friendly API info rather than 404
        root = client.get("/")
        assert root.status_code == 200
        assert root.json()["project"] == "HYDATA"

        # 1. Valid reading accepted (20% -> Pump ON, Security ACTIVE, Controller READY)
        r_ok = client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 20.0, "scenario": "normal"},
        )
        assert r_ok.status_code == 200
        dash = client.get("/api/dashboard").json()
        assert dash["system_state"]["security_status"] == "ACTIVE"
        assert dash["system_state"]["controller_status"] == "READY"
        assert dash["system_state"]["pump_status"] == "ON"
        assert dash["system_state"]["current_water_level"] == 20.0

        # 2. Fake sensor rejected -> Security ALERT, Controller BLOCKED, Pump stays ON
        r_fake = client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 90.0, "scenario": "fake_device"},
        )
        assert r_fake.json()["verification"]["overall_decision"] == "REJECTED"
        dash = client.get("/api/dashboard").json()
        assert dash["system_state"]["security_status"] == "ALERT"
        assert dash["system_state"]["controller_status"] == "BLOCKED"
        assert dash["system_state"]["pump_status"] == "ON"
        assert dash["system_state"]["current_water_level"] == 20.0

        # 3. Unprotected and tampered messages rejected
        assert client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 85.0, "scenario": "unprotected"},
        ).json()["verification"]["encryption"]["status"] == "FAIL"
        assert client.post(
            "/api/simulate/run",
            json={
                "device_id": "TANK-SENSOR-01",
                "water_level": 20.0,
                "modified_water_level": 90.0,
                "scenario": "modified_reading",
            },
        ).json()["verification"]["integrity"]["status"] == "FAIL"

        # 4. Valid message accepted after rejected attempts -> Controller returns READY, Pump turns OFF at 85%
        r_recover = client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 85.0, "scenario": "normal"},
        )
        assert r_recover.json()["verification"]["overall_decision"] == "ACCEPTED"
        dash = client.get("/api/dashboard").json()
        assert dash["system_state"]["controller_status"] == "READY"
        assert dash["system_state"]["pump_status"] == "OFF"
        assert dash["system_state"]["current_water_level"] == 85.0
        # Security remains ALERT until operator acknowledges incident
        assert dash["system_state"]["security_status"] == "ALERT"
        ack = client.post("/api/security/acknowledge")
        assert ack.json()["system_state"]["security_status"] == "ACTIVE"

        # 5. Verification service fault -> Security DEGRADED, fail-closed rejection
        deg = client.post("/api/system/faults", json={"verification_service_healthy": False})
        assert deg.json()["system_state"]["security_status"] == "DEGRADED"
        r_deg = client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 10.0, "scenario": "normal"},
        )
        assert r_deg.json()["verification"]["overall_decision"] == "REJECTED"
        assert client.get("/api/dashboard").json()["system_state"]["pump_status"] == "OFF"
        client.post("/api/system/faults", json={"verification_service_healthy": True})
        client.post("/api/security/acknowledge")

        # 6. Gateway unavailable -> Security OFFLINE, fail-closed rejection
        off = client.post("/api/system/faults", json={"gateway_online": False})
        assert off.json()["system_state"]["security_status"] == "OFFLINE"
        r_gw_off = client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 10.0, "scenario": "normal"},
        )
        assert r_gw_off.json()["verification"]["overall_decision"] == "REJECTED"
        assert client.get("/api/dashboard").json()["system_state"]["pump_status"] == "OFF"
        client.post("/api/system/faults", json={"gateway_online": True})
        client.post("/api/controller/clear-block")

        # 7. Controller unavailable -> Controller OFFLINE, verified reading does not actuate pump
        ctrl_off = client.post("/api/system/faults", json={"controller_online": False})
        assert ctrl_off.json()["system_state"]["controller_status"] == "OFFLINE"
        r_ctrl_off = client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 12.0, "scenario": "normal"},
        )
        assert r_ctrl_off.json()["controller_decision"]["executed"] is False
        assert r_ctrl_off.json()["controller_decision"]["controller_status"] == "OFFLINE"
        assert client.get("/api/dashboard").json()["system_state"]["pump_status"] == "OFF"
        client.post("/api/system/faults", json={"controller_online": True})

        # 8. Stale trusted reading causes SAFE MODE & applies configured fail-safe policy
        client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 15.0, "scenario": "normal"},
        )
        assert client.get("/api/dashboard").json()["system_state"]["pump_status"] == "ON"
        stale = client.post("/api/system/simulate-stale", json={"age_seconds": 300.0})
        assert stale.status_code == 200
        assert stale.json()["system_state"]["controller_status"] == "SAFE MODE"
        assert stale.json()["system_state"]["pump_status"] == "OFF"

        # Rejected attempt during SAFE MODE must NOT exit SAFE MODE or change water level
        client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 50.0, "scenario": "fake_device"},
        )
        assert client.get("/api/dashboard").json()["system_state"]["controller_status"] == "SAFE MODE"

        # Fresh valid accepted reading clears SAFE MODE back to READY
        client.post(
            "/api/simulate/run",
            json={"device_id": "TANK-SENSOR-01", "water_level": 18.0, "scenario": "normal"},
        )
        recovered = client.get("/api/dashboard").json()
        assert recovered["system_state"]["controller_status"] == "READY"
        assert recovered["system_state"]["pump_status"] == "ON"
