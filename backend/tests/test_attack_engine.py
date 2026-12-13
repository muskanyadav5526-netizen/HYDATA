from __future__ import annotations

from fastapi.testclient import TestClient

from app.attack_engine import IntelligentAttackEngine
from app.database import get_accepted_readings, get_conn, get_message_log_by_id, get_system_state
from app.main import app


def test_intelligent_attack_engine_reproducible_rules_and_invariants(isolated_db: str) -> None:
    engine = IntelligentAttackEngine()
    with get_conn(isolated_db) as conn:
        # TX #1: Normal message accepted (20% -> Pump ON)
        r1 = engine.evaluate_and_transmit(conn, device_id="TANK-SENSOR-01", water_level=20.0)
        assert r1.attack_rule_id == "R5_NORMAL"
        assert r1.event_source == "SIMULATED_NORMAL_SENSOR"
        assert r1.verification is not None
        assert r1.verification.overall_decision == "ACCEPTED"
        assert r1.controller_decision.new_motor_state == "ON"
        assert len(get_accepted_readings(conn)) == 1

        # TX #2: Device identity anomaly rejected (auth FAIL, pump & graph unchanged)
        r2 = engine.evaluate_and_transmit(conn, device_id="TANK-SENSOR-01", water_level=90.0)
        assert r2.attack_rule_id == "R1_IDENTITY_ANOMALY"
        assert r2.event_source == "SIMULATED_ATTACK_ENGINE"
        assert r2.verification is not None
        assert r2.verification.authentication.status == "FAIL"
        assert r2.verification.overall_decision == "REJECTED"
        assert r2.controller_decision.executed is False
        assert get_system_state(conn)["current_water_level"] == 20.0
        assert get_system_state(conn)["motor_state"] == "ON"
        assert len(get_accepted_readings(conn)) == 1

        # TX #3: Valid message accepted after a rejected attempt (85% -> Pump OFF)
        r3 = engine.evaluate_and_transmit(conn, device_id="TANK-SENSOR-01", water_level=85.0)
        assert r3.attack_rule_id == "R5_NORMAL"
        assert r3.verification is not None
        assert r3.verification.overall_decision == "ACCEPTED"
        assert r3.controller_decision.new_motor_state == "OFF"
        assert len(get_accepted_readings(conn)) == 2

        # TX #4: Missing protection rejected (encryption FAIL)
        r4 = engine.evaluate_and_transmit(conn, device_id="TANK-SENSOR-01", water_level=15.0)
        assert r4.attack_rule_id == "R2_MISSING_PROTECTION"
        assert r4.verification is not None
        assert r4.verification.encryption.status == "FAIL"
        assert r4.verification.overall_decision == "REJECTED"
        assert len(get_accepted_readings(conn)) == 2

        # TX #5: Transit modification rejected (integrity FAIL, preserves original & received messages)
        r5 = engine.evaluate_and_transmit(conn, device_id="TANK-SENSOR-01", water_level=20.0)
        assert r5.attack_rule_id == "R3_TRANSIT_MODIFICATION"
        assert r5.verification is not None
        assert r5.verification.integrity.status == "FAIL"
        assert r5.verification.overall_decision == "REJECTED"
        assert r5.original_reading == 20.0
        assert r5.tampered_reading_target == 90.0
        assert r5.sensor_generated_packet is not None
        assert r5.gateway_received_packet is not None
        assert (
            r5.sensor_generated_packet.protection_info.protected_payload
            != r5.gateway_received_packet.protection_info.protected_payload
        )
        assert r5.log_id is not None
        logged = get_message_log_by_id(conn, r5.log_id)
        assert logged is not None
        assert logged["sensor_generated_packet"] is not None
        assert logged["event_source"] == "SIMULATED_ATTACK_ENGINE"
        assert len(get_accepted_readings(conn)) == 2

        # TX #6: Normal message accepted (18% -> Pump ON)
        r6 = engine.evaluate_and_transmit(conn, device_id="TANK-SENSOR-01", water_level=18.0)
        assert r6.attack_rule_id == "R5_NORMAL"
        assert r6.verification is not None and r6.verification.overall_decision == "ACCEPTED"
        assert r6.controller_decision.new_motor_state == "ON"
        assert len(get_accepted_readings(conn)) == 3

        # TX #7: Replay attack rejected and creates NO duplicate accepted graph entry
        r7 = engine.evaluate_and_transmit(conn, device_id="TANK-SENSOR-01", water_level=70.0)
        assert r7.attack_rule_id == "R4_REPLAY"
        assert r7.verification is not None
        assert r7.verification.replay_check.status == "FAIL"
        assert r7.verification.overall_decision == "REJECTED"
        assert len(get_accepted_readings(conn)) == 3
        assert get_system_state(conn)["current_water_level"] == 18.0
        assert get_system_state(conn)["motor_state"] == "ON"


def test_attack_rules_independent_of_water_level_and_api_transmit(isolated_db: str) -> None:
    with TestClient(app) as client:
        # Reset baseline
        client.post("/api/system/reset")

        # TX #1 with high water level 92% still transmits normally (rules do NOT depend on level)
        t1 = client.post("/api/simulate/transmit", json={"device_id": "TANK-SENSOR-01", "water_level": 92.0})
        assert t1.status_code == 200
        assert t1.json()["attack_rule_id"] == "R5_NORMAL"
        assert t1.json()["verification"]["overall_decision"] == "ACCEPTED"

        # TX #2 triggers R1 identity anomaly -> Security Status transitions ACTIVE -> ALERT
        t2 = client.post("/api/simulate/transmit", json={"device_id": "TANK-SENSOR-01", "water_level": 50.0})
        assert t2.status_code == 200
        assert t2.json()["attack_rule_id"] == "R1_IDENTITY_ANOMALY"
        assert t2.json()["verification"]["overall_decision"] == "REJECTED"
        assert client.get("/api/dashboard").json()["system_state"]["security_status"] == "ALERT"

        # Acknowledge returns Security Status to ACTIVE
        ack = client.post("/api/security/acknowledge")
        assert ack.status_code == 200
        assert ack.json()["system_state"]["security_status"] == "ACTIVE"

        # Clean channel profile allows uninterrupted normal transmissions
        client.put(
            "/api/controller/config",
            json={
                "low_threshold": 25.0,
                "high_threshold": 76.0,
                "security_mode": "experimental",
                "stale_timeout_seconds": 120.0,
                "safe_mode_policy": "FORCE_OFF",
                "channel_profile": "CLEAN_CHANNEL",
            },
        )
        t3 = client.post("/api/simulate/transmit", json={"device_id": "TANK-SENSOR-01", "water_level": 20.0})
        assert t3.json()["attack_rule_id"] == "R5_NORMAL"
        assert t3.json()["verification"]["overall_decision"] == "ACCEPTED"
