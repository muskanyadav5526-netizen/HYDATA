from __future__ import annotations

from app.database import (
    get_accepted_readings,
    get_conn,
    get_device_internal,
    get_message_logs,
    get_system_state,
    set_device_connection_status,
    update_system_config,
)
from app.models import SimulationRunRequest
from app.simulator import HydataSimulator


def test_valid_message_updates_accepted_graph_and_motor(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        # Low reading <= 25% turns motor ON
        res_low = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=18.0, scenario="normal"),
        )
        assert res_low.verification is not None
        assert res_low.verification.authentication.status == "PASS"
        assert res_low.verification.encryption.status == "PASS"
        assert res_low.verification.integrity.status == "PASS"
        assert res_low.verification.replay_check.status == "PASS"
        assert res_low.verification.overall_decision == "ACCEPTED"
        assert res_low.controller_decision.new_motor_state == "ON"

        # High reading >= 80% turns motor OFF
        res_high = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=85.0, scenario="normal"),
        )
        assert res_high.verification is not None
        assert res_high.verification.overall_decision == "ACCEPTED"
        assert res_high.controller_decision.new_motor_state == "OFF"

        accepted = get_accepted_readings(conn)
        assert [r["water_level"] for r in accepted] == [18.0, 85.0]


def test_fake_device_rejected_without_altering_motor_or_graph(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        # Establish baseline accepted reading at 20% (motor ON)
        sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=20.0, scenario="normal"),
        )
        before_state = get_system_state(conn)
        before_graph = get_accepted_readings(conn)

        res = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=95.0, scenario="fake_device"),
        )
        assert res.verification is not None
        assert res.verification.authentication.status == "FAIL"
        assert res.verification.overall_decision == "REJECTED"
        assert res.controller_decision.executed is False

        after_state = get_system_state(conn)
        after_graph = get_accepted_readings(conn)
        assert after_state["motor_state"] == before_state["motor_state"] == "ON"
        assert after_state["current_water_level"] == 20.0
        assert len(after_graph) == len(before_graph) == 1


def test_unprotected_plaintext_rejected_even_with_declared_encrypted_spoof(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=15.0, scenario="normal"),
        )

        res = sim.run_simulation(
            conn,
            SimulationRunRequest(
                device_id="TANK-SENSOR-01",
                water_level=92.0,
                scenario="unprotected",
                declared_encrypted_spoof=True,
            ),
        )
        assert res.verification is not None
        assert res.verification.authentication.status == "PASS"
        assert res.verification.encryption.status == "FAIL"
        assert res.verification.integrity.status == "PASS"
        assert res.verification.replay_check.status == "PASS"
        assert res.verification.overall_decision == "REJECTED"
        assert res.controller_decision.executed is False

        state = get_system_state(conn)
        assert state["motor_state"] == "ON"
        assert state["current_water_level"] == 15.0
        assert len(get_accepted_readings(conn)) == 1


def test_tampered_reading_20_to_90_fails_integrity_and_preserves_state(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=20.0, scenario="normal"),
        )

        res = sim.run_simulation(
            conn,
            SimulationRunRequest(
                device_id="TANK-SENSOR-01",
                water_level=20.0,
                modified_water_level=90.0,
                scenario="modified_reading",
            ),
        )
        assert res.verification is not None
        assert res.verification.authentication.status == "PASS"
        assert res.verification.encryption.status == "PASS"
        assert res.verification.integrity.status == "FAIL"
        assert res.verification.replay_check.status == "PASS"
        assert res.verification.recovered_reading == 90.0
        assert res.verification.overall_decision == "REJECTED"
        assert res.controller_decision.executed is False

        # Motor must remain ON and accepted graph must remain untouched
        state = get_system_state(conn)
        assert state["motor_state"] == "ON"
        assert state["current_water_level"] == 20.0
        assert [r["water_level"] for r in get_accepted_readings(conn)] == [20.0]


def test_replayed_message_fails_replay_check_only(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=22.0, scenario="normal"),
        )
        sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=88.0, scenario="normal"),
        )
        # Motor is now OFF at 88%. Replaying latest (or any earlier) packet must fail replay
        res = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", scenario="replay"),
        )
        assert res.verification is not None
        assert res.verification.authentication.status == "PASS"
        assert res.verification.encryption.status == "PASS"
        assert res.verification.integrity.status == "PASS"
        assert res.verification.replay_check.status == "FAIL"
        assert res.verification.overall_decision == "REJECTED"
        assert len(get_accepted_readings(conn)) == 2


def test_combined_attack_fails_all_four_checks_and_does_not_advance_seq(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=19.0, scenario="normal"),
        )
        dev_before = get_device_internal(conn, "TANK-SENSOR-01")
        assert dev_before is not None and dev_before["last_accepted_seq"] == 1

        res = sim.run_simulation(
            conn,
            SimulationRunRequest(
                device_id="TANK-SENSOR-01",
                water_level=19.0,
                modified_water_level=95.0,
                scenario="combined",
            ),
        )
        assert res.verification is not None
        assert res.verification.authentication.status == "FAIL"
        assert res.verification.encryption.status == "FAIL"
        assert res.verification.integrity.status == "FAIL"
        assert res.verification.replay_check.status == "FAIL"
        assert set(res.verification.failed_checks) == {
            "authentication",
            "encryption",
            "integrity",
            "replay",
        }
        assert res.verification.overall_decision == "REJECTED"

        dev_after = get_device_internal(conn, "TANK-SENSOR-01")
        assert dev_after is not None and dev_after["last_accepted_seq"] == 1
        assert get_system_state(conn)["motor_state"] == "ON"
        assert len(get_accepted_readings(conn)) == 1


def test_connection_interruption_and_recovery(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=20.0, scenario="normal"),
        )

        # Manual disconnect prevents delivery
        set_device_connection_status(conn, "TANK-SENSOR-01", "DISCONNECTED")
        dropped = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=90.0, scenario="normal"),
        )
        assert dropped.transport_delivered is False
        assert dropped.controller_decision.executed is False
        assert get_system_state(conn)["motor_state"] == "ON"
        assert len(get_accepted_readings(conn)) == 1

        # Full connection cycle: outage drop -> reconnect -> recovery
        cycle = sim.run_connection_cycle(conn, device_id="TANK-SENSOR-01", water_level=86.0)
        assert cycle.final_device_status == "ONLINE"
        assert cycle.verification is not None
        assert cycle.verification.overall_decision == "ACCEPTED"
        assert cycle.controller_decision.new_motor_state == "OFF"
        assert len(get_accepted_readings(conn)) == 2
        assert len(get_message_logs(conn, decision="REJECTED")) == 2


def test_configurable_thresholds_and_hysteresis(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        update_system_config(conn, low_threshold=35.0, high_threshold=70.0, security_mode="experimental")

        # 32% <= 35% -> pump ON
        r1 = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=32.0, scenario="normal"),
        )
        assert r1.controller_decision.new_motor_state == "ON"

        # 55% inside (35, 70) -> holds ON
        r2 = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=55.0, scenario="normal"),
        )
        assert r2.controller_decision.new_motor_state == "ON"

        # 72% >= 70% -> pump OFF
        r3 = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=72.0, scenario="normal"),
        )
        assert r3.controller_decision.new_motor_state == "OFF"


def test_spoofed_device_and_optional_standard_mode(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        # Spoofed registered device ID with wrong secret must fail Auth, Encryption, Integrity
        spoof = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=90.0, scenario="spoofed_device"),
        )
        assert spoof.verification is not None
        assert spoof.verification.authentication.status == "FAIL"
        assert spoof.verification.encryption.status == "FAIL"
        assert spoof.verification.overall_decision == "REJECTED"

        # Switch gateway to optional standard mode (HMAC-SHA256 + SHA256-CTR)
        update_system_config(conn, low_threshold=25.0, high_threshold=80.0, security_mode="standard_optional")
        std_ok = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=15.0, scenario="normal"),
        )
        assert std_ok.verification is not None
        assert std_ok.verification.security_mode == "standard_optional"
        assert std_ok.verification.overall_decision == "ACCEPTED"
        assert std_ok.controller_decision.new_motor_state == "ON"

        # Tampered reading under optional standard mode must still fail Integrity only
        std_tamper = sim.run_simulation(
            conn,
            SimulationRunRequest(
                device_id="TANK-SENSOR-01",
                water_level=20.0,
                modified_water_level=90.0,
                scenario="modified_reading",
            ),
        )
        assert std_tamper.verification is not None
        assert std_tamper.verification.authentication.status == "PASS"
        assert std_tamper.verification.encryption.status == "PASS"
        assert std_tamper.verification.integrity.status == "FAIL"
        assert std_tamper.verification.overall_decision == "REJECTED"
        assert std_tamper.controller_decision.new_motor_state == "ON"


def test_all_eight_independent_security_combinations(isolated_db: str) -> None:
    sim = HydataSimulator()
    expected_cases = [
        ("registered", "protected", "original", "PASS", "PASS", "PASS", "ACCEPTED"),
        ("unregistered", "protected", "original", "FAIL", "PASS", "PASS", "REJECTED"),
        ("registered", "unprotected", "original", "PASS", "FAIL", "PASS", "REJECTED"),
        ("registered", "protected", "tampered", "PASS", "PASS", "FAIL", "REJECTED"),
        ("unregistered", "unprotected", "original", "FAIL", "FAIL", "PASS", "REJECTED"),
        ("unregistered", "protected", "tampered", "FAIL", "PASS", "FAIL", "REJECTED"),
        ("registered", "unprotected", "tampered", "PASS", "FAIL", "FAIL", "REJECTED"),
        ("unregistered", "unprotected", "tampered", "FAIL", "FAIL", "FAIL", "REJECTED"),
    ]

    with get_conn(isolated_db) as conn:
        # Establish initial baseline accepted reading at 20% (motor ON)
        baseline = sim.run_simulation(
            conn,
            SimulationRunRequest(
                device_id="TANK-SENSOR-01",
                water_level=20.0,
                scenario="custom",
                auth_mode="registered",
                encryption_mode="protected",
                integrity_mode="original",
            ),
        )
        assert baseline.verification is not None
        assert baseline.verification.overall_decision == "ACCEPTED"
        assert get_system_state(conn)["motor_state"] == "ON"
        assert len(get_accepted_readings(conn)) == 1

        accepted_count = 1
        for auth_m, enc_m, int_m, exp_a, exp_e, exp_i, exp_dec in expected_cases:
            # Use 88% (above high threshold) on accepted case, and 90% tampered from 20% on tampered cases
            target_level = 88.0 if exp_dec == "ACCEPTED" else 20.0
            res = sim.run_simulation(
                conn,
                SimulationRunRequest(
                    device_id="TANK-SENSOR-01",
                    water_level=target_level,
                    modified_water_level=90.0 if int_m == "tampered" else None,
                    scenario="custom",
                    auth_mode=auth_m,
                    encryption_mode=enc_m,
                    integrity_mode=int_m,
                ),
            )
            assert res.verification is not None
            assert res.verification.authentication.status == exp_a, f"Auth mismatch for {(auth_m, enc_m, int_m)}"
            assert res.verification.encryption.status == exp_e, f"Enc mismatch for {(auth_m, enc_m, int_m)}"
            assert res.verification.integrity.status == exp_i, f"Int mismatch for {(auth_m, enc_m, int_m)}"
            assert res.verification.overall_decision == exp_dec, f"Decision mismatch for {(auth_m, enc_m, int_m)}"

            if exp_dec == "ACCEPTED":
                accepted_count += 1
                assert res.controller_decision.executed is True
                assert get_system_state(conn)["current_water_level"] == 88.0
                assert get_system_state(conn)["motor_state"] == "OFF"
            else:
                assert res.controller_decision.executed is False
                # Must preserve previous accepted level (88.0) and motor state (OFF) across all 7 rejected combinations
                assert get_system_state(conn)["current_water_level"] == 88.0
                assert get_system_state(conn)["motor_state"] == "OFF"
                if int_m == "tampered":
                    assert res.original_reading == 20.0
                    assert res.verification.recovered_reading == 90.0

            assert len(get_accepted_readings(conn)) == accepted_count


def test_physical_bands_independent_from_security_verification(isolated_db: str) -> None:
    sim = HydataSimulator()
    with get_conn(isolated_db) as conn:
        # 90% (High band >= 76%) is perfectly valid and accepted when securely transmitted
        res_90 = sim.run_simulation(
            conn,
            SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=90.0, scenario="normal"),
        )
        assert res_90.verification is not None
        assert res_90.verification.overall_decision == "ACCEPTED"
        assert res_90.controller_decision.new_motor_state == "OFF"

        # 20% (Low band <= 25%) can still be rejected if tampered or fake
        res_20_bad = sim.run_simulation(
            conn,
            SimulationRunRequest(
                device_id="TANK-SENSOR-01",
                water_level=20.0,
                modified_water_level=90.0,
                scenario="modified_reading",
            ),
        )
        assert res_20_bad.verification is not None
        assert res_20_bad.verification.overall_decision == "REJECTED"
        assert get_system_state(conn)["current_water_level"] == 90.0
        assert get_system_state(conn)["motor_state"] == "OFF"

        # Valid 25% (Low band boundary) turns pump ON; 75% (Medium) holds ON; 76% (High boundary) turns OFF
        assert sim.run_simulation(
            conn, SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=25.0, scenario="normal")
        ).controller_decision.new_motor_state == "ON"
        assert sim.run_simulation(
            conn, SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=75.0, scenario="normal")
        ).controller_decision.new_motor_state == "ON"
        assert sim.run_simulation(
            conn, SimulationRunRequest(device_id="TANK-SENSOR-01", water_level=76.0, scenario="normal")
        ).controller_decision.new_motor_state == "OFF"

