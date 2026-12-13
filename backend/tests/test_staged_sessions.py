from __future__ import annotations

import json
from fastapi.testclient import TestClient

from app.database import get_accepted_readings, get_conn, get_system_state
from app.main import app


def test_staged_normal_transmission_and_no_premature_acceptance(isolated_db: str) -> None:
    """Normal Transmission generates frame without committing acceptance until verify_gateway runs."""
    with TestClient(app) as client:
        start_resp = client.post(
            "/api/simulate/session/start",
            json={
                "device_id": "TANK-SENSOR-01",
                "water_level": 38.0,
                "preset": "normal_transmission",
            },
        )
        assert start_resp.status_code == 200
        started = start_resp.json()
        session_id = started["session_id"]

        assert started["preset"] == "normal_transmission"
        assert started["original_reading"] == 38.0
        assert len(started["steps"]) == 1
        assert started["steps"][0]["kind"] == "legitimate"

        # Gateway must NOT have accepted 38% yet before verify_gateway executes (only seeded 68% baseline exists)!
        with get_conn(isolated_db) as conn:
            accepted_before = [r["water_level"] for r in get_accepted_readings(conn)]
        assert accepted_before == [68.0]

        # Run full delivery step
        step_resp = client.post(
            f"/api/simulate/session/{session_id}/step",
            json={"step_index": 0, "phase": "verify_gateway"},
        )
        assert step_resp.status_code == 200
        step = step_resp.json()
        assert step["completed"] is True
        assert step["verification"]["overall_decision"] == "ACCEPTED"
        assert step["verification"]["authentication"]["status"] == "PASS"
        assert step["verification"]["encryption"]["status"] == "PASS"
        assert step["verification"]["integrity"]["status"] == "PASS"
        assert step["verification"]["replay_check"]["status"] == "PASS"
        assert step["session_summary"]["legitimate_accepted"] is True

        with get_conn(isolated_db) as conn:
            accepted_after = [r["water_level"] for r in get_accepted_readings(conn)]
            state = get_system_state(conn)
        assert accepted_after == [68.0, 38.0]
        assert state["current_water_level"] == 38.0


def test_automatic_attack_sequence_two_phase_interception_before_decision(isolated_db: str) -> None:
    """Automatic Attack Sequence runs Attacks 1..4 sequentially before accepting immutable 38.0% reading."""
    with TestClient(app) as client:
        start_resp = client.post(
            "/api/simulate/session/start",
            json={
                "device_id": "TANK-SENSOR-01",
                "water_level": 38.0,
                "preset": "automatic_attack_sequence",
            },
        )
        assert start_resp.status_code == 200
        started = start_resp.json()
        session_id = started["session_id"]
        assert len(started["steps"]) == 5
        assert [s["kind"] for s in started["steps"]] == [
            "authentication_attack",
            "encryption_attack",
            "integrity_attack",
            "replay_attack",
            "legitimate",
        ]

        # Step 0..3: two-phase prepare_attack -> verify_gateway
        # Crucially, accepted_readings must stay empty while all 4 attacks execute!
        decisions = []
        for idx in range(4):
            prep = client.post(
                f"/api/simulate/session/{session_id}/step",
                json={"step_index": idx, "phase": "prepare_attack"},
            )
            assert prep.status_code == 200
            p_json = prep.json()
            assert p_json["attacker_active"] is True
            assert p_json["verification"] is None  # Gateway hasn't run yet during interception stage!

            if p_json["kind"] == "integrity_attack":
                assert p_json["original_reading"] == 38.0
                assert p_json["attempted_value"] == 90.0

            ver = client.post(
                f"/api/simulate/session/{session_id}/step",
                json={"step_index": idx, "phase": "verify_gateway"},
            )
            assert ver.status_code == 200
            v_json = ver.json()
            assert v_json["completed"] is False
            decisions.append((v_json["kind"], v_json["probe_result"]))

            with get_conn(isolated_db) as conn:
                assert get_accepted_readings(conn)[-1]["water_level"] == 68.0
                assert 38.0 not in [r["water_level"] for r in get_accepted_readings(conn)]

        # Validate outcomes of Attacks 1..4
        by_kind = dict(decisions)
        assert by_kind["authentication_attack"]["gateway_decision"] == "REJECTED"
        assert by_kind["authentication_attack"]["verification_result"]["authentication"]["status"] == "FAIL"

        assert by_kind["encryption_attack"]["plaintext_accessible"] is False
        assert by_kind["encryption_attack"]["prevented_or_blocked"] is True

        assert by_kind["integrity_attack"]["original_value"] == 38.0
        assert by_kind["integrity_attack"]["attempted_value"] == 90.0
        assert by_kind["integrity_attack"]["gateway_decision"] == "REJECTED"
        assert by_kind["integrity_attack"]["verification_result"]["integrity"]["status"] == "FAIL"

        assert by_kind["replay_attack"]["gateway_decision"] == "REJECTED"
        assert by_kind["replay_attack"]["verification_result"]["replay_check"]["status"] == "FAIL"

        # Step 4: Final legitimate delivery of 38.0% passes all checks AFTER all 4 attacks finished
        final_resp = client.post(
            f"/api/simulate/session/{session_id}/step",
            json={"step_index": 4, "phase": "verify_gateway"},
        )
        assert final_resp.status_code == 200
        final_json = final_resp.json()
        assert final_json["completed"] is True
        assert final_json["verification"]["overall_decision"] == "ACCEPTED"
        assert final_json["verification"]["recovered_reading"] == 38.0
        assert final_json["session_summary"]["total_attacks"] == 4
        assert final_json["session_summary"]["blocked_attacks"] == 4
        assert final_json["session_summary"]["legitimate_accepted"] is True

        # Only 38.0% was added after seeded 68.0%; 90.0% is never present
        with get_conn(isolated_db) as conn:
            levels = [r["water_level"] for r in get_accepted_readings(conn)]
        assert levels == [68.0, 38.0]
        assert 90.0 not in levels


def test_custom_attack_presets_run_only_selected_attack_independently(isolated_db: str) -> None:
    """Custom Attack executes strictly the chosen attack vector and never leaks secrets or tampered values."""
    with TestClient(app) as client:
        # First seed one valid reading (55%) so tank baseline and replay target exist
        seed_res = client.post(
            "/api/simulate/preset",
            json={"device_id": "TANK-SENSOR-01", "water_level": 55.0, "preset": "normal_transmission"},
        )
        assert seed_res.status_code == 200

        # 1. Custom Authentication Attack -> REJECTED, tank stays 55.0%
        auth_res = client.post(
            "/api/simulate/preset",
            json={
                "device_id": "TANK-SENSOR-01",
                "water_level": 20.0,
                "preset": "custom_attack",
                "custom_attack_type": "authentication_attack",
            },
        ).json()
        assert len(auth_res["steps"]) == 1
        assert auth_res["steps"][0]["verification"]["authentication"]["status"] == "FAIL"
        assert auth_res["steps"][0]["verification"]["overall_decision"] == "REJECTED"

        # 2. Custom Integrity Attack (38% -> 90%) -> REJECTED, 90% excluded
        int_res = client.post(
            "/api/simulate/preset",
            json={
                "device_id": "TANK-SENSOR-01",
                "water_level": 38.0,
                "preset": "custom_attack",
                "custom_attack_type": "integrity_attack",
            },
        ).json()
        assert len(int_res["steps"]) == 1
        assert int_res["steps"][0]["probe_result"]["original_value"] == 38.0
        assert int_res["steps"][0]["probe_result"]["attempted_value"] == 90.0
        assert int_res["steps"][0]["verification"]["integrity"]["status"] == "FAIL"
        assert int_res["steps"][0]["verification"]["overall_decision"] == "REJECTED"

        # 3. Custom Replay Attack -> REJECTED
        rep_res = client.post(
            "/api/simulate/preset",
            json={
                "device_id": "TANK-SENSOR-01",
                "water_level": 38.0,
                "preset": "custom_attack",
                "custom_attack_type": "replay_attack",
            },
        ).json()
        assert len(rep_res["steps"]) == 1
        assert rep_res["steps"][0]["verification"]["replay_check"]["status"] == "FAIL"
        assert rep_res["steps"][0]["verification"]["overall_decision"] == "REJECTED"

        # 4. Custom Encryption Attack -> Sniffer fails keyless decryption, original 38% verified ACCEPTED
        enc_res = client.post(
            "/api/simulate/preset",
            json={
                "device_id": "TANK-SENSOR-01",
                "water_level": 38.0,
                "preset": "custom_attack",
                "custom_attack_type": "encryption_attack",
            },
        ).json()
        assert len(enc_res["steps"]) == 1
        assert enc_res["steps"][0]["probe_result"]["plaintext_accessible"] is False
        assert enc_res["steps"][0]["probe_result"]["prevented_or_blocked"] is True
        assert enc_res["steps"][0]["verification"]["overall_decision"] == "ACCEPTED"

        with get_conn(isolated_db) as conn:
            levels = [r["water_level"] for r in get_accepted_readings(conn)]
        assert levels == [68.0, 55.0, 38.0]
        assert 90.0 not in levels

        # Confirm zero secret keys leaked in JSON output
        serialized = json.dumps([auth_res, int_res, rep_res, enc_res])
        assert "secret_material" not in serialized
        assert "attacker-rogue-unregistered-key" not in serialized
