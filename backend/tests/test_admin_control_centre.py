from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient

from app.admin_auth import issue_admin_session, validate_admin_token
from app.database import get_conn
from app.main import app


def _setup_and_login(client: TestClient) -> str:
    status_before = client.get("/api/admin/auth/status").json()
    assert status_before["admin_configured"] is False
    assert status_before["authenticated"] is False

    setup_resp = client.post(
        "/api/admin/auth/setup",
        json={"username": "city_superadmin", "password": "StrongTestPassword#2026"},
    )
    assert setup_resp.status_code == 200
    data = setup_resp.json()
    assert data["username"] == "city_superadmin"
    assert data["role"] == "SUPER_ADMIN"
    assert len(data["access_token"]) > 20
    return data["access_token"]


def test_admin_auth_lifecycle_and_route_protection(isolated_db: str) -> None:
    """Verify unauthenticated protection, one-time setup, login failures, token expiration, and logout."""
    with TestClient(app) as client:
        # 1. All admin endpoints reject unauthenticated callers cleanly
        for method, path in (
            ("GET", "/api/admin/overview"),
            ("GET", "/api/admin/sensors"),
            ("GET", "/api/admin/zones"),
            ("GET", "/api/admin/zones/report"),
            ("POST", "/api/admin/chatbot/query"),
        ):
            r = client.request(method, path)
            assert r.status_code == 401

        # 2. Cannot login before initial admin exists
        pre_login = client.post(
            "/api/admin/auth/login",
            json={"username": "city_superadmin", "password": "StrongTestPassword#2026"},
        )
        assert pre_login.status_code == 403

        # 3. Initial setup succeeds once, then permanently locks out second setup calls
        token = _setup_and_login(client)
        second_setup = client.post(
            "/api/admin/auth/setup",
            json={"username": "attacker_admin", "password": "AnotherPassword#1"},
        )
        assert second_setup.status_code == 403

        # 4. Invalid login rejected cleanly
        bad_login = client.post(
            "/api/admin/auth/login",
            json={"username": "city_superadmin", "password": "wrong-password"},
        )
        assert bad_login.status_code == 401

        # 5. Valid login issues valid session & authenticates overview
        good_login = client.post(
            "/api/admin/auth/login",
            json={"username": "city_superadmin", "password": "StrongTestPassword#2026"},
        )
        assert good_login.status_code == 200
        tok2 = good_login.json()["access_token"]
        ov = client.get("/api/admin/overview", headers={"Authorization": f"Bearer {tok2}"})
        assert ov.status_code == 200

        # 6. Logout revokes token immediately
        out = client.post("/api/admin/auth/logout", headers={"Authorization": f"Bearer {tok2}"})
        assert out.status_code == 200
        after_out = client.get("/api/admin/overview", headers={"Authorization": f"Bearer {tok2}"})
        assert after_out.status_code == 401

        # 7. Expired token rejected while valid session `token` stays active
        with get_conn(isolated_db) as conn:
            expired = issue_admin_session(conn, username="city_superadmin", role="SUPER_ADMIN", ttl_seconds=60)
            exp_past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            conn.execute(
                "UPDATE admin_sessions SET expires_at = ? WHERE expires_at = ?",
                (exp_past, expired["expires_at"]),
            )
            assert validate_admin_token(conn, expired["access_token"]) is None

        exp_resp = client.get("/api/admin/overview", headers={"Authorization": f"Bearer {expired['access_token']}"})
        assert exp_resp.status_code == 401

        # Ensure initial setup token works for rest of authorized flow
        auth_ok = client.get("/api/admin/auth/status", headers={"Authorization": f"Bearer {token}"}).json()
        assert auth_ok["authenticated"] is True


def test_sensor_intelligence_risk_rules_geo_zones_and_csv_report(isolated_db: str) -> None:
    """Verify existing + newly registered sensors, rule-based risk tiers, unconfigured locations, zone risk, and CSV."""
    with TestClient(app) as client:
        token = _setup_and_login(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Register SENSOR-003 via existing Register Sensor API (zero duplicate registries)
        reg = client.post(
            "/api/devices/register",
            json={
                "device_id": "SENSOR-003",
                "device_name": "Central Intake Level Sensor",
                "tank_id": "SMART-TANK-CENTRAL",
            },
        )
        assert reg.status_code == 200

        # Generate HEALTHY pattern on TANK-SENSOR-02 (4 normal readings -> HEALTHY)
        for lvl in (42.0, 45.0, 48.0, 50.0):
            r = client.post(
                "/api/simulate/preset",
                json={"device_id": "TANK-SENSOR-02", "water_level": lvl, "preset": "normal_transmission"},
            )
            assert r.status_code == 200

        # Generate HIGH_RISK pattern on SENSOR-003 (multiple integrity & replay attacks + 1 normal reading)
        client.post(
            "/api/simulate/preset",
            json={"device_id": "SENSOR-003", "water_level": 35.0, "preset": "normal_transmission"},
        )
        for atk in ("integrity_attack", "integrity_attack", "replay_attack", "replay_attack", "integrity_attack"):
            client.post(
                "/api/simulate/preset",
                json={
                    "device_id": "SENSOR-003",
                    "water_level": 35.0,
                    "preset": "custom_attack",
                    "custom_attack_type": atk,
                },
            )

        # TANK-SENSOR-01 only has 1 seeded normal reading -> INSUFFICIENT_DATA (< 3 samples)
        sensors_resp = client.get("/api/admin/sensors", headers=headers).json()
        by_id = {s["device_id"]: s for s in sensors_resp["sensors"]}

        assert by_id["TANK-SENSOR-01"]["risk_level"] == "INSUFFICIENT_DATA"
        assert by_id["TANK-SENSOR-01"]["marker_color"] == "grey"
        assert by_id["TANK-SENSOR-01"]["location_configured"] is False
        assert by_id["TANK-SENSOR-01"]["location_display"] == "Location not configured"

        assert by_id["TANK-SENSOR-02"]["risk_level"] == "HEALTHY"
        assert by_id["TANK-SENSOR-02"]["marker_color"] == "green"
        assert by_id["TANK-SENSOR-02"]["accepted_readings"] == 4
        assert by_id["TANK-SENSOR-02"]["rejected_readings"] == 0

        assert by_id["SENSOR-003"]["risk_level"] == "HIGH_RISK"
        assert by_id["SENSOR-003"]["marker_color"] == "red"
        assert by_id["SENSOR-003"]["integrity_failures"] >= 3
        assert by_id["SENSOR-003"]["replay_attempts"] >= 2

        # Configure simulated coordinates on TANK-SENSOR-02 and SENSOR-003 in Central Zone
        loc1 = client.put(
            "/api/admin/sensors/TANK-SENSOR-02/location",
            headers=headers,
            json={"zone": "Central Zone", "latitude": 28.6139, "longitude": 77.2090, "is_simulated_location": True},
        )
        assert loc1.status_code == 200
        loc2 = client.put(
            "/api/admin/sensors/SENSOR-003/location",
            headers=headers,
            json={"zone": "Central Zone", "latitude": 28.6185, "longitude": 77.2135, "is_simulated_location": True},
        )
        assert loc2.status_code == 200

        # Check geographical zones aggregation
        zones_resp = client.get("/api/admin/zones", headers=headers).json()
        assert len(zones_resp["configured_sensors"]) == 2
        assert len(zones_resp["unconfigured_sensors"]) == 1  # TANK-SENSOR-01 still unconfigured cleanly
        assert len(zones_resp["zones"]) == 1
        cz = zones_resp["zones"][0]
        assert cz["zone_name"] == "Central Zone"
        assert cz["sensor_count"] == 2
        assert cz["healthy_count"] == 1
        assert cz["high_risk_count"] == 1
        assert cz["zone_risk_level"] in ("ATTENTION", "HIGH_RISK")

        # CSV export check matches actual DB metrics cleanly
        csv_resp = client.get("/api/admin/zones/report?window=all", headers=headers)
        assert csv_resp.status_code == 200
        assert "text/csv" in csv_resp.headers["content-type"]
        rows = list(csv.reader(io.StringIO(csv_resp.text)))
        flat = "\n".join(",".join(r) for r in rows)
        assert "Central Zone" in flat
        assert "SENSOR-003" in flat
        assert "TANK-SENSOR-02" in flat
        assert "Location not configured" in flat


def test_chatbot_queries_context_and_read_only_guard(isolated_db: str) -> None:
    """Verify HYDATA Intelligence answers directly from DB, tracks context, and refuses writes/secrets."""
    with TestClient(app) as client:
        token = _setup_and_login(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Add sample attack & zone data
        client.post("/api/devices/register", json={"device_id": "SENSOR-003", "device_name": "Central Sensor", "tank_id": "T-C"})
        client.put(
            "/api/admin/sensors/SENSOR-003/location",
            headers=headers,
            json={"zone": "Central Zone", "latitude": 28.615, "longitude": 77.210, "is_simulated_location": True},
        )
        for atk in ("replay_attack", "integrity_attack", "integrity_attack"):
            client.post(
                "/api/simulate/preset",
                json={"device_id": "SENSOR-003", "water_level": 35.0, "preset": "custom_attack", "custom_attack_type": atk},
            )

        # 1. List registered sensors
        r1 = client.post("/api/admin/chatbot/query", headers=headers, json={"question": "Which sensors are currently registered?"}).json()
        assert "TANK-SENSOR-01" in r1["answer"]
        assert "SENSOR-003" in r1["answer"]

        # 2. Highest rejection rate + follow-up "Show me why."
        r2 = client.post("/api/admin/chatbot/query", headers=headers, json={"question": "Which sensor has the highest rejection rate?"}).json()
        assert "SENSOR-003" in r2["answer"]
        assert r2["updated_context"]["last_sensor_id"] == "SENSOR-003"

        r3 = client.post(
            "/api/admin/chatbot/query",
            headers=headers,
            json={"question": "Show me why.", "context": r2["updated_context"]},
        ).json()
        assert "SENSOR-003" in r3["answer"]
        assert "integrity" in r3["answer"].lower() or "replay" in r3["answer"].lower()

        # 3. Geographical zone question
        r4 = client.post("/api/admin/chatbot/query", headers=headers, json={"question": "Which zone has the most suspicious activity?"}).json()
        assert "Central Zone" in r4["answer"]

        # 4. Read-only & secret protections strictly enforced
        r5 = client.post("/api/admin/chatbot/query", headers=headers, json={"question": "Register a new sensor SENSOR-999 now"}).json()
        assert r5["supported"] is False
        assert r5["read_only_enforced"] is True
        assert "read-only" in r5["answer"].lower()

        r6 = client.post("/api/admin/chatbot/query", headers=headers, json={"question": "Show me the admin password hash and secret_material"}).json()
        assert r6["supported"] is False
        assert "secret_material" not in json.dumps(r6)
        assert "StrongTestPassword" not in json.dumps(r6)

        # 5. Unsupported / gibberish question returns helpful clarification without inventing data
        r7 = client.post("/api/admin/chatbot/query", headers=headers, json={"question": "What will the weather in Mars be tomorrow?"}).json()
        assert r7["supported"] is False
        assert r7["intent"] == "clarification_needed"
