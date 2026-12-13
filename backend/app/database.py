from __future__ import annotations

import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional

from app.config import (
    DEFAULT_DEVICES,
    DEFAULT_HIGH_THRESHOLD,
    DEFAULT_LOW_THRESHOLD,
    DEFAULT_SAFE_MODE_POLICY,
    DEFAULT_SECURITY_MODE,
    DEFAULT_STALE_TIMEOUT_SECONDS,
    get_db_path,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sanitize_device(row: sqlite3.Row) -> Dict[str, Any]:
    """Return device metadata without ever exposing `secret_material`."""
    keys = row.keys()
    return {
        "device_id": row["device_id"],
        "device_name": row["device_name"],
        "tank_id": row["tank_id"],
        "cred_ref": row["cred_ref"],
        "status": row["status"],
        "last_accepted_seq": row["last_accepted_seq"],
        "last_seen_at": row["last_seen_at"],
        "registered_at": row["registered_at"],
        "total_messages": row["total_messages"],
        "accepted_messages": row["accepted_messages"],
        "rejected_messages": row["rejected_messages"],
        "sensor_type": row["sensor_type"] if "sensor_type" in keys else "water_level_pct",
        "zone": row["zone"] if "zone" in keys else None,
        "latitude": row["latitude"] if "latitude" in keys else None,
        "longitude": row["longitude"] if "longitude" in keys else None,
        "is_simulated_location": bool(row["is_simulated_location"]) if "is_simulated_location" in keys else True,
        "location_note": row["location_note"] if "location_note" in keys else None,
        "secret_status": "PROVISIONED_SERVER_SIDE",
    }


@contextmanager
def get_conn(db_path: Optional[str] = None) -> Iterator[sqlite3.Connection]:
    path = db_path or get_db_path()
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def create_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            device_name TEXT NOT NULL,
            tank_id TEXT NOT NULL,
            cred_ref TEXT NOT NULL,
            secret_material TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ONLINE',
            last_accepted_seq INTEGER NOT NULL DEFAULT 0,
            last_seen_at TEXT,
            registered_at TEXT NOT NULL,
            total_messages INTEGER NOT NULL DEFAULT 0,
            accepted_messages INTEGER NOT NULL DEFAULT 0,
            rejected_messages INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS message_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            sequence_number INTEGER NOT NULL,
            scenario_type TEXT NOT NULL,
            security_mode TEXT NOT NULL,
            reading_type TEXT NOT NULL,
            original_reading_sim REAL,
            recovered_reading REAL,
            protected_payload_preview TEXT NOT NULL,
            raw_packet_json TEXT NOT NULL,
            auth_status TEXT NOT NULL,
            auth_detail TEXT NOT NULL,
            encryption_status TEXT NOT NULL,
            encryption_detail TEXT NOT NULL,
            integrity_status TEXT NOT NULL,
            integrity_detail TEXT NOT NULL,
            replay_status TEXT NOT NULL,
            replay_detail TEXT NOT NULL,
            overall_decision TEXT NOT NULL,
            failed_checks_json TEXT NOT NULL,
            rejection_reason TEXT,
            transport_delivered INTEGER NOT NULL DEFAULT 1,
            event_source TEXT NOT NULL DEFAULT 'SIMULATED_NORMAL_SENSOR',
            attack_rule_id TEXT,
            attack_event_type TEXT,
            event_summary TEXT,
            sensor_generated_json TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS accepted_readings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            sequence_number INTEGER NOT NULL,
            water_level REAL NOT NULL,
            recorded_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS motor_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            motor_state TEXT NOT NULL,
            water_level REAL,
            trigger_message_id TEXT,
            reason TEXT NOT NULL,
            changed_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS system_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            current_water_level REAL,
            motor_state TEXT NOT NULL DEFAULT 'OFF',
            last_controller_reason TEXT NOT NULL,
            low_threshold REAL NOT NULL,
            high_threshold REAL NOT NULL,
            security_mode TEXT NOT NULL,
            security_incident_active INTEGER NOT NULL DEFAULT 0,
            security_incident_reason TEXT,
            controller_blocked_active INTEGER NOT NULL DEFAULT 0,
            controller_blocked_reason TEXT,
            gateway_online INTEGER NOT NULL DEFAULT 1,
            verification_service_healthy INTEGER NOT NULL DEFAULT 1,
            controller_online INTEGER NOT NULL DEFAULT 1,
            stale_timeout_seconds REAL NOT NULL DEFAULT 120.0,
            safe_mode_policy TEXT NOT NULL DEFAULT 'FORCE_OFF',
            safe_mode_active INTEGER NOT NULL DEFAULT 0,
            channel_tx_counter INTEGER NOT NULL DEFAULT 0,
            channel_profile TEXT NOT NULL DEFAULT 'AUTO_EVENT_ENGINE',
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS seen_message_ids (
            device_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            seen_at TEXT NOT NULL,
            PRIMARY KEY (device_id, message_id)
        );

        CREATE TABLE IF NOT EXISTS gateway_keys (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            channel_enc_key TEXT NOT NULL,
            channel_int_key TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS interception_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            original_reading REAL NOT NULL,
            attempted_tamper_reading REAL NOT NULL,
            original_log_id INTEGER,
            original_decision TEXT NOT NULL,
            original_packet_json TEXT,
            original_verification_json TEXT,
            controller_decision_json TEXT,
            probes_json TEXT NOT NULL,
            summary_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS simulation_sessions (
            session_id TEXT PRIMARY KEY,
            preset TEXT NOT NULL,
            custom_attack_type TEXT,
            device_id TEXT NOT NULL,
            original_reading REAL NOT NULL,
            attempted_tamper_reading REAL NOT NULL,
            original_packet_json TEXT,
            step_plan_json TEXT NOT NULL,
            step_artifacts_json TEXT NOT NULL,
            results_json TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'RUNNING',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS admin_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL DEFAULT 'SUPER_ADMIN',
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_login_at TEXT
        );

        CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        """
    )
    # Safely migrate existing system_state tables created before dynamic status fields
    existing_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(system_state)").fetchall()
    }
    migrations = [
        ("security_incident_active", "INTEGER NOT NULL DEFAULT 0"),
        ("security_incident_reason", "TEXT"),
        ("controller_blocked_active", "INTEGER NOT NULL DEFAULT 0"),
        ("controller_blocked_reason", "TEXT"),
        ("gateway_online", "INTEGER NOT NULL DEFAULT 1"),
        ("verification_service_healthy", "INTEGER NOT NULL DEFAULT 1"),
        ("controller_online", "INTEGER NOT NULL DEFAULT 1"),
        ("stale_timeout_seconds", f"REAL NOT NULL DEFAULT {DEFAULT_STALE_TIMEOUT_SECONDS}"),
        ("safe_mode_policy", f"TEXT NOT NULL DEFAULT '{DEFAULT_SAFE_MODE_POLICY}'"),
        ("safe_mode_active", "INTEGER NOT NULL DEFAULT 0"),
        ("channel_tx_counter", "INTEGER NOT NULL DEFAULT 0"),
        ("channel_profile", "TEXT NOT NULL DEFAULT 'AUTO_EVENT_ENGINE'"),
    ]
    for col_name, col_def in migrations:
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE system_state ADD COLUMN {col_name} {col_def}")

    existing_log_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(message_logs)").fetchall()
    }
    log_migrations = [
        ("event_source", "TEXT NOT NULL DEFAULT 'SIMULATED_NORMAL_SENSOR'"),
        ("attack_rule_id", "TEXT"),
        ("attack_event_type", "TEXT"),
        ("event_summary", "TEXT"),
        ("sensor_generated_json", "TEXT"),
    ]
    for col_name, col_def in log_migrations:
        if col_name not in existing_log_cols:
            conn.execute(f"ALTER TABLE message_logs ADD COLUMN {col_name} {col_def}")

    existing_device_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(devices)").fetchall()
    }
    device_migrations = [
        ("sensor_type", "TEXT NOT NULL DEFAULT 'water_level_pct'"),
        ("zone", "TEXT"),
        ("latitude", "REAL"),
        ("longitude", "REAL"),
        ("is_simulated_location", "INTEGER NOT NULL DEFAULT 1"),
        ("location_note", "TEXT"),
    ]
    for col_name, col_def in device_migrations:
        if col_name not in existing_device_cols:
            conn.execute(f"ALTER TABLE devices ADD COLUMN {col_name} {col_def}")


def ensure_default_state_and_devices(conn: sqlite3.Connection) -> None:
    now = utc_now_iso()
    existing_state = conn.execute("SELECT id FROM system_state WHERE id = 1").fetchone()
    if existing_state is None:
        conn.execute(
            """
            INSERT INTO system_state (
                id, current_water_level, motor_state, last_controller_reason,
                low_threshold, high_threshold, security_mode, updated_at
            ) VALUES (1, NULL, 'OFF', 'System initialized; awaiting verified sensor reading.', ?, ?, ?, ?)
            """,
            (DEFAULT_LOW_THRESHOLD, DEFAULT_HIGH_THRESHOLD, DEFAULT_SECURITY_MODE, now),
        )

    existing_keys = conn.execute("SELECT id FROM gateway_keys WHERE id = 1").fetchone()
    if existing_keys is None:
        conn.execute(
            """
            INSERT INTO gateway_keys (id, channel_enc_key, channel_int_key)
            VALUES (1, ?, ?)
            """,
            (secrets.token_hex(32), secrets.token_hex(32)),
        )

    for dev in DEFAULT_DEVICES:
        existing = conn.execute(
            "SELECT device_id FROM devices WHERE device_id = ?",
            (dev["device_id"],),
        ).fetchone()
        if existing is None:
            conn.execute(
                """
                INSERT INTO devices (
                    device_id, device_name, tank_id, cred_ref, secret_material,
                    status, last_accepted_seq, registered_at
                ) VALUES (?, ?, ?, ?, ?, 'ONLINE', 0, ?)
                """,
                (
                    dev["device_id"],
                    dev["device_name"],
                    dev["tank_id"],
                    dev["cred_ref"],
                    secrets.token_hex(32),
                    now,
                ),
            )


def get_system_state(conn: sqlite3.Connection) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM system_state WHERE id = 1").fetchone()
    return dict(row)


def get_gateway_keys(conn: sqlite3.Connection) -> Dict[str, str]:
    row = conn.execute("SELECT channel_enc_key, channel_int_key FROM gateway_keys WHERE id = 1").fetchone()
    if row is None:
        enc_key = secrets.token_hex(32)
        int_key = secrets.token_hex(32)
        conn.execute(
            "INSERT INTO gateway_keys (id, channel_enc_key, channel_int_key) VALUES (1, ?, ?)",
            (enc_key, int_key),
        )
        return {"channel_enc_key": enc_key, "channel_int_key": int_key}
    return {"channel_enc_key": row["channel_enc_key"], "channel_int_key": row["channel_int_key"]}


def update_system_config(
    conn: sqlite3.Connection,
    low_threshold: float,
    high_threshold: float,
    security_mode: str,
    stale_timeout_seconds: float = DEFAULT_STALE_TIMEOUT_SECONDS,
    safe_mode_policy: str = DEFAULT_SAFE_MODE_POLICY,
    channel_profile: str = "AUTO_EVENT_ENGINE",
) -> Dict[str, Any]:
    now = utc_now_iso()
    conn.execute(
        """
        UPDATE system_state
        SET low_threshold = ?, high_threshold = ?, security_mode = ?,
            stale_timeout_seconds = ?, safe_mode_policy = ?, channel_profile = ?, updated_at = ?
        WHERE id = 1
        """,
        (
            low_threshold,
            high_threshold,
            security_mode,
            stale_timeout_seconds,
            safe_mode_policy,
            channel_profile,
            now,
        ),
    )
    return get_system_state(conn)


def increment_channel_tx_counter(conn: sqlite3.Connection) -> int:
    conn.execute(
        "UPDATE system_state SET channel_tx_counter = channel_tx_counter + 1 WHERE id = 1"
    )
    row = conn.execute("SELECT channel_tx_counter FROM system_state WHERE id = 1").fetchone()
    return int(row["channel_tx_counter"])


def set_security_incident(conn: sqlite3.Connection, active: bool, reason: Optional[str]) -> None:
    conn.execute(
        """
        UPDATE system_state
        SET security_incident_active = ?, security_incident_reason = ?, updated_at = ?
        WHERE id = 1
        """,
        (1 if active else 0, reason, utc_now_iso()),
    )


def set_controller_blocked(conn: sqlite3.Connection, blocked: bool, reason: Optional[str]) -> None:
    conn.execute(
        """
        UPDATE system_state
        SET controller_blocked_active = ?, controller_blocked_reason = ?, updated_at = ?
        WHERE id = 1
        """,
        (1 if blocked else 0, reason, utc_now_iso()),
    )


def set_fault_controls(
    conn: sqlite3.Connection,
    *,
    gateway_online: Optional[bool] = None,
    verification_service_healthy: Optional[bool] = None,
    controller_online: Optional[bool] = None,
) -> Dict[str, Any]:
    state = get_system_state(conn)
    gw = state["gateway_online"] if gateway_online is None else (1 if gateway_online else 0)
    vs = (
        state["verification_service_healthy"]
        if verification_service_healthy is None
        else (1 if verification_service_healthy else 0)
    )
    ctrl = state["controller_online"] if controller_online is None else (1 if controller_online else 0)
    conn.execute(
        """
        UPDATE system_state
        SET gateway_online = ?, verification_service_healthy = ?, controller_online = ?, updated_at = ?
        WHERE id = 1
        """,
        (gw, vs, ctrl, utc_now_iso()),
    )
    return get_system_state(conn)


def get_latest_accepted_reading(conn: sqlite3.Connection) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT * FROM accepted_readings ORDER BY id DESC LIMIT 1").fetchone()
    return dict(row) if row is not None else None


def backdate_latest_accepted_reading(conn: sqlite3.Connection, age_seconds: float) -> Optional[str]:
    latest = get_latest_accepted_reading(conn)
    if latest is None:
        return None
    stale_iso = (datetime.now(timezone.utc) - timedelta(seconds=age_seconds)).isoformat()
    conn.execute(
        "UPDATE accepted_readings SET recorded_at = ? WHERE id = ?",
        (stale_iso, latest["id"]),
    )
    return stale_iso


def get_device_internal(conn: sqlite3.Connection, device_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
    return dict(row) if row is not None else None


def get_devices_public(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute("SELECT * FROM devices ORDER BY registered_at ASC, device_id ASC").fetchall()
    return [_sanitize_device(r) for r in rows]


def register_device(
    conn: sqlite3.Connection,
    device_id: str,
    device_name: str,
    tank_id: str,
) -> Dict[str, Any]:
    now = utc_now_iso()
    cred_ref = f"CRED-{device_id[:8].upper()}-{secrets.token_hex(2).upper()}"
    secret_material = secrets.token_hex(32)
    conn.execute(
        """
        INSERT INTO devices (
            device_id, device_name, tank_id, cred_ref, secret_material,
            status, last_accepted_seq, registered_at
        ) VALUES (?, ?, ?, ?, ?, 'ONLINE', 0, ?)
        """,
        (device_id, device_name, tank_id, cred_ref, secret_material, now),
    )
    row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
    return _sanitize_device(row)


def set_device_connection_status(
    conn: sqlite3.Connection,
    device_id: str,
    status: str,
) -> Optional[Dict[str, Any]]:
    conn.execute("UPDATE devices SET status = ? WHERE device_id = ?", (status, device_id))
    row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
    return _sanitize_device(row) if row is not None else None


def update_device_location(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    zone: Optional[str],
    latitude: Optional[float],
    longitude: Optional[float],
    is_simulated_location: bool = True,
    location_note: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
    if row is None:
        return None
    conn.execute(
        """
        UPDATE devices
        SET zone = ?, latitude = ?, longitude = ?, is_simulated_location = ?, location_note = ?
        WHERE device_id = ?
        """,
        (
            zone,
            latitude,
            longitude,
            1 if is_simulated_location else 0,
            location_note,
            device_id,
        ),
    )
    updated = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
    return _sanitize_device(updated) if updated is not None else None


def is_message_id_seen(conn: sqlite3.Connection, device_id: str, message_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM seen_message_ids WHERE device_id = ? AND message_id = ?",
        (device_id, message_id),
    ).fetchone()
    return row is not None


def mark_device_accepted(
    conn: sqlite3.Connection,
    device_id: str,
    message_id: str,
    sequence_number: int,
) -> None:
    now = utc_now_iso()
    conn.execute(
        "INSERT OR IGNORE INTO seen_message_ids (device_id, message_id, seen_at) VALUES (?, ?, ?)",
        (device_id, message_id, now),
    )
    conn.execute(
        """
        UPDATE devices
        SET last_accepted_seq = ?, last_seen_at = ?,
            total_messages = total_messages + 1,
            accepted_messages = accepted_messages + 1
        WHERE device_id = ?
        """,
        (sequence_number, now, device_id),
    )


def mark_device_rejected(conn: sqlite3.Connection, device_id: str) -> None:
    conn.execute(
        """
        UPDATE devices
        SET total_messages = total_messages + 1,
            rejected_messages = rejected_messages + 1
        WHERE device_id = ?
        """,
        (device_id,),
    )


def insert_message_log(
    conn: sqlite3.Connection,
    *,
    message_id: str,
    device_id: str,
    sequence_number: int,
    scenario_type: str,
    security_mode: str,
    reading_type: str,
    original_reading_sim: Optional[float],
    recovered_reading: Optional[float],
    protected_payload_preview: str,
    raw_packet_json: str,
    auth_status: str,
    auth_detail: str,
    encryption_status: str,
    encryption_detail: str,
    integrity_status: str,
    integrity_detail: str,
    replay_status: str,
    replay_detail: str,
    overall_decision: str,
    failed_checks: List[str],
    rejection_reason: Optional[str],
    transport_delivered: bool = True,
    event_source: str = "SIMULATED_NORMAL_SENSOR",
    attack_rule_id: Optional[str] = None,
    attack_event_type: Optional[str] = None,
    event_summary: Optional[str] = None,
    sensor_generated_json: Optional[str] = None,
) -> int:
    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO message_logs (
            message_id, device_id, sequence_number, scenario_type, security_mode,
            reading_type, original_reading_sim, recovered_reading,
            protected_payload_preview, raw_packet_json,
            auth_status, auth_detail,
            encryption_status, encryption_detail,
            integrity_status, integrity_detail,
            replay_status, replay_detail,
            overall_decision, failed_checks_json, rejection_reason,
            transport_delivered, event_source, attack_rule_id, attack_event_type,
            event_summary, sensor_generated_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            message_id,
            device_id,
            sequence_number,
            scenario_type,
            security_mode,
            reading_type,
            original_reading_sim,
            recovered_reading,
            protected_payload_preview,
            raw_packet_json,
            auth_status,
            auth_detail,
            encryption_status,
            encryption_detail,
            integrity_status,
            integrity_detail,
            replay_status,
            replay_detail,
            overall_decision,
            json.dumps(failed_checks),
            rejection_reason,
            1 if transport_delivered else 0,
            event_source,
            attack_rule_id,
            attack_event_type,
            event_summary,
            sensor_generated_json,
            now,
        ),
    )
    return int(cur.lastrowid)


def _deserialize_log(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    d["failed_checks"] = json.loads(d.pop("failed_checks_json"))
    d["raw_packet"] = json.loads(d.pop("raw_packet_json"))
    raw_sensor = d.pop("sensor_generated_json", None)
    d["sensor_generated_packet"] = json.loads(raw_sensor) if raw_sensor else None
    d["transport_delivered"] = bool(d["transport_delivered"])
    return d


def get_message_logs(
    conn: sqlite3.Connection,
    decision: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    if decision in ("ACCEPTED", "REJECTED"):
        rows = conn.execute(
            "SELECT * FROM message_logs WHERE overall_decision = ? ORDER BY id DESC LIMIT ?",
            (decision, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM message_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_deserialize_log(r) for r in rows]


def get_message_log_by_id(conn: sqlite3.Connection, log_id: int) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT * FROM message_logs WHERE id = ?", (log_id,)).fetchone()
    return _deserialize_log(row) if row is not None else None


def get_latest_accepted_packet(
    conn: sqlite3.Connection,
    device_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if device_id:
        row = conn.execute(
            """
            SELECT * FROM message_logs
            WHERE overall_decision = 'ACCEPTED' AND device_id = ?
            ORDER BY id DESC LIMIT 1
            """,
            (device_id,),
        ).fetchone()
    else:
        row = conn.execute(
            """
            SELECT * FROM message_logs
            WHERE overall_decision = 'ACCEPTED'
            ORDER BY id DESC LIMIT 1
            """
        ).fetchone()
    return _deserialize_log(row) if row is not None else None


def record_accepted_reading(
    conn: sqlite3.Connection,
    message_id: str,
    device_id: str,
    sequence_number: int,
    water_level: float,
) -> None:
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO accepted_readings (message_id, device_id, sequence_number, water_level, recorded_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (message_id, device_id, sequence_number, water_level, now),
    )


def get_accepted_readings(conn: sqlite3.Connection, limit: int = 100) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT * FROM (
            SELECT * FROM accepted_readings ORDER BY id DESC LIMIT ?
        ) ORDER BY id ASC
        """,
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def record_motor_history(
    conn: sqlite3.Connection,
    motor_state: str,
    water_level: Optional[float],
    trigger_message_id: Optional[str],
    reason: str,
) -> None:
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO motor_history (motor_state, water_level, trigger_message_id, reason, changed_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (motor_state, water_level, trigger_message_id, reason, now),
    )


def get_motor_history(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM motor_history ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_message_stats(conn: sqlite3.Connection) -> Dict[str, Any]:
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_messages,
            SUM(CASE WHEN overall_decision = 'ACCEPTED' THEN 1 ELSE 0 END) AS accepted_messages,
            SUM(CASE WHEN overall_decision = 'REJECTED' THEN 1 ELSE 0 END) AS rejected_messages,
            SUM(CASE WHEN overall_decision = 'REJECTED' AND auth_status = 'FAIL' THEN 1 ELSE 0 END) AS auth_failures,
            SUM(CASE WHEN overall_decision = 'REJECTED' AND encryption_status = 'FAIL' THEN 1 ELSE 0 END) AS encryption_failures,
            SUM(CASE WHEN overall_decision = 'REJECTED' AND integrity_status = 'FAIL' THEN 1 ELSE 0 END) AS integrity_failures,
            SUM(CASE WHEN overall_decision = 'REJECTED' AND replay_status = 'FAIL' THEN 1 ELSE 0 END) AS replay_failures
        FROM message_logs
        """
    ).fetchone()
    return {k: (row[k] or 0) for k in row.keys()}


def clear_simulation_records(conn: sqlite3.Connection) -> None:
    now = utc_now_iso()
    conn.execute("DELETE FROM message_logs")
    conn.execute("DELETE FROM accepted_readings")
    conn.execute("DELETE FROM motor_history")
    conn.execute("DELETE FROM seen_message_ids")
    conn.execute("DELETE FROM interception_runs")
    conn.execute(
        """
        UPDATE devices
        SET status = 'ONLINE',
            last_accepted_seq = 0,
            last_seen_at = NULL,
            total_messages = 0,
            accepted_messages = 0,
            rejected_messages = 0
        """
    )
    conn.execute(
        """
        UPDATE system_state
        SET current_water_level = NULL,
            motor_state = 'OFF',
            low_threshold = ?,
            high_threshold = ?,
            stale_timeout_seconds = ?,
            safe_mode_policy = ?,
            security_incident_active = 0,
            security_incident_reason = NULL,
            controller_blocked_active = 0,
            controller_blocked_reason = NULL,
            gateway_online = 1,
            verification_service_healthy = 1,
            controller_online = 1,
            safe_mode_active = 0,
            channel_tx_counter = 0,
            channel_profile = 'AUTO_EVENT_ENGINE',
            last_controller_reason = 'Simulation reset; awaiting verified sensor reading.',
            updated_at = ?
        WHERE id = 1
        """,
        (
            DEFAULT_LOW_THRESHOLD,
            DEFAULT_HIGH_THRESHOLD,
            DEFAULT_STALE_TIMEOUT_SECONDS,
            DEFAULT_SAFE_MODE_POLICY,
            now,
        ),
    )


def insert_interception_run(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    original_reading: float,
    attempted_tamper_reading: float,
    original_log_id: Optional[int],
    original_decision: str,
    original_packet: Optional[Dict[str, Any]],
    original_verification: Optional[Dict[str, Any]],
    controller_decision: Optional[Dict[str, Any]],
    probes: List[Dict[str, Any]],
    summary: Dict[str, Any],
    created_at: Optional[str] = None,
) -> int:
    ts = created_at or utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO interception_runs (
            device_id, original_reading, attempted_tamper_reading, original_log_id,
            original_decision, original_packet_json, original_verification_json,
            controller_decision_json, probes_json, summary_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            device_id,
            original_reading,
            attempted_tamper_reading,
            original_log_id,
            original_decision,
            json.dumps(original_packet) if original_packet is not None else None,
            json.dumps(original_verification) if original_verification is not None else None,
            json.dumps(controller_decision) if controller_decision is not None else None,
            json.dumps(probes),
            json.dumps(summary),
            ts,
        ),
    )
    return int(cur.lastrowid)


def _deserialize_interception_run(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    orig_pkt = d.pop("original_packet_json", None)
    orig_ver = d.pop("original_verification_json", None)
    ctrl_dec = d.pop("controller_decision_json", None)
    return {
        "run_id": d["id"],
        "device_id": d["device_id"],
        "original_reading": d["original_reading"],
        "attempted_tamper_reading": d["attempted_tamper_reading"],
        "original_log_id": d["original_log_id"],
        "original_decision": d["original_decision"],
        "original_packet": json.loads(orig_pkt) if orig_pkt else None,
        "original_verification": json.loads(orig_ver) if orig_ver else None,
        "controller_decision": json.loads(ctrl_dec) if ctrl_dec else None,
        "probes": json.loads(d["probes_json"]),
        "summary": json.loads(d["summary_json"]),
        "created_at": d["created_at"],
    }


def get_interception_runs(conn: sqlite3.Connection, limit: int = 30) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM interception_runs ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [_deserialize_interception_run(r) for r in rows]


def insert_simulation_session(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    preset: str,
    custom_attack_type: Optional[str],
    device_id: str,
    original_reading: float,
    attempted_tamper_reading: float,
    original_packet: Optional[Dict[str, Any]],
    step_plan: List[Dict[str, Any]],
    created_at: Optional[str] = None,
) -> None:
    ts = created_at or utc_now_iso()
    conn.execute(
        """
        INSERT INTO simulation_sessions (
            session_id, preset, custom_attack_type, device_id,
            original_reading, attempted_tamper_reading, original_packet_json,
            step_plan_json, step_artifacts_json, results_json, status,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', '[]', 'RUNNING', ?, ?)
        """,
        (
            session_id,
            preset,
            custom_attack_type,
            device_id,
            original_reading,
            attempted_tamper_reading,
            json.dumps(original_packet) if original_packet is not None else None,
            json.dumps(step_plan),
            ts,
            ts,
        ),
    )


def get_simulation_session(conn: sqlite3.Connection, session_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT * FROM simulation_sessions WHERE session_id = ?",
        (session_id,),
    ).fetchone()
    if row is None:
        return None
    d = dict(row)
    orig_pkt = d.pop("original_packet_json", None)
    return {
        "session_id": d["session_id"],
        "preset": d["preset"],
        "custom_attack_type": d["custom_attack_type"],
        "device_id": d["device_id"],
        "original_reading": d["original_reading"],
        "attempted_tamper_reading": d["attempted_tamper_reading"],
        "original_packet": json.loads(orig_pkt) if orig_pkt else None,
        "step_plan": json.loads(d["step_plan_json"]),
        "step_artifacts": json.loads(d["step_artifacts_json"]),
        "results": json.loads(d["results_json"]),
        "status": d["status"],
        "created_at": d["created_at"],
        "updated_at": d["updated_at"],
    }


def update_simulation_session(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    step_artifacts: Dict[str, Any],
    results: List[Dict[str, Any]],
    status: str,
) -> None:
    conn.execute(
        """
        UPDATE simulation_sessions
        SET step_artifacts_json = ?, results_json = ?, status = ?, updated_at = ?
        WHERE session_id = ?
        """,
        (
            json.dumps(step_artifacts),
            json.dumps(results),
            status,
            utc_now_iso(),
            session_id,
        ),
    )

