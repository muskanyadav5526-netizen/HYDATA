from __future__ import annotations

import csv
import io
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.config import DEFAULT_RISK_THRESHOLDS
from app.database import get_devices_public, utc_now_iso


# Clearly labelled simulated demo coordinates strictly for hackathon demonstration
DEMO_ZONE_COORDINATE_PRESETS: List[Dict[str, Any]] = [
    {
        "zone": "Central Zone",
        "latitude": 28.6139,
        "longitude": 77.2090,
        "location_note": "Simulated Demo Site A — Central Municipal Reservoir (Demo Only)",
    },
    {
        "zone": "North Reservoir Zone",
        "latitude": 28.6692,
        "longitude": 77.2245,
        "location_note": "Simulated Demo Site B — North Intake Clarifier (Demo Only)",
    },
    {
        "zone": "East Distribution Zone",
        "latitude": 28.6289,
        "longitude": 77.2912,
        "location_note": "Simulated Demo Site C — East Booster Station (Demo Only)",
    },
    {
        "zone": "South Pumping Zone",
        "latitude": 28.5494,
        "longitude": 77.2001,
        "location_note": "Simulated Demo Site D — South Treatment Conduit (Demo Only)",
    },
    {
        "zone": "West Canal Zone",
        "latitude": 28.6369,
        "longitude": 77.1210,
        "location_note": "Simulated Demo Site E — West Storage Tank (Demo Only)",
    },
]


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _window_cutoff(window: str) -> Optional[datetime]:
    now = datetime.now(timezone.utc)
    if window == "1h":
        return now - timedelta(hours=1)
    if window == "24h":
        return now - timedelta(hours=24)
    if window == "7d":
        return now - timedelta(days=7)
    return None


def _load_logs_in_window(conn: sqlite3.Connection, window: str = "all") -> List[Dict[str, Any]]:
    cutoff = _window_cutoff(window)
    rows = conn.execute(
        """
        SELECT id, message_id, device_id, sequence_number, scenario_type, security_mode,
               original_reading_sim, recovered_reading,
               auth_status, encryption_status, integrity_status, replay_status,
               overall_decision, failed_checks_json, rejection_reason,
               transport_delivered, event_source, attack_rule_id, attack_event_type,
               event_summary, sensor_generated_json, created_at
        FROM message_logs
        ORDER BY id DESC
        """
    ).fetchall()

    items: List[Dict[str, Any]] = []
    for row in rows:
        d = dict(row)
        dt = _parse_iso(d.get("created_at"))
        if cutoff is not None and dt is not None and dt < cutoff:
            continue
        d["failed_checks"] = json.loads(d.pop("failed_checks_json") or "[]")
        raw_sensor = d.pop("sensor_generated_json", None)
        d["sensor_generated_packet"] = json.loads(raw_sensor) if raw_sensor else None
        d["transport_delivered"] = bool(d["transport_delivered"])
        items.append(d)
    return items


def _marker_color_for_risk(risk_level: str) -> str:
    if risk_level == "HEALTHY":
        return "green"
    if risk_level == "ATTENTION":
        return "yellow"
    if risk_level == "HIGH_RISK":
        return "red"
    return "grey"


def _evaluate_sensor_risk(
    *,
    device: Dict[str, Any],
    stats: Dict[str, Any],
    thresholds: Dict[str, Any],
) -> Tuple[str, Optional[int], str, List[str]]:
    """
    Transparent, rule-based risk classification separating sensor operational state from security risk.
    """
    direct_total = stats["total_messages"]
    targeted = stats["impersonation_attempts"]
    sample_count = direct_total + targeted
    min_samples = int(thresholds["min_messages_for_scoring"])

    if sample_count < min_samples:
        return (
            "INSUFFICIENT_DATA",
            None,
            (
                f"Insufficient historical data ({sample_count} recorded packet(s); "
                f"minimum {min_samples} required before classifying risk)."
            ),
            [],
        )

    rej_rate = (stats["rejected_readings"] / direct_total) if direct_total > 0 else 0.0
    score = 0
    factors: List[str] = []

    # 1. Rejection rate factor (contextualized alongside sample volume)
    if rej_rate >= float(thresholds["high_rejection_rate"]) and stats["rejected_readings"] >= 3:
        score += 38
        factors.append(
            f"High direct rejection rate ({rej_rate * 100:.1f}%, {stats['rejected_readings']}/{direct_total})"
        )
    elif rej_rate >= float(thresholds["elevated_rejection_rate"]) and stats["rejected_readings"] >= 2:
        score += 22
        factors.append(
            f"Elevated rejection rate ({rej_rate * 100:.1f}%, {stats['rejected_readings']}/{direct_total})"
        )
    elif stats["rejected_readings"] == 1:
        score += 8
        factors.append("1 isolated rejected packet observed")

    # 2. Category-specific integrity / authentication / replay weightings
    if stats["integrity_failures"] >= 2:
        score += 24
        factors.append(f"repeated integrity tampering ({stats['integrity_failures']} events)")
    elif stats["integrity_failures"] == 1:
        score += 10
        factors.append("1 integrity failure detected")

    if stats["direct_auth_failures"] >= 2:
        score += 24
        factors.append(f"repeated direct authentication failures ({stats['direct_auth_failures']})")
    elif targeted >= 2:
        # Targeted rogue impersonations against a registered ID indicate supervision need, not automatic device compromise
        score += 14
        factors.append(f"{targeted} external rogue impersonation attempt(s) targeting this ID")
    elif targeted == 1 or stats["direct_auth_failures"] == 1:
        score += 6
        factors.append("isolated authentication anomaly blocked")

    if stats["replay_attempts"] >= 2:
        score += 16
        factors.append(f"repeated replay attempts ({stats['replay_attempts']})")
    elif stats["replay_attempts"] == 1:
        score += 8
        factors.append("1 blocked replay packet")

    # 3. Message frequency check against configured expected rate
    expected_rate = float(thresholds["expected_msg_rate_per_hour"])
    if stats["recent_1h_messages"] > expected_rate:
        score += 12
        factors.append(
            f"unusual communication burst ({stats['recent_1h_messages']} msgs/hr > expected {int(expected_rate)})"
        )

    # 4. Recent suspicious pressure within the last hour
    if stats["recent_1h_suspicious"] >= 3:
        score += 10
        factors.append(f"{stats['recent_1h_suspicious']} recent suspicious events in last hour")

    if device["status"] == "REVOKED":
        score += 20
        factors.append("credential operationally REVOKED")

    bounded_score = min(100, max(0, score))

    # Determine final category cleanly
    if (
        bounded_score >= int(thresholds["high_risk_score_min"])
        or (rej_rate >= 0.60 and stats["suspicious_events"] >= 5)
    ):
        level = "HIGH_RISK"
    elif (
        bounded_score >= int(thresholds["attention_score_min"])
        or stats["integrity_failures"] >= 1
        or stats["replay_attempts"] >= 2
        or stats["direct_auth_failures"] >= 1
    ):
        level = "ATTENTION"
    else:
        level = "HEALTHY"

    if not factors:
        reason = (
            f"Normal communication behaviour: {stats['accepted_readings']}/{direct_total} packets accepted "
            f"with minimal anomalies."
        )
    else:
        reason = f"Indicators: {', '.join(factors)}."

    return level, bounded_score, reason, factors


def compute_sensor_intelligence(
    conn: sqlite3.Connection,
    *,
    window: str = "all",
    thresholds: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build per-sensor intelligence metrics + risk classifications directly from SQLite logs."""
    cfg = dict(DEFAULT_RISK_THRESHOLDS)
    if thresholds:
        cfg.update(thresholds)

    devices = get_devices_public(conn)
    registered_ids = {d["device_id"] for d in devices}
    logs = _load_logs_in_window(conn, window=window)
    one_hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)

    per_sensor: Dict[str, Dict[str, Any]] = {}
    for d in devices:
        per_sensor[d["device_id"]] = {
            "total_messages": 0,
            "accepted_readings": 0,
            "rejected_readings": 0,
            "suspicious_events": 0,
            "direct_auth_failures": 0,
            "impersonation_attempts": 0,
            "encryption_failures": 0,
            "integrity_failures": 0,
            "replay_attempts": 0,
            "connection_drops": 0,
            "sniffer_prevented": 0,
            "recent_1h_messages": 0,
            "recent_1h_suspicious": 0,
            "last_communication_at": d.get("last_seen_at"),
            "last_accepted_at": None,
            "latest_accepted_value": None,
            "latest_event": None,
        }

    unregistered_logs: List[Dict[str, Any]] = []

    for log in logs:
        dev_id = log["device_id"]
        dt = _parse_iso(log["created_at"])
        is_recent_1h = dt is not None and dt >= one_hour_ago
        is_suspicious = (
            log["overall_decision"] == "REJECTED"
            or log.get("attack_rule_id") == "PROBE_B_SNIFFER_BLOCKED"
            or log.get("event_source") == "SIMULATED_ATTACK_ENGINE"
        )

        if dev_id in per_sensor:
            st = per_sensor[dev_id]
            st["total_messages"] += 1
            if log["overall_decision"] == "ACCEPTED":
                st["accepted_readings"] += 1
                if st["last_accepted_at"] is None:
                    st["last_accepted_at"] = log["created_at"]
                    st["latest_accepted_value"] = log.get("recovered_reading")
            else:
                st["rejected_readings"] += 1

            if is_suspicious:
                st["suspicious_events"] += 1
                if is_recent_1h:
                    st["recent_1h_suspicious"] += 1

            if is_recent_1h:
                st["recent_1h_messages"] += 1

            if not log["transport_delivered"]:
                st["connection_drops"] += 1
            if log["auth_status"] == "FAIL":
                st["direct_auth_failures"] += 1
            if log["encryption_status"] == "FAIL":
                st["encryption_failures"] += 1
            if log["integrity_status"] == "FAIL":
                st["integrity_failures"] += 1
            if log["replay_status"] == "FAIL":
                st["replay_attempts"] += 1
            if log.get("attack_rule_id") == "PROBE_B_SNIFFER_BLOCKED":
                st["sniffer_prevented"] += 1

            if st["last_communication_at"] is None or (log["created_at"] and log["created_at"] > st["last_communication_at"]):
                st["last_communication_at"] = log["created_at"]
            if st["latest_event"] is None:
                st["latest_event"] = {
                    "log_id": log["id"],
                    "message_id": log["message_id"],
                    "overall_decision": log["overall_decision"],
                    "scenario_type": log["scenario_type"],
                    "rejection_reason": log["rejection_reason"],
                    "created_at": log["created_at"],
                }
        else:
            unregistered_logs.append(log)
            # Attribute targeted rogue impersonation alerts if sensor_generated_packet names a registered ID
            target_pkt = log.get("sensor_generated_packet") or {}
            target_id = target_pkt.get("device_id")
            if target_id and target_id in registered_ids and target_id != dev_id:
                st = per_sensor[target_id]
                st["impersonation_attempts"] += 1
                st["suspicious_events"] += 1
                if is_recent_1h:
                    st["recent_1h_suspicious"] += 1

    enriched_sensors: List[Dict[str, Any]] = []
    for d in devices:
        st = per_sensor[d["device_id"]]
        risk_level, risk_score, risk_reason, risk_factors = _evaluate_sensor_risk(
            device=d,
            stats=st,
            thresholds=cfg,
        )
        rej_rate = (
            round((st["rejected_readings"] / st["total_messages"]) * 100.0, 1)
            if st["total_messages"] > 0
            else None
        )
        location_configured = (
            d.get("latitude") is not None
            and d.get("longitude") is not None
            and bool(d.get("zone"))
        )
        total_auth_failures = st["direct_auth_failures"] + st["impersonation_attempts"]

        enriched_sensors.append(
            {
                "device_id": d["device_id"],
                "device_name": d["device_name"],
                "sensor_type": d.get("sensor_type") or "water_level_pct",
                "tank_id": d["tank_id"],
                "cred_ref": d["cred_ref"],
                "operational_status": d["status"],
                "zone": d.get("zone"),
                "latitude": d.get("latitude"),
                "longitude": d.get("longitude"),
                "is_simulated_location": bool(d.get("is_simulated_location", True)),
                "location_note": d.get("location_note"),
                "location_configured": location_configured,
                "location_display": d["zone"] if location_configured else "Location not configured",
                "registered_at": d["registered_at"],
                "last_communication_at": st["last_communication_at"],
                "last_accepted_seq": d["last_accepted_seq"],
                "latest_accepted_value": st["latest_accepted_value"],
                "total_messages": st["total_messages"],
                "accepted_readings": st["accepted_readings"],
                "rejected_readings": st["rejected_readings"],
                "rejection_rate_pct": rej_rate,
                "suspicious_events": st["suspicious_events"],
                "auth_failures": total_auth_failures,
                "direct_auth_failures": st["direct_auth_failures"],
                "impersonation_attempts": st["impersonation_attempts"],
                "encryption_failures": st["encryption_failures"],
                "integrity_failures": st["integrity_failures"],
                "replay_attempts": st["replay_attempts"],
                "connection_drops": st["connection_drops"],
                "sniffer_prevented": st["sniffer_prevented"],
                "recent_1h_messages": st["recent_1h_messages"],
                "risk_level": risk_level,
                "risk_score": risk_score,
                "marker_color": _marker_color_for_risk(risk_level),
                "risk_reason": risk_reason,
                "risk_factors": risk_factors,
                "latest_event": st["latest_event"],
            }
        )

    return {
        "window": window,
        "thresholds": cfg,
        "sensors": enriched_sensors,
        "logs": logs,
        "unregistered_logs": unregistered_logs,
    }


def compute_admin_overview(conn: sqlite3.Connection, *, window: str = "all") -> Dict[str, Any]:
    """Compute deduplicated database-backed metrics for the Admin Overview page."""
    intel = compute_sensor_intelligence(conn, window=window)
    sensors = intel["sensors"]
    logs = intel["logs"]

    total_sensors = len(sensors)
    active_sensors = sum(1 for s in sensors if s["operational_status"] == "ONLINE")
    inactive_sensors = sum(1 for s in sensors if s["operational_status"] != "ONLINE")

    # Deduplicated event counts directly from distinct message_logs rows
    total_transmitted = len(logs)
    accepted_count = sum(1 for l in logs if l["overall_decision"] == "ACCEPTED")
    rejected_count = sum(1 for l in logs if l["overall_decision"] == "REJECTED")
    suspicious_count = sum(
        1
        for l in logs
        if (
            l["overall_decision"] == "REJECTED"
            or l.get("attack_rule_id") == "PROBE_B_SNIFFER_BLOCKED"
            or l.get("event_source") == "SIMULATED_ATTACK_ENGINE"
        )
    )

    healthy_count = sum(1 for s in sensors if s["risk_level"] == "HEALTHY")
    attention_count = sum(1 for s in sensors if s["risk_level"] == "ATTENTION")
    high_risk_count = sum(1 for s in sensors if s["risk_level"] == "HIGH_RISK")
    insufficient_count = sum(1 for s in sensors if s["risk_level"] == "INSUFFICIENT_DATA")
    requiring_attention = attention_count + high_risk_count

    recent_activity = [
        {
            "log_id": l["id"],
            "message_id": l["message_id"],
            "device_id": l["device_id"],
            "sequence_number": l["sequence_number"],
            "scenario_type": l["scenario_type"],
            "overall_decision": l["overall_decision"],
            "failed_checks": l["failed_checks"],
            "original_reading_sim": l["original_reading_sim"],
            "recovered_reading": l["recovered_reading"],
            "rejection_reason": l["rejection_reason"],
            "attack_event_type": l.get("attack_event_type"),
            "created_at": l["created_at"],
        }
        for l in logs[:12]
    ]

    return {
        "window": window,
        "generated_at": utc_now_iso(),
        "metrics": {
            "total_registered_sensors": total_sensors,
            "active_sensors": active_sensors,
            "inactive_sensors": inactive_sensors,
            "total_transmitted_messages": total_transmitted,
            "accepted_readings": accepted_count,
            "rejected_readings": rejected_count,
            "suspicious_security_events": suspicious_count,
            "unregistered_device_attempts": len(intel["unregistered_logs"]),
            "sensors_requiring_attention": requiring_attention,
            "risk_distribution": {
                "healthy": healthy_count,
                "attention": attention_count,
                "high_risk": high_risk_count,
                "insufficient_data": insufficient_count,
            },
        },
        "attention_sensors": [
            s for s in sensors if s["risk_level"] in ("HIGH_RISK", "ATTENTION")
        ],
        "recent_sensor_activity": recent_activity,
    }


def get_sensor_detail(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    window: str = "all",
    event_limit: int = 30,
) -> Optional[Dict[str, Any]]:
    intel = compute_sensor_intelligence(conn, window=window)
    sensor = next((s for s in intel["sensors"] if s["device_id"] == device_id), None)
    if sensor is None:
        return None

    related_events: List[Dict[str, Any]] = []
    for l in intel["logs"]:
        target_pkt = l.get("sensor_generated_packet") or {}
        is_direct = l["device_id"] == device_id
        is_targeted = target_pkt.get("device_id") == device_id and l["device_id"] != device_id
        if is_direct or is_targeted:
            related_events.append(
                {
                    "log_id": l["id"],
                    "message_id": l["message_id"],
                    "attribution": "DIRECT" if is_direct else f"IMPERSONATION ({l['device_id']})",
                    "device_id": l["device_id"],
                    "sequence_number": l["sequence_number"],
                    "scenario_type": l["scenario_type"],
                    "overall_decision": l["overall_decision"],
                    "auth_status": l["auth_status"],
                    "encryption_status": l["encryption_status"],
                    "integrity_status": l["integrity_status"],
                    "replay_status": l["replay_status"],
                    "failed_checks": l["failed_checks"],
                    "original_reading_sim": l["original_reading_sim"],
                    "recovered_reading": l["recovered_reading"],
                    "rejection_reason": l["rejection_reason"],
                    "attack_event_type": l.get("attack_event_type"),
                    "created_at": l["created_at"],
                }
            )
            if len(related_events) >= event_limit:
                break

    accepted_history = [
        {
            "id": r["id"],
            "message_id": r["message_id"],
            "sequence_number": r["sequence_number"],
            "water_level": r["water_level"],
            "recorded_at": r["recorded_at"],
        }
        for r in conn.execute(
            "SELECT * FROM accepted_readings WHERE device_id = ? ORDER BY id DESC LIMIT 20",
            (device_id,),
        ).fetchall()
    ]

    return {
        "sensor": sensor,
        "related_events": related_events,
        "accepted_history": list(reversed(accepted_history)),
        "thresholds": intel["thresholds"],
    }


def _compute_zone_risk_level(zone_sensors: List[Dict[str, Any]]) -> Tuple[str, str]:
    """Derive geographical zone risk from aggregate sensor behaviours (never condemning a whole zone on 1 packet)."""
    if not zone_sensors:
        return "INSUFFICIENT_DATA", "No sensors assigned to zone."

    scored = [s for s in zone_sensors if s["risk_level"] != "INSUFFICIENT_DATA"]
    if not scored:
        return "INSUFFICIENT_DATA", "Sensors in this zone lack sufficient telemetry for zone risk scoring."

    n = len(scored)
    high_n = sum(1 for s in scored if s["risk_level"] == "HIGH_RISK")
    att_n = sum(1 for s in scored if s["risk_level"] == "ATTENTION")
    total_suspicious = sum(s["suspicious_events"] for s in zone_sensors)

    # Whole-zone HIGH_RISK requires multiple high-risk sensors OR majority flagged OR very high multi-sensor rate
    if high_n >= 2 or (high_n == 1 and att_n >= 1) or (n == 1 and high_n == 1 and total_suspicious >= 15):
        return (
            "HIGH_RISK",
            f"Geographical hotspot: {high_n} high-risk and {att_n} attention sensors with {total_suspicious} suspicious events.",
        )
    if high_n >= 1 or att_n >= 1:
        return (
            "ATTENTION",
            f"Supervision recommended: {high_n + att_n}/{len(zone_sensors)} configured sensors flagged.",
        )
    return (
        "HEALTHY",
        f"All {len(scored)} evaluated sensor(s) in zone operating within healthy thresholds.",
    )


def compute_geographical_zones(conn: sqlite3.Connection, *, window: str = "all") -> Dict[str, Any]:
    intel = compute_sensor_intelligence(conn, window=window)
    sensors = intel["sensors"]

    configured = [s for s in sensors if s["location_configured"]]
    unconfigured = [s for s in sensors if not s["location_configured"]]

    by_zone: Dict[str, List[Dict[str, Any]]] = {}
    for s in configured:
        by_zone.setdefault(s["zone"], []).append(s)

    zones: List[Dict[str, Any]] = []
    for zone_name, z_sensors in sorted(by_zone.items()):
        total_acc = sum(s["accepted_readings"] for s in z_sensors)
        total_rej = sum(s["rejected_readings"] for s in z_sensors)
        total_msg = sum(s["total_messages"] for s in z_sensors)
        total_susp = sum(s["suspicious_events"] for s in z_sensors)

        categories: Dict[str, int] = {
            "Authentication / Impersonation": sum(s["auth_failures"] for s in z_sensors),
            "Encryption / Confidentiality": sum(s["encryption_failures"] + s["sniffer_prevented"] for s in z_sensors),
            "Integrity Tampering": sum(s["integrity_failures"] for s in z_sensors),
            "Replay Attacks": sum(s["replay_attempts"] for s in z_sensors),
            "Link Interruptions": sum(s["connection_drops"] for s in z_sensors),
        }
        main_categories = [
            {"category": k, "count": v}
            for k, v in sorted(categories.items(), key=lambda kv: kv[1], reverse=True)
            if v > 0
        ]

        healthy_n = sum(1 for s in z_sensors if s["risk_level"] == "HEALTHY")
        att_n = sum(1 for s in z_sensors if s["risk_level"] == "ATTENTION")
        high_n = sum(1 for s in z_sensors if s["risk_level"] == "HIGH_RISK")
        insuff_n = sum(1 for s in z_sensors if s["risk_level"] == "INSUFFICIENT_DATA")

        z_risk, z_reason = _compute_zone_risk_level(z_sensors)
        centroid_lat = round(sum(float(s["latitude"]) for s in z_sensors) / len(z_sensors), 6)
        centroid_lng = round(sum(float(s["longitude"]) for s in z_sensors) / len(z_sensors), 6)
        is_hotspot = high_n >= 2 or (z_risk == "HIGH_RISK" and total_susp >= 10)

        zones.append(
            {
                "zone_name": zone_name,
                "sensor_count": len(z_sensors),
                "healthy_count": healthy_n,
                "attention_count": att_n,
                "high_risk_count": high_n,
                "insufficient_data_count": insuff_n,
                "total_messages": total_msg,
                "total_accepted": total_acc,
                "total_rejected": total_rej,
                "suspicious_events": total_susp,
                "main_event_categories": main_categories,
                "zone_risk_level": z_risk,
                "zone_risk_reason": z_reason,
                "is_hotspot": is_hotspot,
                "centroid_lat": centroid_lat,
                "centroid_lng": centroid_lng,
                "sensor_ids": [s["device_id"] for s in z_sensors],
            }
        )

    return {
        "window": window,
        "generated_at": utc_now_iso(),
        "demo_coordinate_disclaimer": (
            "Locations marked as Simulated Demo Coordinates represent demonstration zone placements "
            "and do not depict actual municipal GPS hardware installations."
        ),
        "sensors": sensors,
        "configured_sensors": configured,
        "unconfigured_sensors": unconfigured,
        "zones": zones,
    }


def assign_simulated_demo_locations(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Assign clearly labelled simulated demo coordinates to sensors missing locations."""
    devices = get_devices_public(conn)
    updated_ids: List[str] = []
    for idx, d in enumerate(devices):
        if d.get("latitude") is not None and d.get("longitude") is not None and d.get("zone"):
            continue
        preset = DEMO_ZONE_COORDINATE_PRESETS[idx % len(DEMO_ZONE_COORDINATE_PRESETS)]
        jitter = (idx // len(DEMO_ZONE_COORDINATE_PRESETS)) * 0.008
        conn.execute(
            """
            UPDATE devices
            SET zone = ?, latitude = ?, longitude = ?, is_simulated_location = 1, location_note = ?
            WHERE device_id = ?
            """,
            (
                preset["zone"],
                round(preset["latitude"] + jitter, 5),
                round(preset["longitude"] - jitter, 5),
                preset["location_note"],
                d["device_id"],
            ),
        )
        updated_ids.append(d["device_id"])

    geo = compute_geographical_zones(conn, window="all")
    geo["assigned_device_ids"] = updated_ids
    return geo


def export_zone_report_csv(conn: sqlite3.Connection, *, window: str = "all") -> str:
    """Export real database-backed Zone-Level + Sensor-Level security CSV report."""
    geo = compute_geographical_zones(conn, window=window)
    buf = io.StringIO()
    writer = csv.writer(buf)

    writer.writerow(["HYDATA Geographical Risk & Zone Supervision Report"])
    writer.writerow(["Monitoring Window", window, "Generated At (UTC)", geo["generated_at"]])
    writer.writerow(["Note", geo["demo_coordinate_disclaimer"]])
    writer.writerow([])

    writer.writerow(["SECTION 1: ZONE-LEVEL SUMMARY"])
    writer.writerow([
        "Zone Name",
        "Zone Risk Level",
        "Hotspot Status",
        "Registered Sensors",
        "Healthy",
        "Attention",
        "High Risk",
        "Insufficient Data",
        "Total Accepted Readings",
        "Total Rejected Readings",
        "Suspicious Events",
        "Main Security Event Categories",
    ])
    if not geo["zones"]:
        writer.writerow(["No zones configured", "INSUFFICIENT_DATA", "No", 0, 0, 0, 0, 0, 0, 0, 0, "None"])
    else:
        for z in geo["zones"]:
            cats = "; ".join(f"{c['category']} ({c['count']})" for c in z["main_event_categories"]) or "None"
            writer.writerow([
                z["zone_name"],
                z["zone_risk_level"],
                "HOTSPOT" if z["is_hotspot"] else "Normal",
                z["sensor_count"],
                z["healthy_count"],
                z["attention_count"],
                z["high_risk_count"],
                z["insufficient_data_count"],
                z["total_accepted"],
                z["total_rejected"],
                z["suspicious_events"],
                cats,
            ])

    writer.writerow([])
    writer.writerow(["SECTION 2: SENSOR-LEVEL DETAILS"])
    writer.writerow([
        "Sensor ID",
        "Sensor Name",
        "Zone / Location",
        "Simulated Coordinates",
        "Operational Status",
        "Risk Classification",
        "Risk Score",
        "Total Messages",
        "Accepted Readings",
        "Rejected Readings",
        "Rejection Rate %",
        "Suspicious Events",
        "Auth Failures / Impersonations",
        "Integrity Failures",
        "Replay Attempts",
        "Last Communication (UTC)",
        "Risk Explanation",
    ])
    for s in geo["sensors"]:
        coords = (
            f"{s['latitude']}, {s['longitude']} ({'Simulated Demo' if s['is_simulated_location'] else 'Configured'})"
            if s["location_configured"]
            else "Location not configured"
        )
        writer.writerow([
            s["device_id"],
            s["device_name"],
            s["location_display"],
            coords,
            s["operational_status"],
            s["risk_level"],
            s["risk_score"] if s["risk_score"] is not None else "Insufficient Data",
            s["total_messages"],
            s["accepted_readings"],
            s["rejected_readings"],
            s["rejection_rate_pct"] if s["rejection_rate_pct"] is not None else "N/A",
            s["suspicious_events"],
            s["auth_failures"],
            s["integrity_failures"],
            s["replay_attempts"],
            s["last_communication_at"] or "Never",
            s["risk_reason"],
        ])

    return buf.getvalue()
