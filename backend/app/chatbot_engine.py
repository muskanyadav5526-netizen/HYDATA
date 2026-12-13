from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.admin_intelligence import (
    compute_admin_overview,
    compute_geographical_zones,
    compute_sensor_intelligence,
    get_sensor_detail,
)
from app.models import AdminChatbotResponse


READ_ONLY_MUTATION_PATTERNS = (
    r"\bregister\b",
    r"\badd sensor\b",
    r"\bcreate sensor\b",
    r"\bdelete\b",
    r"\bremove\b",
    r"\bchange location\b",
    r"\bupdate location\b",
    r"\bset location\b",
    r"\bmodify policy\b",
    r"\bchange policy\b",
    r"\bchange settings\b",
    r"\bupdate threshold\b",
    r"\bdisable device\b",
    r"\brevoke\b",
    r"\bdisconnect device\b",
    r"\bturn pump\b",
    r"\bstart simulation\b",
    r"\bstop simulation\b",
    r"\brun simulation\b",
    r"\breset system\b",
    r"\bclear database\b",
)


def _extract_sensor_ids(question: str, known_sensors: List[Dict[str, Any]]) -> List[str]:
    """Match registered or mentioned sensor IDs accurately against the database."""
    q_upper = question.upper()
    matched: List[str] = []

    # 1. Exact ID matches in query
    for s in known_sensors:
        sid = s["device_id"].upper()
        if sid in q_upper and s["device_id"] not in matched:
            matched.append(s["device_id"])

    # 2. Match explicit tokens like SENSOR-001, TANK-SENSOR-01, SENSOR-1, etc.
    tokens = re.findall(r"\b[A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)+\b", question)
    for tok in tokens:
        t_up = tok.upper()
        for s in known_sensors:
            sid = s["device_id"].upper()
            if (sid.endswith(t_up) or t_up in sid) and s["device_id"] not in matched:
                matched.append(s["device_id"])

    return matched


def _extract_zone_name(question: str, known_zones: List[Dict[str, Any]]) -> Optional[str]:
    q_low = question.lower()
    for z in known_zones:
        z_name = z["zone_name"]
        z_low = z_name.lower()
        short = z_low.replace(" zone", "").strip()
        if z_low in q_low or (len(short) >= 3 and re.search(rf"\b{re.escape(short)}\b", q_low)):
            return z_name
    return None


def _is_today_utc(iso_str: Optional[str]) -> bool:
    if not iso_str:
        return False
    try:
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        return dt.date() == now.date()
    except ValueError:
        return False


def answer_admin_question(
    conn: sqlite3.Connection,
    *,
    question: str,
    context: Optional[Dict[str, Any]] = None,
) -> AdminChatbotResponse:
    """
    Deterministic, database-backed, strictly read-only natural-language query engine
    for authenticated HYDATA administrators.
    """
    clean_q = question.strip()
    q_low = clean_q.lower()
    ctx = dict(context or {})

    # Security rule: never execute or pretend to execute mutations
    if any(re.search(pat, q_low) for pat in READ_ONLY_MUTATION_PATTERNS):
        return AdminChatbotResponse(
            answer=(
                "HYDATA Intelligence is strictly read-only in this version. It cannot register or delete sensors, "
                "alter locations, modify policies/settings, disable devices, or trigger simulations. "
                "Use the Simulation or Admin UI controls for authorized configuration actions."
            ),
            intent="read_only_refusal",
            supported=False,
            data_points={"read_only": True},
            references=[],
            updated_context=ctx,
            read_only_enforced=True,
        )

    # Privacy rule: refuse secret/credential extraction attempts
    if any(w in q_low for w in ("password", "secret_material", "private key", "raw token", "admin hash", "salt")):
        return AdminChatbotResponse(
            answer="Security policy prevents exposing passwords, hashes, device secrets, or session tokens.",
            intent="secret_protection_refusal",
            supported=False,
            data_points={},
            references=[],
            updated_context=ctx,
            read_only_enforced=True,
        )

    intel = compute_sensor_intelligence(conn, window="all")
    overview = compute_admin_overview(conn, window="all")
    geo = compute_geographical_zones(conn, window="all")
    sensors = intel["sensors"]
    logs = intel["logs"]
    zones = geo["zones"]

    mentioned_sensors = _extract_sensor_ids(clean_q, sensors)
    mentioned_zone = _extract_zone_name(clean_q, zones)

    # Detect explicit unknown sensor ID like SENSOR-999 or NONEXISTENT-01
    unknown_tokens = [
        tok for tok in re.findall(r"\b(?:[A-Z]+-)+[0-9]{1,4}\b", clean_q.upper())
        if not any(s["device_id"].upper() == tok or s["device_id"].upper().endswith(tok) for s in sensors)
    ]

    last_sensor_id = ctx.get("last_sensor_id")
    last_zone = ctx.get("last_zone")

    def resolve_follow_sensor() -> Optional[str]:
        if mentioned_sensors:
            return mentioned_sensors[0]
        if last_sensor_id and any(w in q_low for w in ("why", "it", "its", "this sensor", "that sensor", "show events", "location", "details", "rejection rate")):
            return last_sensor_id
        return None

    # 1. Compare two specific sensors
    if "compare" in q_low and len(mentioned_sensors) >= 2:
        s1 = next(s for s in sensors if s["device_id"] == mentioned_sensors[0])
        s2 = next(s for s in sensors if s["device_id"] == mentioned_sensors[1])
        r1 = f"{s1['rejection_rate_pct']}%" if s1["rejection_rate_pct"] is not None else "N/A"
        r2 = f"{s2['rejection_rate_pct']}%" if s2["rejection_rate_pct"] is not None else "N/A"
        ctx["last_sensor_id"] = s1["device_id"]
        return AdminChatbotResponse(
            answer=(
                f"Comparison between {s1['device_id']} and {s2['device_id']}:\n"
                f"• {s1['device_id']}: {s1['accepted_readings']} accepted, {s1['rejected_readings']} rejected "
                f"(rate {r1}, risk {s1['risk_level']}, status {s1['operational_status']}).\n"
                f"• {s2['device_id']}: {s2['accepted_readings']} accepted, {s2['rejected_readings']} rejected "
                f"(rate {r2}, risk {s2['risk_level']}, status {s2['operational_status']})."
            ),
            intent="compare_sensors",
            data_points={
                s1["device_id"]: {"accepted": s1["accepted_readings"], "rejected": s1["rejected_readings"], "risk": s1["risk_level"]},
                s2["device_id"]: {"accepted": s2["accepted_readings"], "rejected": s2["rejected_readings"], "risk": s2["risk_level"]},
            },
            references=[{"type": "sensor", "id": s1["device_id"]}, {"type": "sensor", "id": s2["device_id"]}],
            updated_context=ctx,
        )

    # If user named a specific nonexistent sensor ID explicitly
    if unknown_tokens and not mentioned_sensors:
        return AdminChatbotResponse(
            answer=f"No registered sensor matching '{unknown_tokens[0]}' was found in the database. Currently registered sensors: {', '.join(s['device_id'] for s in sensors) or 'None'}.",
            intent="sensor_not_found",
            supported=True,
            data_points={"unknown_token": unknown_tokens[0]},
            references=[],
            updated_context=ctx,
        )

    # 2. Registered sensors list
    if re.search(r"which sensors.*registered|list.*sensors|registered sensors|all sensors", q_low):
        if not sensors:
            return AdminChatbotResponse(
                answer="There are currently 0 registered sensors in the database.",
                intent="list_registered_sensors",
                data_points={"count": 0},
                updated_context=ctx,
            )
        lines = [
            f"• {s['device_id']} ({s['device_name']}) — Status: {s['operational_status']}, Risk: {s['risk_level']}, Zone: {s['location_display']}"
            for s in sensors
        ]
        return AdminChatbotResponse(
            answer=f"Currently {len(sensors)} registered sensor(s):\n" + "\n".join(lines),
            intent="list_registered_sensors",
            data_points={"count": len(sensors), "sensor_ids": [s["device_id"] for s in sensors]},
            references=[{"type": "sensor", "id": s["device_id"]} for s in sensors],
            updated_context=ctx,
        )

    # 3. High-risk or attention sensors
    if re.search(r"high[\s-]?risk|sensors.*attention|require.*attention|risky sensors|flagged sensors", q_low) and not ("zone" in q_low and "each" in q_low):
        want_att = "attention" in q_low
        matches = [
            s for s in sensors
            if (s["risk_level"] in ("HIGH_RISK", "ATTENTION") if want_att else s["risk_level"] == "HIGH_RISK")
        ]
        if not matches:
            return AdminChatbotResponse(
                answer="No sensors are currently classified in that risk tier based on recorded telemetry.",
                intent="filter_risk_sensors",
                data_points={"count": 0},
                updated_context=ctx,
            )
        ctx["last_sensor_id"] = matches[0]["device_id"]
        lines = [
            f"• {s['device_id']} — {s['risk_level']} (Score: {s['risk_score']}/100, Rejection rate: {s['rejection_rate_pct']}%) · {s['risk_reason']}"
            for s in matches
        ]
        return AdminChatbotResponse(
            answer=f"Found {len(matches)} matching sensor(s):\n" + "\n".join(lines),
            intent="filter_risk_sensors",
            data_points={"count": len(matches), "sensor_ids": [s["device_id"] for s in matches]},
            references=[{"type": "sensor", "id": s["device_id"]} for s in matches],
            updated_context=ctx,
        )

    # 4. Highest rejection rate / most auth failures
    if re.search(r"highest rejection|most rejected|worst rejection", q_low):
        with_msgs = [s for s in sensors if s["total_messages"] > 0]
        if not with_msgs:
            return AdminChatbotResponse(
                answer="No sensor has transmitted messages yet, so no rejection rate can be calculated.",
                intent="highest_rejection_rate",
                data_points={},
                updated_context=ctx,
            )
        top = max(with_msgs, key=lambda s: (s["rejection_rate_pct"] or 0.0, s["rejected_readings"]))
        ctx["last_sensor_id"] = top["device_id"]
        return AdminChatbotResponse(
            answer=(
                f"{top['device_id']} ({top['device_name']}) has the highest rejection rate at "
                f"{top['rejection_rate_pct']}% ({top['rejected_readings']} rejected out of {top['total_messages']} direct messages). "
                f"Risk classification: {top['risk_level']}. {top['risk_reason']}"
            ),
            intent="highest_rejection_rate",
            data_points={
                "device_id": top["device_id"],
                "rejection_rate_pct": top["rejection_rate_pct"],
                "rejected": top["rejected_readings"],
                "total": top["total_messages"],
            },
            references=[{"type": "sensor", "id": top["device_id"]}],
            updated_context=ctx,
        )

    if re.search(r"most auth|most authentication|authentication failures", q_low) and not mentioned_sensors:
        with_auth = [s for s in sensors if s["auth_failures"] > 0]
        if not with_auth:
            return AdminChatbotResponse(
                answer="No authentication failures or impersonations are recorded for any registered sensor.",
                intent="most_auth_failures",
                data_points={"count": 0},
                updated_context=ctx,
            )
        top = max(with_auth, key=lambda s: s["auth_failures"])
        ctx["last_sensor_id"] = top["device_id"]
        return AdminChatbotResponse(
            answer=(
                f"{top['device_id']} has the highest authentication-failure & impersonation pressure: "
                f"{top['auth_failures']} event(s) ({top['direct_auth_failures']} direct failures, "
                f"{top['impersonation_attempts']} rogue impersonation attempts targeting it)."
            ),
            intent="most_auth_failures",
            data_points={"device_id": top["device_id"], "auth_failures": top["auth_failures"]},
            references=[{"type": "sensor", "id": top["device_id"]}],
            updated_context=ctx,
        )

    # 5. Sensors that have not communicated recently
    if re.search(r"not communicated|inactive|offline|silent|haven'?t communicated|last communication", q_low) and not resolve_follow_sensor():
        silent = [s for s in sensors if s["recent_1h_messages"] == 0 or s["operational_status"] != "ONLINE" or not s["last_communication_at"]]
        if not silent:
            return AdminChatbotResponse(
                answer="All registered sensors are ONLINE and have communicated within the recent monitoring window.",
                intent="silent_sensors",
                data_points={"count": 0},
                updated_context=ctx,
            )
        lines = [
            f"• {s['device_id']} — Status: {s['operational_status']}, Recent 1h msgs: {s['recent_1h_messages']}, Last seen: {s['last_communication_at'] or 'Never'}"
            for s in silent
        ]
        return AdminChatbotResponse(
            answer=f"{len(silent)} sensor(s) are offline or have no messages in the last hour:\n" + "\n".join(lines),
            intent="silent_sensors",
            data_points={"sensor_ids": [s["device_id"] for s in silent]},
            references=[{"type": "sensor", "id": s["device_id"]} for s in silent],
            updated_context=ctx,
        )

    # 6. Geographical & Zone queries
    if mentioned_zone or ("zone" in q_low or "geographical" in q_low or "area" in q_low or "supervision" in q_low or "hotspot" in q_low):
        if not zones:
            unconf = ", ".join(s["device_id"] for s in geo["unconfigured_sensors"]) or "None"
            return AdminChatbotResponse(
                answer=(
                    f"No sensors currently have geographical zones or simulated locations configured "
                    f"(unconfigured sensors: {unconf}). Configure demo locations on the Geographical Risk Map first."
                ),
                intent="zone_unconfigured",
                data_points={"configured_zones": 0, "unconfigured_count": len(geo["unconfigured_sensors"])},
                updated_context=ctx,
            )

        if mentioned_zone:
            z = next(item for item in zones if item["zone_name"] == mentioned_zone)
            ctx["last_zone"] = z["zone_name"]
            return AdminChatbotResponse(
                answer=(
                    f"{z['zone_name']} (Risk: {z['zone_risk_level']}{', HOTSPOT' if z['is_hotspot'] else ''}) contains "
                    f"{z['sensor_count']} sensor(s): {', '.join(z['sensor_ids'])}. "
                    f"Accepted: {z['total_accepted']}, Rejected: {z['total_rejected']}, Suspicious events: {z['suspicious_events']}. "
                    f"{z['zone_risk_reason']}"
                ),
                intent="zone_detail",
                data_points=z,
                references=[{"type": "zone", "id": z["zone_name"]}] + [{"type": "sensor", "id": sid} for sid in z["sensor_ids"]],
                updated_context=ctx,
            )

        if "high-risk sensors are in each zone" in q_low or "each zone" in q_low or "compare" in q_low or "across zones" in q_low:
            lines = [
                f"• {z['zone_name']}: Risk {z['zone_risk_level']} | High-risk: {z['high_risk_count']}/{z['sensor_count']} sensors | Suspicious events: {z['suspicious_events']} | Accepted/Rejected: {z['total_accepted']}/{z['total_rejected']}"
                for z in zones
            ]
            return AdminChatbotResponse(
                answer="Zone-by-zone security comparison:\n" + "\n".join(lines),
                intent="zone_comparison",
                data_points={"zones": zones},
                references=[{"type": "zone", "id": z["zone_name"]} for z in zones],
                updated_context=ctx,
            )

        top_zone = max(zones, key=lambda z: (z["high_risk_count"], z["suspicious_events"], z["total_rejected"]))
        ctx["last_zone"] = top_zone["zone_name"]
        return AdminChatbotResponse(
            answer=(
                f"{top_zone['zone_name']} requires the most supervision with {top_zone['suspicious_events']} suspicious event(s), "
                f"{top_zone['total_rejected']} rejected packet(s), and {top_zone['high_risk_count']} high-risk sensor(s) "
                f"(Zone risk: {top_zone['zone_risk_level']}). {top_zone['zone_risk_reason']}"
            ),
            intent="top_risk_zone",
            data_points=top_zone,
            references=[{"type": "zone", "id": top_zone["zone_name"]}],
            updated_context=ctx,
        )

    # 7. Specific sensor or follow-up ("Show me why" / "Why was last packet rejected" / "Show events" / "Rejection rate" / "Behaviour")
    target_sid = resolve_follow_sensor()
    if target_sid:
        detail = get_sensor_detail(conn, device_id=target_sid, window="all", event_limit=15)
        if detail is None:
            return AdminChatbotResponse(
                answer=f"Sensor '{target_sid}' was not found.",
                intent="sensor_not_found",
                updated_context=ctx,
            )
        s = detail["sensor"]
        events = detail["related_events"]
        ctx["last_sensor_id"] = target_sid

        if "why" in q_low and "last" in q_low and "reject" in q_low:
            last_rej = next((e for e in events if e["overall_decision"] == "REJECTED"), None)
            if not last_rej:
                return AdminChatbotResponse(
                    answer=f"No rejected packets are currently recorded for {target_sid}.",
                    intent="last_rejection_reason",
                    data_points={"device_id": target_sid},
                    references=[{"type": "sensor", "id": target_sid}],
                    updated_context=ctx,
                )
            return AdminChatbotResponse(
                answer=(
                    f"The most recent rejected packet involving {target_sid} ({last_rej['message_id']}, {last_rej['created_at']}) "
                    f"failed checks [{', '.join(last_rej['failed_checks'])}]: {last_rej['rejection_reason']}"
                ),
                intent="last_rejection_reason",
                data_points=last_rej,
                references=[{"type": "sensor", "id": target_sid}, {"type": "event", "id": last_rej["log_id"]}],
                updated_context=ctx,
            )

        if "events" in q_low or "history" in q_low:
            if not events:
                return AdminChatbotResponse(
                    answer=f"No communication events are recorded for {target_sid} yet.",
                    intent="sensor_events",
                    data_points={"device_id": target_sid, "events": 0},
                    updated_context=ctx,
                )
            lines = [
                f"• {e['message_id']} ({e['scenario_type']}) -> {e['overall_decision']} [{e['attribution']}] at {e['created_at']}"
                for e in events[:6]
            ]
            return AdminChatbotResponse(
                answer=f"Latest {min(6, len(events))} event(s) for {target_sid} ({len(events)} retrieved):\n" + "\n".join(lines),
                intent="sensor_events",
                data_points={"device_id": target_sid, "count": len(events)},
                references=[{"type": "sensor", "id": target_sid}] + [{"type": "event", "id": e["log_id"]} for e in events[:6]],
                updated_context=ctx,
            )

        if "rejection rate" in q_low:
            rate_str = f"{s['rejection_rate_pct']}%" if s["rejection_rate_pct"] is not None else "Unavailable (0 messages transmitted)"
            return AdminChatbotResponse(
                answer=(
                    f"{target_sid} rejection rate: {rate_str} "
                    f"({s['rejected_readings']} rejected out of {s['total_messages']} direct messages)."
                ),
                intent="sensor_rejection_rate",
                data_points={
                    "device_id": target_sid,
                    "rejection_rate_pct": s["rejection_rate_pct"],
                    "rejected": s["rejected_readings"],
                    "total": s["total_messages"],
                },
                references=[{"type": "sensor", "id": target_sid}],
                updated_context=ctx,
            )

        if "how many messages" in q_low or "transmitted" in q_low:
            return AdminChatbotResponse(
                answer=(
                    f"{target_sid} has transmitted {s['total_messages']} direct message(s): "
                    f"{s['accepted_readings']} accepted and {s['rejected_readings']} rejected "
                    f"(plus {s['impersonation_attempts']} blocked external impersonation attempts targeting it)."
                ),
                intent="sensor_message_count",
                data_points={"device_id": target_sid, "total": s["total_messages"], "accepted": s["accepted_readings"], "rejected": s["rejected_readings"]},
                references=[{"type": "sensor", "id": target_sid}],
                updated_context=ctx,
            )

        if "why" in q_low or "reason" in q_low or "explain" in q_low:
            return AdminChatbotResponse(
                answer=(
                    f"{target_sid} is classified as {s['risk_level']} (Operational status: {s['operational_status']}). "
                    f"{s['risk_reason']} Totals: {s['accepted_readings']} accepted, {s['rejected_readings']} rejected, "
                    f"{s['auth_failures']} auth/impersonation failures, {s['integrity_failures']} integrity failures, {s['replay_attempts']} replay attempts."
                ),
                intent="sensor_why_risk",
                data_points={"device_id": target_sid, "risk_level": s["risk_level"], "risk_score": s["risk_score"]},
                references=[{"type": "sensor", "id": target_sid}],
                updated_context=ctx,
            )

        # Full sensor behaviour summary
        rate_disp = f"{s['rejection_rate_pct']}%" if s["rejection_rate_pct"] is not None else "N/A"
        return AdminChatbotResponse(
            answer=(
                f"Sensor {s['device_id']} ({s['device_name']}):\n"
                f"• Operational Status: {s['operational_status']} | Security Risk: {s['risk_level']} ({s['risk_reason']})\n"
                f"• Location / Zone: {s['location_display']}\n"
                f"• Traffic: {s['total_messages']} direct msgs ({s['accepted_readings']} accepted, {s['rejected_readings']} rejected, rate {rate_disp})\n"
                f"• Security Breakdown: {s['auth_failures']} auth/impersonations, {s['integrity_failures']} integrity failures, {s['replay_attempts']} replay attempts."
            ),
            intent="sensor_behavior",
            data_points=s,
            references=[{"type": "sensor", "id": s["device_id"]}],
            updated_context=ctx,
        )

    # 8. Event / Aggregate queries (today's accepted, rejected count, replay attempts, common reasons, summary)
    if re.search(r"accepted today|readings.*accepted|how many.*accepted", q_low):
        if "today" in q_low:
            today_acc = sum(1 for l in logs if l["overall_decision"] == "ACCEPTED" and _is_today_utc(l["created_at"]))
            return AdminChatbotResponse(
                answer=f"{today_acc} sensor reading(s) were verified and accepted today (UTC) out of {overview['metrics']['accepted_readings']} total stored accepted readings.",
                intent="accepted_today",
                data_points={"accepted_today_utc": today_acc, "accepted_total": overview["metrics"]["accepted_readings"]},
                updated_context=ctx,
            )
        return AdminChatbotResponse(
            answer=f"Total accepted readings recorded in the gateway ledger: {overview['metrics']['accepted_readings']} (out of {overview['metrics']['total_transmitted_messages']} total packets).",
            intent="accepted_total",
            data_points={"accepted_total": overview["metrics"]["accepted_readings"]},
            updated_context=ctx,
        )

    if re.search(r"how many.*rejected|packets.*rejected|rejected count", q_low):
        return AdminChatbotResponse(
            answer=f"{overview['metrics']['rejected_readings']} packet(s) have been rejected by the Security Gateway (out of {overview['metrics']['total_transmitted_messages']} total logged transmissions).",
            intent="rejected_total",
            data_points={"rejected_total": overview["metrics"]["rejected_readings"], "total_messages": overview["metrics"]["total_transmitted_messages"]},
            updated_context=ctx,
        )

    if "replay" in q_low:
        replays = [l for l in logs if l["replay_status"] == "FAIL" or l["scenario_type"] == "replay"]
        if not replays:
            return AdminChatbotResponse(
                answer="No replay attack attempts are currently recorded in the gateway logs.",
                intent="recent_replay_attempts",
                data_points={"count": 0},
                updated_context=ctx,
            )
        lines = [
            f"• {r['message_id']} targeting {r['device_id']} (seq #{r['sequence_number']}) -> {r['overall_decision']} at {r['created_at']}"
            for r in replays[:6]
        ]
        return AdminChatbotResponse(
            answer=f"Recorded {len(replays)} replay event(s). Most recent:\n" + "\n".join(lines),
            intent="recent_replay_attempts",
            data_points={"count": len(replays)},
            references=[{"type": "event", "id": r["id"]} for r in replays[:6]],
            updated_context=ctx,
        )

    if re.search(r"common rejection|rejection reasons|top reasons|why.*rejected", q_low):
        fail_counts: Dict[str, int] = {}
        for l in logs:
            if l["overall_decision"] == "REJECTED":
                for fc in l["failed_checks"]:
                    fail_counts[fc] = fail_counts.get(fc, 0) + 1
        if not fail_counts:
            return AdminChatbotResponse(
                answer="No rejected packets are present in the database yet.",
                intent="common_rejection_reasons",
                data_points={},
                updated_context=ctx,
            )
        ordered = sorted(fail_counts.items(), key=lambda kv: kv[1], reverse=True)
        summary = ", ".join(f"{k}: {v}" for k, v in ordered)
        return AdminChatbotResponse(
            answer=f"Most frequent gateway rejection checks across {overview['metrics']['rejected_readings']} rejected packets: {summary}.",
            intent="common_rejection_reasons",
            data_points={"counts": fail_counts},
            updated_context=ctx,
        )

    if re.search(r"summari[sz]e|summary|overview|security activity|what happened|status", q_low):
        m = overview["metrics"]
        return AdminChatbotResponse(
            answer=(
                f"HYDATA Security Summary ({m['total_registered_sensors']} registered sensors: {m['active_sensors']} active, {m['inactive_sensors']} inactive):\n"
                f"• Total Transmissions: {m['total_transmitted_messages']} ({m['accepted_readings']} accepted, {m['rejected_readings']} rejected)\n"
                f"• Suspicious Security Events: {m['suspicious_security_events']} (including {m['unregistered_device_attempts']} rogue/fake attempts)\n"
                f"• Risk Status: {m['risk_distribution']['high_risk']} High Risk, {m['risk_distribution']['attention']} Attention, "
                f"{m['risk_distribution']['healthy']} Healthy, {m['risk_distribution']['insufficient_data']} Insufficient Data."
            ),
            intent="security_summary",
            data_points=m,
            updated_context=ctx,
        )

    return AdminChatbotResponse(
        answer=(
            "I could not map that question cleanly to a supported read-only HYDATA analytics query. Try asking:\n"
            "• \"Which sensors are currently registered?\"\n"
            "• \"Show me all high-risk sensors\" or \"Show the behaviour of TANK-SENSOR-01\"\n"
            "• \"Which zone has the most suspicious activity?\"\n"
            "• \"What are the most common rejection reasons?\" or \"Summarise recent security activity\""
        ),
        intent="clarification_needed",
        supported=False,
        data_points={},
        references=[],
        updated_context=ctx,
    )
