from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from app.database import (
    get_latest_accepted_reading,
    get_system_state,
    record_motor_history,
    set_controller_blocked,
    utc_now_iso,
)
from app.models import ControllerDecision, ControllerStatusType, MotorState, SecurityStatusType


def classify_water_band(water_level: Optional[float], low_t: float, high_t: float) -> str:
    """Classify water level into illustrative configurable operating bands (Low / Medium / High)."""
    if water_level is None:
        return "Unknown"
    if water_level <= low_t:
        return "Low"
    if water_level >= high_t:
        return "High"
    return "Medium"


def compute_security_status(state: Dict[str, Any]) -> Tuple[SecurityStatusType, str]:
    """Derive gateway Security Status strictly from backend health and unresolved incidents."""
    if not bool(state["gateway_online"]):
        return "OFFLINE", "Security Gateway service is offline; incoming readings are blocked."
    if not bool(state["verification_service_healthy"]):
        return (
            "DEGRADED",
            "Mandatory verification component unavailable; fail-closed rejection is enforced.",
        )
    if bool(state["security_incident_active"]):
        reason = state.get("security_incident_reason") or "Malicious or invalid packet detected and rejected."
        return "ALERT", reason
    return (
        "ACTIVE",
        "Gateway online; authentication, encryption, and integrity services operational.",
    )


class TankController:
    """Smart water tank controller that processes ONLY gateway-accepted readings."""

    def sync_staleness_and_get_status(
        self,
        conn: sqlite3.Connection,
    ) -> Tuple[ControllerStatusType, str, Optional[float]]:
        """Evaluate trusted-reading staleness and return `(controller_status, reason, reading_age_seconds)`."""
        state = get_system_state(conn)
        latest = get_latest_accepted_reading(conn)
        age_seconds: Optional[float] = None

        if latest is not None:
            try:
                recorded_dt = datetime.fromisoformat(latest["recorded_at"])
                if recorded_dt.tzinfo is None:
                    recorded_dt = recorded_dt.replace(tzinfo=timezone.utc)
                age_seconds = max(0.0, (datetime.now(timezone.utc) - recorded_dt).total_seconds())
            except ValueError:
                age_seconds = None

        if not bool(state["controller_online"]):
            return "OFFLINE", "Controller service is offline; pump automation paused.", age_seconds

        timeout = float(state["stale_timeout_seconds"])
        policy = state["safe_mode_policy"]
        prev_motor: MotorState = state["motor_state"]

        if age_seconds is not None and age_seconds > timeout:
            # Transition into SAFE MODE and apply explicitly configured demonstration policy
            new_motor: MotorState = prev_motor
            if policy == "FORCE_OFF":
                new_motor = "OFF"
            elif policy == "FORCE_ON":
                new_motor = "ON"

            reason = (
                f"SAFE MODE: last trusted reading is {int(age_seconds)}s old (> {int(timeout)}s timeout); "
                f"applied configured demo policy {policy} (pump {new_motor})."
            )
            was_safe = bool(state["safe_mode_active"])
            if not was_safe or new_motor != prev_motor:
                conn.execute(
                    """
                    UPDATE system_state
                    SET safe_mode_active = 1, motor_state = ?, last_controller_reason = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (new_motor, reason, utc_now_iso()),
                )
                if new_motor != prev_motor or not was_safe:
                    record_motor_history(
                        conn=conn,
                        motor_state=new_motor,
                        water_level=state["current_water_level"],
                        trigger_message_id=None,
                        reason=reason,
                    )
            return "SAFE MODE", reason, age_seconds

        if bool(state["safe_mode_active"]):
            return "SAFE MODE", state["last_controller_reason"], age_seconds

        if bool(state["controller_blocked_active"]):
            blocked_reason = (
                state.get("controller_blocked_reason")
                or "Incoming message rejected by gateway; controller blocked untrusted data."
            )
            return "BLOCKED", blocked_reason, age_seconds

        return "READY", state["last_controller_reason"], age_seconds

    def evaluate_accepted_reading(
        self,
        conn: sqlite3.Connection,
        water_level: float,
        message_id: str,
    ) -> ControllerDecision:
        state = get_system_state(conn)
        prev_motor: MotorState = state["motor_state"]

        if not bool(state["controller_online"]):
            reason = (
                "Controller service is OFFLINE; verified reading could not be actuated "
                "and pump state remains unchanged."
            )
            return ControllerDecision(
                executed=False,
                controller_status="OFFLINE",
                previous_motor_state=prev_motor,
                new_motor_state=prev_motor,
                accepted_water_level=state["current_water_level"],
                reason=reason,
            )

        low_t = float(state["low_threshold"])
        high_t = float(state["high_threshold"])
        band = classify_water_band(water_level, low_t, high_t)

        if water_level <= low_t:
            new_motor: MotorState = "ON"
            if prev_motor == "OFF":
                reason = (
                    f"Water level {water_level:.1f}% ({band} band, <= {low_t:.1f}%): "
                    f"pump activated (OFF -> ON)."
                )
            else:
                reason = (
                    f"Water level {water_level:.1f}% ({band} band, <= {low_t:.1f}%): "
                    f"pump remains ON to refill tank."
                )
        elif water_level >= high_t:
            new_motor = "OFF"
            if prev_motor == "ON":
                reason = (
                    f"Water level {water_level:.1f}% ({band} band, >= {high_t:.1f}%): "
                    f"target reached, pump turned OFF (ON -> OFF)."
                )
            else:
                reason = (
                    f"Water level {water_level:.1f}% ({band} band, >= {high_t:.1f}%): "
                    f"pump remains OFF to prevent overflow."
                )
        else:
            new_motor = prev_motor
            reason = (
                f"Water level {water_level:.1f}% ({band} band, {low_t + 1:.0f}%–{high_t - 1:.0f}%): "
                f"within hysteresis band, holding pump {new_motor}."
            )

        now = utc_now_iso()
        # A fresh accepted reading clears prior BLOCKED and SAFE MODE states
        conn.execute(
            """
            UPDATE system_state
            SET current_water_level = ?, motor_state = ?, last_controller_reason = ?,
                controller_blocked_active = 0, controller_blocked_reason = NULL,
                safe_mode_active = 0, updated_at = ?
            WHERE id = 1
            """,
            (water_level, new_motor, reason, now),
        )

        history_count = conn.execute("SELECT COUNT(*) FROM motor_history").fetchone()[0]
        if new_motor != prev_motor or history_count == 0:
            record_motor_history(
                conn=conn,
                motor_state=new_motor,
                water_level=water_level,
                trigger_message_id=message_id,
                reason=reason,
            )

        return ControllerDecision(
            executed=True,
            controller_status="READY",
            previous_motor_state=prev_motor,
            new_motor_state=new_motor,
            accepted_water_level=water_level,
            reason=reason,
        )

    def build_untouched_decision(
        self,
        conn: sqlite3.Connection,
        reason: str,
        mark_blocked: bool = True,
    ) -> ControllerDecision:
        if mark_blocked:
            set_controller_blocked(conn, True, reason)
        ctrl_status, _, _ = self.sync_staleness_and_get_status(conn)
        state = get_system_state(conn)
        current_motor: MotorState = state["motor_state"]
        current_level = state["current_water_level"]
        return ControllerDecision(
            executed=False,
            controller_status=ctrl_status,
            previous_motor_state=current_motor,
            new_motor_state=current_motor,
            accepted_water_level=current_level,
            reason=reason,
        )
