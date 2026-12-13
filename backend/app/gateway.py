from __future__ import annotations

import json
import sqlite3
from typing import List, Optional, Tuple

from app.controller import TankController
from app.database import (
    get_device_internal,
    get_gateway_keys,
    get_system_state,
    insert_message_log,
    is_message_id_seen,
    mark_device_accepted,
    mark_device_rejected,
    record_accepted_reading,
    set_security_incident,
)
from app.models import (
    ControllerDecision,
    GatewayVerificationResult,
    HydataPacket,
    ScenarioType,
    SecurityCheckDetail,
)
from app.security import get_security_provider


class SecurityGateway:
    """HYDATA Security Gateway enforcing ordered fail-closed verification before controller dispatch."""

    def __init__(self, controller: Optional[TankController] = None) -> None:
        self.controller = controller or TankController()

    def _fail_closed_response(
        self,
        conn: sqlite3.Connection,
        packet: HydataPacket,
        scenario_type: ScenarioType,
        active_mode: str,
        original_reading_sim: Optional[float],
        failed_code: str,
        reason: str,
        event_source: str = "SIMULATED_NORMAL_SENSOR",
        attack_rule_id: Optional[str] = None,
        attack_event_type: Optional[str] = None,
        event_summary: Optional[str] = None,
        sensor_generated_packet: Optional[HydataPacket] = None,
    ) -> Tuple[int, GatewayVerificationResult, ControllerDecision]:
        device = get_device_internal(conn, packet.device_id)
        if device is not None:
            mark_device_rejected(conn, packet.device_id)

        fail_detail = SecurityCheckDetail(status="FAIL", detail=reason)
        controller_decision = self.controller.build_untouched_decision(
            conn=conn,
            reason=reason,
            mark_blocked=True,
        )
        payload_preview = packet.protection_info.protected_payload
        if len(payload_preview) > 96:
            payload_preview = payload_preview[:96] + "..."

        log_id = insert_message_log(
            conn=conn,
            message_id=packet.message_id,
            device_id=packet.device_id,
            sequence_number=packet.sequence_number,
            scenario_type=scenario_type,
            security_mode=active_mode,
            reading_type=packet.reading_type,
            original_reading_sim=original_reading_sim,
            recovered_reading=None,
            protected_payload_preview=payload_preview,
            raw_packet_json=json.dumps(packet.model_dump()),
            auth_status="FAIL",
            auth_detail=reason,
            encryption_status="FAIL",
            encryption_detail=reason,
            integrity_status="FAIL",
            integrity_detail=reason,
            replay_status="FAIL",
            replay_detail=reason,
            overall_decision="REJECTED",
            failed_checks=[failed_code],
            rejection_reason=reason,
            transport_delivered=True,
            event_source=event_source,
            attack_rule_id=attack_rule_id,
            attack_event_type=attack_event_type,
            event_summary=event_summary,
            sensor_generated_json=json.dumps(sensor_generated_packet.model_dump())
            if sensor_generated_packet
            else None,
        )

        verification = GatewayVerificationResult(
            message_id=packet.message_id,
            device_id=packet.device_id,
            sequence_number=packet.sequence_number,
            security_mode=active_mode,
            authentication=fail_detail,
            encryption=fail_detail,
            integrity=fail_detail,
            replay_check=fail_detail,
            overall_decision="REJECTED",
            failed_checks=[failed_code],
            rejection_reason=reason,
            recovered_reading=None,
        )
        return log_id, verification, controller_decision

    def process_packet(
        self,
        conn: sqlite3.Connection,
        packet: HydataPacket,
        scenario_type: ScenarioType = "manual",
        original_reading_sim: Optional[float] = None,
        event_source: str = "EXTERNAL_API",
        attack_rule_id: Optional[str] = None,
        attack_event_type: Optional[str] = None,
        event_summary: Optional[str] = None,
        sensor_generated_packet: Optional[HydataPacket] = None,
    ) -> Tuple[int, GatewayVerificationResult, ControllerDecision]:
        """Execute ordered fail-closed verification checks before dispatching to controller."""
        state = get_system_state(conn)
        active_mode = state["security_mode"]
        provider = get_security_provider(active_mode)
        gateway_keys = get_gateway_keys(conn)

        # Fail-closed check: Gateway must be online
        if not bool(state["gateway_online"]):
            return self._fail_closed_response(
                conn=conn,
                packet=packet,
                scenario_type=scenario_type,
                active_mode=active_mode,
                original_reading_sim=original_reading_sim,
                failed_code="gateway_offline",
                reason="GATEWAY OFFLINE: Security Gateway is unavailable; unverified readings cannot be accepted.",
                event_source=event_source,
                attack_rule_id=attack_rule_id,
                attack_event_type=attack_event_type,
                event_summary=event_summary,
                sensor_generated_packet=sensor_generated_packet,
            )

        # Fail-closed check: Mandatory verification component must be healthy
        if not bool(state["verification_service_healthy"]):
            return self._fail_closed_response(
                conn=conn,
                packet=packet,
                scenario_type=scenario_type,
                active_mode=active_mode,
                original_reading_sim=original_reading_sim,
                failed_code="verification_service_degraded",
                reason="DEGRADED: Mandatory verification service is unavailable; fail-closed rejection enforced.",
                event_source=event_source,
                attack_rule_id=attack_rule_id,
                attack_event_type=attack_event_type,
                event_summary=event_summary,
                sensor_generated_packet=sensor_generated_packet,
            )

        # Step 2: Identify sending device
        device = get_device_internal(conn, packet.device_id)

        # Step 3: Device authentication
        if device is None:
            auth_detail = SecurityCheckDetail(
                status="FAIL",
                detail=f"Unregistered/unknown device ID '{packet.device_id}' is not authorized.",
            )
        elif device["status"] == "REVOKED":
            auth_detail = SecurityCheckDetail(
                status="FAIL",
                detail=f"Device '{packet.device_id}' credential has been revoked.",
            )
        else:
            auth_ok, auth_msg = provider.verify_auth_tag(
                packet=packet,
                expected_cred_ref=device["cred_ref"],
                secret_material=device["secret_material"],
            )
            auth_detail = SecurityCheckDetail(
                status="PASS" if auth_ok else "FAIL",
                detail=auth_msg,
            )

        # Step 4: Encryption / confidentiality protection check
        recovered_reading: Optional[float] = None
        enc_key_scope = packet.protection_info.key_scope
        if enc_key_scope == "network_channel":
            enc_secret: Optional[str] = gateway_keys["channel_enc_key"]
        else:
            enc_secret = device["secret_material"] if device is not None else None

        if enc_secret is None:
            enc_detail = SecurityCheckDetail(
                status="FAIL",
                detail="Cannot decrypt or verify protection without a registered device credential.",
            )
        else:
            decrypt_attempt = provider.decrypt_and_verify_protection(
                packet=packet,
                secret_material=enc_secret,
            )
            recovered_reading = decrypt_attempt.water_level
            if packet.security_mode != active_mode and not decrypt_attempt.success:
                enc_detail = SecurityCheckDetail(
                    status="FAIL",
                    detail=(
                        f"Protocol mode mismatch (gateway requires '{active_mode}', "
                        f"received '{packet.security_mode}'): {decrypt_attempt.reason}"
                    ),
                )
            else:
                enc_detail = SecurityCheckDetail(
                    status="PASS" if decrypt_attempt.success else "FAIL",
                    detail=decrypt_attempt.reason,
                )

        # Step 5: Message integrity check
        int_key_scope = packet.integrity_info.key_scope
        if int_key_scope == "network_channel":
            int_secret: Optional[str] = gateway_keys["channel_int_key"]
            int_cred_ref = packet.auth_info.cred_ref
        else:
            int_secret = device["secret_material"] if device is not None else None
            int_cred_ref = device["cred_ref"] if device is not None else packet.auth_info.cred_ref

        if int_secret is None:
            int_detail = SecurityCheckDetail(
                status="FAIL",
                detail="Cannot verify message integrity without a registered device credential.",
            )
        else:
            int_ok, int_msg = provider.verify_integrity_tag(
                packet=packet,
                expected_cred_ref=int_cred_ref,
                secret_material=int_secret,
                recovered_water_level=recovered_reading,
            )
            int_detail = SecurityCheckDetail(
                status="PASS" if int_ok else "FAIL",
                detail=int_msg,
            )

        # Step 6: Replay and freshness protection
        msg_seen = is_message_id_seen(conn, packet.device_id, packet.message_id)
        if packet.sequence_number <= 0:
            replay_detail = SecurityCheckDetail(
                status="FAIL",
                detail=f"Invalid non-positive sequence number #{packet.sequence_number}.",
            )
        elif msg_seen:
            replay_detail = SecurityCheckDetail(
                status="FAIL",
                detail=f"Replay detected: message_id '{packet.message_id}' was already accepted.",
            )
        elif device is None:
            replay_detail = SecurityCheckDetail(
                status="PASS",
                detail=f"Fresh sequence #{packet.sequence_number} with unseen message_id.",
            )
        else:
            last_seq = int(device["last_accepted_seq"])
            if packet.sequence_number <= last_seq:
                replay_detail = SecurityCheckDetail(
                    status="FAIL",
                    detail=(
                        f"Replay detected: received sequence #{packet.sequence_number} <= "
                        f"last accepted sequence #{last_seq}."
                    ),
                )
            else:
                replay_detail = SecurityCheckDetail(
                    status="PASS",
                    detail=(
                        f"Fresh message confirmed: sequence #{packet.sequence_number} > "
                        f"last accepted #{last_seq} with unseen message_id."
                    ),
                )

        # Step 7: Final gateway decision
        failed_checks: List[str] = []
        rejection_reasons: List[str] = []
        for check_name, check_obj in (
            ("authentication", auth_detail),
            ("encryption", enc_detail),
            ("integrity", int_detail),
            ("replay", replay_detail),
        ):
            if check_obj.status == "FAIL":
                failed_checks.append(check_name)
                rejection_reasons.append(f"{check_name.upper()}: {check_obj.detail}")

        overall_decision = "ACCEPTED" if not failed_checks else "REJECTED"
        combined_reason = " | ".join(rejection_reasons) if rejection_reasons else None

        if overall_decision == "ACCEPTED":
            assert recovered_reading is not None
            mark_device_accepted(
                conn=conn,
                device_id=packet.device_id,
                message_id=packet.message_id,
                sequence_number=packet.sequence_number,
            )
            controller_decision = self.controller.evaluate_accepted_reading(
                conn=conn,
                water_level=recovered_reading,
                message_id=packet.message_id,
            )
            if controller_decision.executed:
                record_accepted_reading(
                    conn=conn,
                    message_id=packet.message_id,
                    device_id=packet.device_id,
                    sequence_number=packet.sequence_number,
                    water_level=recovered_reading,
                )
        else:
            if device is not None:
                mark_device_rejected(conn=conn, device_id=packet.device_id)
            set_security_incident(
                conn,
                True,
                f"Attack detected ({', '.join(failed_checks)} failed) from '{packet.device_id}'.",
            )
            controller_decision = self.controller.build_untouched_decision(
                conn=conn,
                reason=(
                    f"Gateway REJECTED packet ({', '.join(failed_checks)} failed); "
                    "controller blocked untrusted data and left pump unchanged."
                ),
                mark_blocked=True,
            )

        payload_preview = packet.protection_info.protected_payload
        if len(payload_preview) > 96:
            payload_preview = payload_preview[:96] + "..."

        log_id = insert_message_log(
            conn=conn,
            message_id=packet.message_id,
            device_id=packet.device_id,
            sequence_number=packet.sequence_number,
            scenario_type=scenario_type,
            security_mode=active_mode,
            reading_type=packet.reading_type,
            original_reading_sim=original_reading_sim,
            recovered_reading=recovered_reading,
            protected_payload_preview=payload_preview,
            raw_packet_json=json.dumps(packet.model_dump()),
            auth_status=auth_detail.status,
            auth_detail=auth_detail.detail,
            encryption_status=enc_detail.status,
            encryption_detail=enc_detail.detail,
            integrity_status=int_detail.status,
            integrity_detail=int_detail.detail,
            replay_status=replay_detail.status,
            replay_detail=replay_detail.detail,
            overall_decision=overall_decision,
            failed_checks=failed_checks,
            rejection_reason=combined_reason,
            transport_delivered=True,
            event_source=event_source,
            attack_rule_id=attack_rule_id,
            attack_event_type=attack_event_type,
            event_summary=event_summary,
            sensor_generated_json=json.dumps(sensor_generated_packet.model_dump())
            if sensor_generated_packet
            else None,
        )

        verification = GatewayVerificationResult(
            message_id=packet.message_id,
            device_id=packet.device_id,
            sequence_number=packet.sequence_number,
            security_mode=active_mode,
            authentication=auth_detail,
            encryption=enc_detail,
            integrity=int_detail,
            replay_check=replay_detail,
            overall_decision=overall_decision,
            failed_checks=failed_checks,
            rejection_reason=combined_reason,
            recovered_reading=recovered_reading,
        )

        return log_id, verification, controller_decision
