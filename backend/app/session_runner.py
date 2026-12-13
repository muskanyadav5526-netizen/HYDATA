from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any, Dict, List, Optional

from app.controller import compute_security_status
from app.database import (
    get_device_internal,
    get_latest_accepted_packet,
    get_message_log_by_id,
    get_simulation_session,
    get_system_state,
    insert_interception_run,
    insert_simulation_session,
    mark_device_rejected,
    update_simulation_session,
    utc_now_iso,
)
from app.gateway import SecurityGateway
from app.interception import (
    AttackerInterceptionEngine,
    _build_tampered_ciphertext_packet,
    _compute_tamper_target,
    _new_msg_id,
    _now_ms,
)
from app.models import (
    AttackerProbeResult,
    ControllerDecision,
    CustomAttackType,
    GatewayVerificationResult,
    HydataPacket,
    InterceptionPipelineResponse,
    SessionStartRequest,
    SessionStartResponse,
    SessionStepDescriptor,
    SessionStepResponse,
)
from app.security import get_security_provider


ATTACK_LABELS: Dict[CustomAttackType, Dict[str, str]] = {
    "authentication_attack": {
        "step_id": "attack_1_auth",
        "title": "Attack 1 — Authentication / Device Impersonation",
        "actor_label": "ROGUE-01",
        "description": "Unauthorized rogue sensor attempts to impersonate a registered device using forged credentials.",
    },
    "encryption_attack": {
        "step_id": "attack_2_enc",
        "title": "Attack 2 — Encryption / Packet Interception",
        "actor_label": "SNIFFER-TAP",
        "description": "Passive wire sniffer intercepts protected ciphertext and attempts decryption without device secret.",
    },
    "integrity_attack": {
        "step_id": "attack_3_int",
        "title": "Attack 3 — Integrity / Payload Modification",
        "actor_label": "MITM-INJECTOR",
        "description": "Man-in-the-middle alters transmitted water-level reading in-transit to deceive the controller.",
    },
    "replay_attack": {
        "step_id": "attack_4_replay",
        "title": "Attack 4 — Replay Attack",
        "actor_label": "REPLAY-CACHE",
        "description": "Attacker captures a previously accepted message and resends stale sequence/ID to inject duplicates.",
    },
}


def _build_step_plan(preset: str, custom_attack_type: Optional[CustomAttackType], device_id: str, disconnected: bool) -> List[Dict[str, Any]]:
    """Return the authoritative ordered step descriptors for the chosen simulation preset."""
    if disconnected:
        return [
            {
                "index": 0,
                "step_id": "link_dropped",
                "kind": "link_dropped",
                "title": "Virtual Link Disconnected",
                "actor_label": device_id,
                "description": f"Sensor '{device_id}' is DISCONNECTED; transmission dropped before reaching channel.",
            }
        ]

    if preset == "normal_transmission":
        return [
            {
                "index": 0,
                "step_id": "normal_delivery",
                "kind": "legitimate",
                "title": "Normal Transmission — Protected Delivery",
                "actor_label": device_id,
                "description": "Registered sensor transmits encrypted, integrity-tagged reading straight to gateway without interference.",
            }
        ]

    if preset == "custom_attack":
        attack_key: CustomAttackType = custom_attack_type or "integrity_attack"
        meta = ATTACK_LABELS[attack_key]
        return [
            {
                "index": 0,
                "step_id": meta["step_id"],
                "kind": attack_key,
                "title": meta["title"],
                "actor_label": meta["actor_label"],
                "description": meta["description"],
            }
        ]

    # Default preset: Automatic Attack Sequence (Attacks 1..4 -> Original Legitimate Packet Verification)
    return [
        {
            "index": 0,
            "step_id": ATTACK_LABELS["authentication_attack"]["step_id"],
            "kind": "authentication_attack",
            "title": ATTACK_LABELS["authentication_attack"]["title"],
            "actor_label": ATTACK_LABELS["authentication_attack"]["actor_label"],
            "description": ATTACK_LABELS["authentication_attack"]["description"],
        },
        {
            "index": 1,
            "step_id": ATTACK_LABELS["encryption_attack"]["step_id"],
            "kind": "encryption_attack",
            "title": ATTACK_LABELS["encryption_attack"]["title"],
            "actor_label": f"SNIFFER-TAP ({device_id} link)",
            "description": ATTACK_LABELS["encryption_attack"]["description"],
        },
        {
            "index": 2,
            "step_id": ATTACK_LABELS["integrity_attack"]["step_id"],
            "kind": "integrity_attack",
            "title": ATTACK_LABELS["integrity_attack"]["title"],
            "actor_label": f"MITM-INJECTOR ({device_id})",
            "description": ATTACK_LABELS["integrity_attack"]["description"],
        },
        {
            "index": 3,
            "step_id": ATTACK_LABELS["replay_attack"]["step_id"],
            "kind": "replay_attack",
            "title": ATTACK_LABELS["replay_attack"]["title"],
            "actor_label": f"REPLAY-CACHE ({device_id})",
            "description": ATTACK_LABELS["replay_attack"]["description"],
        },
        {
            "index": 4,
            "step_id": "final_legitimate_delivery",
            "kind": "legitimate",
            "title": "Legitimate Sensor Packet Delivery",
            "actor_label": device_id,
            "description": "Immutable original sensor reading reaches Security Gateway independently of defeated attacker probes.",
        },
    ]


class SimulationSessionEngine:
    """Staged backend orchestrator separating packet preparation, attacker interference, and gateway verification."""

    def __init__(self, gateway: Optional[SecurityGateway] = None) -> None:
        self.gateway = gateway or SecurityGateway()
        self.controller = self.gateway.controller
        self.interception = AttackerInterceptionEngine(gateway=self.gateway)

    def start_session(
        self,
        conn: sqlite3.Connection,
        req: SessionStartRequest,
    ) -> SessionStartResponse:
        device = get_device_internal(conn, req.device_id)
        if device is None:
            raise ValueError(f"Unknown virtual device '{req.device_id}'. Register it before transmitting.")

        state = get_system_state(conn)
        active_mode = state["security_mode"]
        provider = get_security_provider(active_mode)
        clean_level = round(float(req.water_level), 1)
        tamper_target = _compute_tamper_target(clean_level, req.attempted_tamper_reading)
        next_seq = int(device["last_accepted_seq"]) + 1
        created_at = utc_now_iso()
        session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"
        disconnected = device["status"] == "DISCONNECTED"

        if disconnected:
            original_packet = None
            msg_id = _new_msg_id("DROP")
            wire_preview = "[VIRTUAL LINK DISCONNECTED]"
            mode_label = "not_transmitted"
        else:
            msg_id = _new_msg_id("MSG")
            original_packet = provider.build_protected_packet(
                device_id=device["device_id"],
                cred_ref=device["cred_ref"],
                secret_material=device["secret_material"],
                message_id=msg_id,
                sequence_number=next_seq,
                sent_at_ms=_now_ms(),
                reading_type="water_level_pct",
                water_level=clean_level,
            )
            wire_preview = original_packet.protection_info.protected_payload[:64]
            mode_label = original_packet.protection_info.mode

        step_plan = _build_step_plan(req.preset, req.custom_attack_type, req.device_id, disconnected)

        insert_simulation_session(
            conn=conn,
            session_id=session_id,
            preset=req.preset,
            custom_attack_type=req.custom_attack_type,
            device_id=req.device_id,
            original_reading=clean_level,
            attempted_tamper_reading=tamper_target,
            original_packet=original_packet.model_dump() if original_packet else None,
            step_plan=step_plan,
            created_at=created_at,
        )

        return SessionStartResponse(
            session_id=session_id,
            preset=req.preset,
            custom_attack_type=req.custom_attack_type,
            device_id=req.device_id,
            device_status=device["status"],
            original_reading=clean_level,
            attempted_tamper_reading=tamper_target,
            message_id=msg_id,
            sequence_number=next_seq,
            protection_mode=mode_label,
            wire_preview=wire_preview,
            steps=[SessionStepDescriptor(**s) for s in step_plan],
            sensor_stage={
                "stage": "SENSOR_GENERATED",
                "device_id": req.device_id,
                "reading": clean_level,
                "message_id": msg_id,
                "sequence_number": next_seq,
                "protection_mode": mode_label,
                "detail": (
                    f"Sensor '{req.device_id}' sampled {clean_level:.1f}% and generated protected frame '{msg_id}' (seq #{next_seq})."
                    if not disconnected
                    else f"Sensor '{req.device_id}' is DISCONNECTED at {clean_level:.1f}%."
                ),
            },
            transmission_stage={
                "stage": "TRANSMITTING",
                "wire_preview": wire_preview,
                "bytes_hex_len": len(original_packet.protection_info.protected_payload) if original_packet else 0,
                "detail": (
                    f"Encrypted frame entered virtual channel toward {'gateway' if req.preset == 'normal_transmission' else 'attacker interception point'}."
                    if not disconnected
                    else "Transmission failed: device virtual link is offline."
                ),
            },
            created_at=created_at,
        )

    def _prepare_artifact(
        self,
        conn: sqlite3.Connection,
        sess: Dict[str, Any],
        step_desc: Dict[str, Any],
    ) -> Dict[str, Any]:
        device = get_device_internal(conn, sess["device_id"])
        if device is None:
            raise ValueError(f"Device '{sess['device_id']}' not found.")

        state = get_system_state(conn)
        active_mode = state["security_mode"]
        provider = get_security_provider(active_mode)
        clean_level = float(sess["original_reading"])
        tamper_target = float(sess["attempted_tamper_reading"])
        next_seq = int(device["last_accepted_seq"]) + 1
        kind = step_desc["kind"]

        orig_pkt_dict = sess["original_packet"]
        orig_pkt = HydataPacket.model_validate(orig_pkt_dict) if orig_pkt_dict else None

        if kind == "authentication_attack":
            rogue_id = "ROGUE-01"
            rogue_pkt = provider.build_protected_packet(
                device_id=rogue_id,
                cred_ref="CRED-ROGUE-01",
                secret_material="attacker-rogue-unregistered-key",
                message_id=_new_msg_id("ROGUE"),
                sequence_number=next_seq,
                sent_at_ms=_now_ms(),
                reading_type="water_level_pct",
                water_level=tamper_target,
            )
            return {
                "kind": kind,
                "attacker_active": True,
                "attacker_actor": rogue_id,
                "attempted_operation": (
                    f"Rogue device '{rogue_id}' impersonated '{device['device_id']}' "
                    f"with forged credential 'CRED-ROGUE-01' and bogus value {tamper_target:.1f}%."
                ),
                "attempted_value": tamper_target,
                "wire_preview": rogue_pkt.protection_info.protected_payload[:64],
                "packet": rogue_pkt.model_dump(),
                "sensor_copy": orig_pkt_dict,
                "plaintext_accessible": False,
            }

        if kind == "encryption_attack":
            assert orig_pkt is not None
            attempt = provider.decrypt_and_verify_protection(
                orig_pkt,
                secret_material="attacker-wrong-decryption-key",
            )
            wire_hex = orig_pkt.protection_info.protected_payload
            raw_marker = f"{clean_level:06.2f}"
            plaintext_visible = (
                bool(attempt.success)
                or bool(attempt.is_plaintext_leak)
                or (raw_marker in wire_hex)
                or wire_hex.lstrip().startswith("{")
            )
            return {
                "kind": kind,
                "attacker_active": True,
                "attacker_actor": f"SNIFFER-TAP ({device['device_id']} link)",
                "attempted_operation": (
                    f"Passively intercepted ciphertext '{orig_pkt.message_id}' and attempted decryption "
                    "without registered device secret."
                ),
                "attempted_value": None,
                "wire_preview": f"{wire_hex[:64]}..." if len(wire_hex) > 64 else wire_hex,
                "packet": orig_pkt.model_dump(),
                "sensor_copy": orig_pkt.model_dump(),
                "plaintext_accessible": plaintext_visible,
                "decrypt_fail_reason": attempt.reason,
                "recovered_attempt": attempt.water_level if plaintext_visible else None,
            }

        if kind == "integrity_attack":
            sensor_copy, tampered_pkt = _build_tampered_ciphertext_packet(
                provider=provider,
                device=device,
                base_level=clean_level,
                tampered_level=tamper_target,
                sequence_number=next_seq,
                message_id=_new_msg_id("MITM"),
                sent_at_ms=_now_ms(),
            )
            return {
                "kind": kind,
                "attacker_active": True,
                "attacker_actor": f"MITM-INJECTOR ({device['device_id']})",
                "attempted_operation": (
                    f"Intercepted frame '{sensor_copy.message_id}' ({clean_level:.1f}%) and modified "
                    f"transmitted reading from {clean_level:.1f}% to {tamper_target:.1f}%."
                ),
                "attempted_value": tamper_target,
                "wire_preview": tampered_pkt.protection_info.protected_payload[:64],
                "packet": tampered_pkt.model_dump(),
                "sensor_copy": sensor_copy.model_dump(),
                "plaintext_accessible": False,
            }

        if kind == "replay_attack":
            replay_rec = get_latest_accepted_packet(conn, device_id=device["device_id"])
            if replay_rec is None or replay_rec["raw_packet"].get("security_mode") != active_mode:
                any_accepted = get_latest_accepted_packet(conn, device_id=None)
                if any_accepted is not None and any_accepted["raw_packet"].get("security_mode") == active_mode:
                    replay_rec = any_accepted
                else:
                    replay_rec = None

            if replay_rec is not None:
                replay_pkt = HydataPacket.model_validate(replay_rec["raw_packet"])
                orig_val = replay_rec.get("recovered_reading") or replay_rec.get("original_reading_sim") or clean_level
            else:
                stale_seq = max(0, int(device["last_accepted_seq"]))
                replay_pkt = provider.build_protected_packet(
                    device_id=device["device_id"],
                    cred_ref=device["cred_ref"],
                    secret_material=device["secret_material"],
                    message_id=_new_msg_id("STALE"),
                    sequence_number=stale_seq,
                    sent_at_ms=_now_ms() - 120000,
                    reading_type="water_level_pct",
                    water_level=clean_level,
                )
                orig_val = clean_level

            return {
                "kind": kind,
                "attacker_active": True,
                "attacker_actor": f"REPLAY-CACHE ({replay_pkt.device_id})",
                "attempted_operation": (
                    f"Resent previously captured packet '{replay_pkt.message_id}' "
                    f"(sequence #{replay_pkt.sequence_number}) to inject duplicate telemetry."
                ),
                "attempted_value": float(orig_val),
                "wire_preview": replay_pkt.protection_info.protected_payload[:64],
                "packet": replay_pkt.model_dump(),
                "sensor_copy": replay_pkt.model_dump(),
                "plaintext_accessible": False,
                "replay_orig_reading": float(orig_val),
            }

        if kind == "link_dropped":
            return {
                "kind": kind,
                "attacker_active": False,
                "attacker_actor": None,
                "attempted_operation": f"Device '{device['device_id']}' link interrupted; transmission dropped.",
                "attempted_value": None,
                "wire_preview": "[VIRTUAL LINK DISCONNECTED]",
                "packet": None,
                "sensor_copy": None,
                "plaintext_accessible": False,
            }

        # Legitimate protected delivery
        assert orig_pkt is not None
        return {
            "kind": "legitimate",
            "attacker_active": False,
            "attacker_actor": None,
            "attempted_operation": (
                f"No attacker interference succeeded; original frame '{orig_pkt.message_id}' "
                f"({clean_level:.1f}%) forwarded untouched to Security Gateway."
            ),
            "attempted_value": clean_level,
            "wire_preview": orig_pkt.protection_info.protected_payload[:64],
            "packet": orig_pkt.model_dump(),
            "sensor_copy": orig_pkt.model_dump(),
            "plaintext_accessible": False,
        }

    def execute_step(
        self,
        conn: sqlite3.Connection,
        *,
        session_id: str,
        step_index: int,
        phase: str = "full",
    ) -> SessionStepResponse:
        sess = get_simulation_session(conn, session_id)
        if sess is None:
            raise ValueError(f"Simulation session '{session_id}' not found.")

        step_plan: List[Dict[str, Any]] = sess["step_plan"]
        if step_index < 0 or step_index >= len(step_plan):
            raise ValueError(f"Invalid step_index {step_index} for session '{session_id}'.")

        step_desc = step_plan[step_index]
        artifacts: Dict[str, Any] = dict(sess["step_artifacts"])
        results: List[Dict[str, Any]] = list(sess["results"])
        clean_level = float(sess["original_reading"])
        tamper_target = float(sess["attempted_tamper_reading"])
        key = str(step_index)

        if key not in artifacts:
            artifacts[key] = self._prepare_artifact(conn, sess, step_desc)

        art = artifacts[key]
        kind = step_desc["kind"]

        # Phase 1: Interception preparation only (Gateway has NOT decided yet)
        if phase == "prepare_attack":
            update_simulation_session(
                conn=conn,
                session_id=session_id,
                step_artifacts=artifacts,
                results=results,
                status="RUNNING",
            )
            state = get_system_state(conn)
            sec_status, _ = compute_security_status(state)
            ctrl_status, _, _ = self.controller.sync_staleness_and_get_status(conn)
            return SessionStepResponse(
                session_id=session_id,
                step_index=step_index,
                step_id=step_desc["step_id"],
                kind=kind,
                phase="prepare_attack",
                title=step_desc["title"],
                attacker_active=bool(art["attacker_active"]),
                attacker_succeeded=bool(art.get("plaintext_accessible", False)),
                attacker_actor=art.get("attacker_actor"),
                attempted_operation=art["attempted_operation"],
                original_reading=clean_level,
                attempted_value=art.get("attempted_value"),
                wire_preview=art.get("wire_preview"),
                plaintext_accessible=art.get("plaintext_accessible"),
                security_status=sec_status,
                controller_status=ctrl_status,
                pump_status=state["motor_state"],
                event_trace={
                    "sensor_event": {
                        "title": "1. Sensor Generated",
                        "device_id": sess["device_id"],
                        "reading": clean_level,
                        "detail": f"Sensor prepared {clean_level:.1f}% packet.",
                    },
                    "transmission_event": {
                        "title": "2. Transmitting",
                        "wire_preview": art.get("wire_preview"),
                        "detail": "Packet entered communication conduit toward attacker interception tap.",
                    },
                    "interception_event": {
                        "title": "3. Attacker Interception",
                        "attacker_actor": art.get("attacker_actor"),
                        "operation": art["attempted_operation"],
                        "original_value": clean_level,
                        "attempted_value": art.get("attempted_value"),
                        "compromised": bool(art.get("plaintext_accessible", False)),
                    },
                },
                completed=False,
            )

        # Phase 2 / Full: Authoritative Security Gateway & Controller Verification
        state = get_system_state(conn)
        device = get_device_internal(conn, sess["device_id"])
        assert device is not None

        verification: Optional[GatewayVerificationResult] = None
        controller_decision: Optional[ControllerDecision] = None
        probe_result: Optional[AttackerProbeResult] = None
        log_id: Optional[int] = None

        if kind == "authentication_attack":
            rogue_pkt = HydataPacket.model_validate(art["packet"])
            sensor_copy = HydataPacket.model_validate(art["sensor_copy"])
            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=rogue_pkt,
                scenario_type="fake_device",
                original_reading_sim=clean_level,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="PROBE_A_IMPERSONATION",
                attack_event_type=step_desc["title"],
                event_summary=art["attempted_operation"],
                sensor_generated_packet=sensor_copy,
            )
            prevented = verification.overall_decision == "REJECTED"
            probe_result = AttackerProbeResult(
                category="authentication_impersonation",
                code="AUTH",
                title=step_desc["title"],
                device_involved="ROGUE-01",
                target_device_id=device["device_id"],
                attempted_action=art["attempted_operation"],
                original_value=clean_level,
                attempted_value=tamper_target,
                wire_preview=art["wire_preview"],
                plaintext_accessible=False,
                verification_result=verification,
                gateway_decision=verification.overall_decision,
                failed_checks=list(verification.failed_checks),
                prevented_or_blocked=prevented,
                status_label="ATTACK BLOCKED" if prevented else "ATTACK SUCCEEDED",
                detail=verification.rejection_reason or verification.authentication.detail,
                log_id=log_id,
                timestamp=utc_now_iso(),
                original_packet_snapshot=sensor_copy.model_dump(),
                modified_packet_snapshot=rogue_pkt.model_dump(),
            )

        elif kind == "encryption_attack":
            orig_pkt = HydataPacket.model_validate(art["packet"])
            plaintext_visible = bool(art.get("plaintext_accessible", False))
            prevented = not plaintext_visible
            fail_reason = art.get("decrypt_fail_reason", "HMAC/Ciphertext decryption key mismatch")
            gw_online = bool(state["gateway_online"])
            ver_healthy = bool(state["verification_service_healthy"])
            health_note = ""
            if not gw_online:
                health_note = " Gateway offline: fail-closed mode blocks ingestion."
            elif not ver_healthy:
                health_note = " Verification service degraded: gateway enforces fail-closed blocking."

            enc_detail = (
                f"Captured ciphertext uses {orig_pkt.protection_info.mode}; keyless decryption failed "
                f"({fail_reason}). Original reading hidden from sniffer.{health_note}"
                if prevented
                else "Attacker recovered plaintext reading directly from intercepted wire frame!"
            )

            # Only when running Custom Encryption Attack alone does this single step forward the protected packet to Gateway;
            # during Automatic Attack Sequence, original_packet is delivered in the final step so all 4 attacks finish first.
            if sess["preset"] == "custom_attack":
                log_id, verification, controller_decision = self.gateway.process_packet(
                    conn=conn,
                    packet=orig_pkt,
                    scenario_type="normal",
                    original_reading_sim=clean_level,
                    event_source="SIMULATED_ATTACK_ENGINE" if not prevented else "SIMULATED_NORMAL_SENSOR",
                    attack_rule_id="PROBE_B_SNIFFER_BLOCKED",
                    attack_event_type="Encryption Attack — Passive Sniffer Prevented",
                    event_summary=(
                        f"{art['attacker_actor']} intercepted protected frame '{orig_pkt.message_id}' but failed decryption; "
                        f"gateway independently verified confidentiality & accepted {clean_level:.1f}%."
                    ),
                    sensor_generated_packet=orig_pkt,
                )

            probe_result = AttackerProbeResult(
                category="encryption_interception",
                code="ENC",
                title=step_desc["title"],
                device_involved=art["attacker_actor"],
                target_device_id=device["device_id"],
                attempted_action=art["attempted_operation"],
                original_value=clean_level,
                attempted_value=None,
                wire_preview=art["wire_preview"],
                plaintext_accessible=plaintext_visible,
                verification_result=verification,
                gateway_decision="CIPHERTEXT_CONFIDENTIAL" if prevented else "PLAINTEXT_EXPOSED",
                failed_checks=[] if prevented else ["encryption"],
                prevented_or_blocked=prevented,
                status_label="ATTACK PREVENTED" if prevented else "ATTACK DETECTED",
                detail=enc_detail,
                log_id=log_id,
                timestamp=utc_now_iso(),
                original_packet_snapshot=orig_pkt.model_dump(),
                intercepted_packet_snapshot={
                    "channel": "SENSOR -> ATTACKER_INTERCEPTION",
                    "device_id": orig_pkt.device_id,
                    "message_id": orig_pkt.message_id,
                    "sequence_number": orig_pkt.sequence_number,
                    "protection_mode": orig_pkt.protection_info.mode,
                    "nonce": orig_pkt.protection_info.nonce,
                    "protected_payload": orig_pkt.protection_info.protected_payload,
                    "key_material_exposed": False,
                    "attacker_recovered_plaintext": art.get("recovered_attempt"),
                    "plaintext_accessible": plaintext_visible,
                },
            )

        elif kind == "integrity_attack":
            tampered_pkt = HydataPacket.model_validate(art["packet"])
            sensor_copy = HydataPacket.model_validate(art["sensor_copy"])
            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=tampered_pkt,
                scenario_type="modified_reading",
                original_reading_sim=clean_level,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="PROBE_C_TAMPER",
                attack_event_type=step_desc["title"],
                event_summary=art["attempted_operation"],
                sensor_generated_packet=sensor_copy,
            )
            prevented = verification.overall_decision == "REJECTED"
            probe_result = AttackerProbeResult(
                category="integrity_modification",
                code="INT",
                title=step_desc["title"],
                device_involved=art["attacker_actor"],
                target_device_id=device["device_id"],
                attempted_action=art["attempted_operation"],
                original_value=clean_level,
                attempted_value=tamper_target,
                wire_preview=art["wire_preview"],
                plaintext_accessible=False,
                verification_result=verification,
                gateway_decision=verification.overall_decision,
                failed_checks=list(verification.failed_checks),
                prevented_or_blocked=prevented,
                status_label="PACKET REJECTED" if prevented else "ATTACK SUCCEEDED",
                detail=verification.rejection_reason or verification.integrity.detail,
                log_id=log_id,
                timestamp=utc_now_iso(),
                original_packet_snapshot=sensor_copy.model_dump(),
                modified_packet_snapshot=tampered_pkt.model_dump(),
            )

        elif kind == "replay_attack":
            replay_pkt = HydataPacket.model_validate(art["packet"])
            replay_orig = art.get("replay_orig_reading", clean_level)
            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=replay_pkt,
                scenario_type="replay",
                original_reading_sim=replay_orig,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="PROBE_D_REPLAY",
                attack_event_type=step_desc["title"],
                event_summary=art["attempted_operation"],
                sensor_generated_packet=replay_pkt,
            )
            prevented = verification.overall_decision == "REJECTED"
            probe_result = AttackerProbeResult(
                category="replay_attack",
                code="REPLAY",
                title=step_desc["title"],
                device_involved=art["attacker_actor"],
                target_device_id=replay_pkt.device_id,
                attempted_action=art["attempted_operation"],
                original_value=replay_orig,
                attempted_value=replay_orig,
                wire_preview=art["wire_preview"],
                plaintext_accessible=False,
                verification_result=verification,
                gateway_decision=verification.overall_decision,
                failed_checks=list(verification.failed_checks),
                prevented_or_blocked=prevented,
                status_label="ATTACK BLOCKED" if prevented else "ATTACK SUCCEEDED",
                detail=verification.rejection_reason or verification.replay_check.detail,
                log_id=log_id,
                timestamp=utc_now_iso(),
                original_packet_snapshot=replay_pkt.model_dump(),
                modified_packet_snapshot=replay_pkt.model_dump(),
            )

        elif kind == "link_dropped":
            mark_device_rejected(conn, sess["device_id"])
            reason = (
                f"Connection interruption: sensor '{sess['device_id']}' is DISCONNECTED; "
                f"reading {clean_level:.1f}% dropped at virtual link before reaching gateway."
            )
            controller_decision = self.controller.build_untouched_decision(conn, reason=reason, mark_blocked=False)

        else:
            # Legitimate protected delivery
            orig_pkt = HydataPacket.model_validate(art["packet"])
            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=orig_pkt,
                scenario_type="normal",
                original_reading_sim=clean_level,
                event_source="SIMULATED_NORMAL_SENSOR",
                attack_rule_id="ORIGINAL_SENSOR_PACKET"
                if sess["preset"] == "automatic_attack_sequence"
                else "NORMAL_TRANSMISSION",
                attack_event_type="Protected Sensor Frame Delivery"
                if sess["preset"] == "automatic_attack_sequence"
                else "Normal Transmission",
                event_summary=(
                    f"Original protected packet '{orig_pkt.message_id}' ({clean_level:.1f}%) "
                    f"from '{sess['device_id']}' verified independently by Security Gateway."
                ),
                sensor_generated_packet=orig_pkt,
            )

        latest_state = get_system_state(conn)
        sec_status, _ = compute_security_status(latest_state)
        ctrl_status, ctrl_reason, _ = self.controller.sync_staleness_and_get_status(conn)
        if controller_decision is None:
            controller_decision = ControllerDecision(
                executed=False,
                controller_status=ctrl_status,
                previous_motor_state=latest_state["motor_state"],
                new_motor_state=latest_state["motor_state"],
                accepted_water_level=latest_state["current_water_level"],
                reason=ctrl_reason,
            )

        decision_label = (
            verification.overall_decision
            if verification is not None
            else (
                "PREVENTED"
                if (probe_result and probe_result.prevented_or_blocked)
                else "DROPPED"
            )
        )

        event_trace = {
            "sensor_event": {
                "title": "1. Sensor-Generated Event",
                "device_id": sess["device_id"],
                "reading": clean_level,
                "sequence_number": HydataPacket.model_validate(art["sensor_copy"]).sequence_number
                if art.get("sensor_copy")
                else None,
                "message_id": HydataPacket.model_validate(art["sensor_copy"]).message_id
                if art.get("sensor_copy")
                else None,
                "detail": f"Configured reading {clean_level:.1f}% prepared on '{sess['device_id']}'.",
            },
            "transmission_event": {
                "title": "2. Transmission Event",
                "wire_preview": art.get("wire_preview"),
                "detail": (
                    "Virtual link offline."
                    if kind == "link_dropped"
                    else f"Protected wire frame entered channel ({kind.replace('_', ' ')})."
                ),
            },
            "interception_event": {
                "title": "3. Attacker Interception Event",
                "attacker_actor": art.get("attacker_actor") or "None (Clear Channel)",
                "operation": art["attempted_operation"],
                "original_value": clean_level,
                "attempted_value": art.get("attempted_value"),
                "compromised": bool(probe_result and not probe_result.prevented_or_blocked),
            },
            "gateway_event": {
                "title": "4. Gateway Verification Event",
                "auth_status": verification.authentication.status if verification else "N/A",
                "encryption_status": (
                    verification.encryption.status
                    if verification
                    else ("PASS" if (probe_result and probe_result.prevented_or_blocked) else "FAIL")
                ),
                "integrity_status": verification.integrity.status if verification else "N/A",
                "replay_status": verification.replay_check.status if verification else "N/A",
                "decision": decision_label,
                "reason": (
                    (verification.rejection_reason if verification else None)
                    or (probe_result.detail if probe_result else None)
                    or "All mandatory checks (Authentication, Encryption, Integrity, Replay) passed."
                ),
            },
            "controller_event": {
                "title": "5. Controller Response",
                "executed": controller_decision.executed,
                "controller_status": ctrl_status,
                "pump_status": latest_state["motor_state"],
                "reason": controller_decision.reason,
            },
            "final_decision": {
                "decision": decision_label,
                "headline": (
                    probe_result.detail
                    if probe_result
                    else (verification.rejection_reason if verification and verification.rejection_reason else controller_decision.reason)
                ),
                "accepted_reading": latest_state["current_water_level"],
            },
        }

        step_record = {
            "step_index": step_index,
            "step_id": step_desc["step_id"],
            "kind": kind,
            "title": step_desc["title"],
            "decision": decision_label,
            "log_id": log_id,
            "probe": probe_result.model_dump() if probe_result else None,
            "verification": verification.model_dump() if verification else None,
            "controller_decision": controller_decision.model_dump(),
            "event_trace": event_trace,
        }
        # Replace if re-run for same step_index
        results = [r for r in results if r["step_index"] != step_index]
        results.append(step_record)
        results.sort(key=lambda r: r["step_index"])

        is_last = step_index == len(step_plan) - 1
        session_summary: Optional[Dict[str, Any]] = None
        interception_run_resp: Optional[InterceptionPipelineResponse] = None

        if is_last:
            probe_dicts = [r["probe"] for r in results if r["probe"] is not None]
            blocked_probes = sum(1 for p in probe_dicts if p.get("prevented_or_blocked"))
            legit_steps = [r for r in results if r["kind"] == "legitimate"]
            accepted_packets = sum(
                1 for r in results if (r.get("verification") or {}).get("overall_decision") == "ACCEPTED"
            )
            rejected_packets = sum(
                1 for r in results if (r.get("verification") or {}).get("overall_decision") == "REJECTED"
            )
            orig_ver = legit_steps[-1]["verification"] if legit_steps else (results[-1].get("verification") or None)
            orig_accepted = (
                (orig_ver or {}).get("overall_decision") == "ACCEPTED"
                if legit_steps or sess["custom_attack_type"] == "encryption_attack"
                else False
            )

            if sess["preset"] == "normal_transmission":
                headline = (
                    f"Normal Transmission complete: original {clean_level:.1f}% frame passed all 4 gateway checks and was ACCEPTED."
                    if orig_accepted
                    else f"Transmission {results[-1]['decision']}: {event_trace['final_decision']['headline']}"
                )
            elif sess["preset"] == "automatic_attack_sequence":
                headline = (
                    f"Automatic Attack Sequence finished: {blocked_probes}/{len(probe_dicts)} attack probes blocked/prevented; "
                    f"immutable original {clean_level:.1f}% reading independently {'ACCEPTED' if orig_accepted else 'REJECTED'}."
                )
            else:
                headline = (
                    f"Custom {step_desc['title']} finished: {event_trace['final_decision']['headline']}"
                )

            session_summary = {
                "preset": sess["preset"],
                "custom_attack_type": sess["custom_attack_type"],
                "legitimate_reading": clean_level,
                "attempted_tamper_reading": tamper_target,
                "legitimate_accepted": orig_accepted,
                "total_attacks": len(probe_dicts),
                "blocked_attacks": blocked_probes,
                "accepted_packets": accepted_packets,
                "rejected_packets": rejected_packets,
                "trusted_water_level": latest_state["current_water_level"],
                "security_status": sec_status,
                "controller_status": ctrl_status,
                "pump_status": latest_state["motor_state"],
                "headline": headline,
            }

            if probe_dicts:
                legit_log_id = legit_steps[-1]["log_id"] if legit_steps else log_id
                orig_decision_str = (orig_ver or {}).get("overall_decision", results[-1]["decision"])
                run_id = insert_interception_run(
                    conn,
                    device_id=sess["device_id"],
                    original_reading=clean_level,
                    attempted_tamper_reading=tamper_target,
                    original_log_id=legit_log_id,
                    original_decision=orig_decision_str,
                    original_packet=sess["original_packet"],
                    original_verification=orig_ver,
                    controller_decision=controller_decision.model_dump(),
                    probes=probe_dicts,
                    summary={
                        "total_probes": len(probe_dicts),
                        "blocked_probes": blocked_probes,
                        "original_accepted": orig_accepted,
                        "headline": headline,
                        "security_status": sec_status,
                        "controller_status": ctrl_status,
                        "pump_status": latest_state["motor_state"],
                    },
                )
                interception_run_resp = InterceptionPipelineResponse(
                    run_id=run_id,
                    device_id=sess["device_id"],
                    transport_delivered=(kind != "link_dropped"),
                    original_reading=clean_level,
                    attempted_tamper_reading=tamper_target,
                    original_log_id=legit_log_id,
                    original_packet=HydataPacket.model_validate(sess["original_packet"]) if sess["original_packet"] else None,
                    original_verification=GatewayVerificationResult.model_validate(orig_ver) if orig_ver else None,
                    controller_decision=controller_decision,
                    probes=[AttackerProbeResult.model_validate(p) for p in probe_dicts],
                    security_status=sec_status,
                    controller_status=ctrl_status,
                    pump_status=latest_state["motor_state"],
                    summary=session_summary,
                    created_at=utc_now_iso(),
                )

        update_simulation_session(
            conn=conn,
            session_id=session_id,
            step_artifacts=artifacts,
            results=results,
            status="COMPLETED" if is_last else "RUNNING",
        )

        # Ensure caller can fetch message detail cleanly if log_id was created
        if log_id is not None:
            _ = get_message_log_by_id(conn, log_id)

        return SessionStepResponse(
            session_id=session_id,
            step_index=step_index,
            step_id=step_desc["step_id"],
            kind=kind,
            phase=phase,
            title=step_desc["title"],
            attacker_active=bool(art["attacker_active"]),
            attacker_succeeded=bool(probe_result and not probe_result.prevented_or_blocked),
            attacker_actor=art.get("attacker_actor"),
            attempted_operation=art["attempted_operation"],
            original_reading=clean_level,
            attempted_value=art.get("attempted_value"),
            wire_preview=art.get("wire_preview"),
            plaintext_accessible=art.get("plaintext_accessible"),
            probe_result=probe_result,
            verification=verification,
            controller_decision=controller_decision,
            log_id=log_id,
            security_status=sec_status,
            controller_status=ctrl_status,
            pump_status=latest_state["motor_state"],
            event_trace=event_trace,
            completed=is_last,
            session_summary=session_summary,
            interception_run=interception_run_resp,
        )

    def run_preset_blocking(
        self,
        conn: sqlite3.Connection,
        req: SessionStartRequest,
    ) -> Dict[str, Any]:
        """Execute an entire preset sequentially on the backend (useful for automated tests/API callers)."""
        started = self.start_session(conn, req)
        step_responses: List[Dict[str, Any]] = []
        for s in started.steps:
            resp = self.execute_step(
                conn,
                session_id=started.session_id,
                step_index=s.index,
                phase="full",
            )
            step_responses.append(resp.model_dump())
        return {
            "session": started.model_dump(),
            "steps": step_responses,
            "final": step_responses[-1] if step_responses else None,
        }
