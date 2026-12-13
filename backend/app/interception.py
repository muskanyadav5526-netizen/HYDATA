from __future__ import annotations

import binascii
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.controller import TankController, compute_security_status
from app.database import (
    get_device_internal,
    get_latest_accepted_packet,
    get_system_state,
    insert_interception_run,
    mark_device_rejected,
    set_controller_blocked,
    utc_now_iso,
)
from app.gateway import SecurityGateway
from app.models import (
    AttackerProbeResult,
    GatewayVerificationResult,
    HydataPacket,
    InterceptionPipelineResponse,
)
from app.security import get_security_provider


def _new_msg_id(prefix: str = "MSG") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


def _now_ms() -> int:
    return int(time.time() * 1000)


def _compute_tamper_target(base_level: float, explicit_target: Optional[float]) -> float:
    if explicit_target is not None and abs(float(explicit_target) - base_level) >= 0.01:
        return round(float(explicit_target), 1)
    return 90.0 if abs(base_level - 90.0) >= 0.5 else 15.0


def _build_tampered_ciphertext_packet(
    provider: Any,
    device: Dict[str, Any],
    base_level: float,
    tampered_level: float,
    sequence_number: int,
    message_id: str,
    sent_at_ms: int,
) -> Tuple[HydataPacket, HydataPacket]:
    """Create a protected packet for `base_level`, then alter wire ciphertext bytes to `tampered_level`."""
    sensor_pkt = provider.build_protected_packet(
        device_id=device["device_id"],
        cred_ref=device["cred_ref"],
        secret_material=device["secret_material"],
        message_id=message_id,
        sequence_number=sequence_number,
        sent_at_ms=sent_at_ms,
        reading_type="water_level_pct",
        water_level=base_level,
    )
    orig_canonical = provider.format_canonical_payload(
        device_id=device["device_id"],
        message_id=message_id,
        sequence_number=sequence_number,
        reading_type="water_level_pct",
        water_level=base_level,
        sent_at_ms=sent_at_ms,
    )
    old_str = f"{base_level:06.2f}".encode("ascii")
    new_str = f"{tampered_level:06.2f}".encode("ascii")
    marker = b'"level":"' + old_str + b'"'
    pos = orig_canonical.index(marker) + len(b'"level":"')

    cipher_bytes = bytearray(binascii.unhexlify(sensor_pkt.protection_info.protected_payload))
    for i in range(len(old_str)):
        cipher_bytes[pos + i] ^= old_str[i] ^ new_str[i]

    tampered_pkt = HydataPacket.model_validate(sensor_pkt.model_dump())
    tampered_pkt.protection_info.protected_payload = binascii.hexlify(bytes(cipher_bytes)).decode("ascii")
    return sensor_pkt, tampered_pkt


class AttackerInterceptionEngine:
    """Executes real multi-vector attacker probes between virtual sensor transmission and Security Gateway."""

    def __init__(self, gateway: Optional[SecurityGateway] = None) -> None:
        self.gateway = gateway or SecurityGateway()
        self.controller: TankController = self.gateway.controller

    def _run_auth_probe(
        self,
        conn: Any,
        provider: Any,
        target_device: Dict[str, Any],
        original_packet: HydataPacket,
        water_level: float,
        tamper_target: float,
        next_seq: int,
    ) -> AttackerProbeResult:
        rogue_id = "ROGUE-01"
        rogue_packet = provider.build_protected_packet(
            device_id=rogue_id,
            cred_ref="CRED-ROGUE-01",
            secret_material="attacker-rogue-unregistered-key",
            message_id=_new_msg_id("ROGUE"),
            sequence_number=next_seq,
            sent_at_ms=_now_ms(),
            reading_type="water_level_pct",
            water_level=tamper_target,
        )
        log_id, verification, _ = self.gateway.process_packet(
            conn=conn,
            packet=rogue_packet,
            scenario_type="fake_device",
            original_reading_sim=water_level,
            event_source="SIMULATED_ATTACK_ENGINE",
            attack_rule_id="PROBE_A_IMPERSONATION",
            attack_event_type="Authentication Attack — Device Impersonation",
            event_summary=(
                f"Unauthorized identity '{rogue_id}' impersonating '{target_device['device_id']}' "
                f"submitted {tamper_target:.1f}% reading."
            ),
            sensor_generated_packet=original_packet,
        )
        prevented = verification.overall_decision == "REJECTED"
        detail = (
            verification.rejection_reason
            or verification.authentication.detail
        )
        return AttackerProbeResult(
            category="authentication_impersonation",
            code="AUTH",
            title="Authentication Attack — Device Impersonation",
            device_involved=rogue_id,
            target_device_id=target_device["device_id"],
            attempted_action=(
                f"Rogue sensor '{rogue_id}' impersonated '{target_device['device_id']}' "
                f"using forged credential 'CRED-ROGUE-01' and bogus value {tamper_target:.1f}%."
            ),
            original_value=water_level,
            attempted_value=tamper_target,
            wire_preview=rogue_packet.protection_info.protected_payload[:64],
            plaintext_accessible=False,
            verification_result=verification,
            gateway_decision=verification.overall_decision,
            failed_checks=list(verification.failed_checks),
            prevented_or_blocked=prevented,
            status_label="ATTACK BLOCKED" if prevented else "ATTACK SUCCEEDED",
            detail=detail,
            log_id=log_id,
            timestamp=utc_now_iso(),
            original_packet_snapshot=original_packet.model_dump(),
            modified_packet_snapshot=rogue_packet.model_dump(),
        )

    def _run_encryption_probe(
        self,
        provider: Any,
        state: Dict[str, Any],
        device: Dict[str, Any],
        original_packet: HydataPacket,
        water_level: float,
    ) -> AttackerProbeResult:
        # Simulate passive sniffer attempting decryption without the provisioned device key
        attempt = provider.decrypt_and_verify_protection(
            original_packet,
            secret_material="attacker-wrong-decryption-key",
        )
        wire_hex = original_packet.protection_info.protected_payload
        raw_marker = f"{water_level:06.2f}"
        plaintext_visible = (
            bool(attempt.success)
            or bool(attempt.is_plaintext_leak)
            or (raw_marker in wire_hex)
            or wire_hex.lstrip().startswith("{")
        )
        prevented = not plaintext_visible
        wire_preview = f"{wire_hex[:64]}..." if len(wire_hex) > 64 else wire_hex
        gw_online = bool(state["gateway_online"])
        ver_healthy = bool(state["verification_service_healthy"])
        health_note = ""
        if not gw_online:
            health_note = " Gateway offline: fail-closed mode also blocks ingestion."
        elif not ver_healthy:
            health_note = " Verification service degraded: gateway enforces fail-closed blocking."

        detail = (
            f"Captured wire packet uses {original_packet.protection_info.mode} ciphertext; "
            f"keyless decryption failed ({attempt.reason}). Original reading remains hidden from sniffer."
            f"{health_note}"
        ) if prevented else "Attacker recovered plaintext reading directly from intercepted wire packet!"

        intercept_snapshot = {
            "channel": "SENSOR -> ATTACKER_INTERCEPTION",
            "device_id": original_packet.device_id,
            "message_id": original_packet.message_id,
            "sequence_number": original_packet.sequence_number,
            "protection_mode": original_packet.protection_info.mode,
            "nonce": original_packet.protection_info.nonce,
            "protected_payload": wire_hex,
            "key_material_exposed": False,
            "attacker_recovered_plaintext": attempt.water_level if plaintext_visible else None,
            "plaintext_accessible": plaintext_visible,
        }
        return AttackerProbeResult(
            category="encryption_interception",
            code="ENC",
            title="Encryption Attack — Packet Interception",
            device_involved=f"SNIFFER-TAP ({device['device_id']} link)",
            target_device_id=device["device_id"],
            attempted_action=(
                f"Passively intercepted protected frame '{original_packet.message_id}' "
                f"and attempted recovery without device decryption secret."
            ),
            original_value=water_level,
            attempted_value=None,
            wire_preview=wire_preview,
            plaintext_accessible=plaintext_visible,
            verification_result=None,
            gateway_decision="CIPHERTEXT_CONFIDENTIAL" if prevented else "PLAINTEXT_EXPOSED",
            failed_checks=[] if prevented else ["encryption"],
            prevented_or_blocked=prevented,
            status_label="ATTACK PREVENTED" if prevented else "ATTACK DETECTED",
            detail=detail,
            log_id=None,
            timestamp=utc_now_iso(),
            original_packet_snapshot=original_packet.model_dump(),
            intercepted_packet_snapshot=intercept_snapshot,
        )

    def _run_integrity_probe(
        self,
        conn: Any,
        provider: Any,
        device: Dict[str, Any],
        water_level: float,
        tamper_target: float,
        next_seq: int,
    ) -> AttackerProbeResult:
        sensor_copy, tampered_packet = _build_tampered_ciphertext_packet(
            provider=provider,
            device=device,
            base_level=water_level,
            tampered_level=tamper_target,
            sequence_number=next_seq,
            message_id=_new_msg_id("MITM"),
            sent_at_ms=_now_ms(),
        )
        log_id, verification, _ = self.gateway.process_packet(
            conn=conn,
            packet=tampered_packet,
            scenario_type="modified_reading",
            original_reading_sim=water_level,
            event_source="SIMULATED_ATTACK_ENGINE",
            attack_rule_id="PROBE_C_TAMPER",
            attack_event_type="Integrity Attack — Payload Modification",
            event_summary=(
                f"Attacker intercepted '{sensor_copy.message_id}' and altered payload "
                f"{water_level:.1f}% -> {tamper_target:.1f}% without valid integrity tag."
            ),
            sensor_generated_packet=sensor_copy,
        )
        prevented = verification.overall_decision == "REJECTED"
        detail = (
            verification.rejection_reason
            or verification.integrity.detail
        )
        return AttackerProbeResult(
            category="integrity_modification",
            code="INT",
            title="Integrity Attack — Payload Modification",
            device_involved=f"MITM-INJECTOR ({device['device_id']})",
            target_device_id=device["device_id"],
            attempted_action=(
                f"Modified transmitted payload reading from {water_level:.1f}% to {tamper_target:.1f}% "
                f"using ciphertext byte perturbation."
            ),
            original_value=water_level,
            attempted_value=tamper_target,
            wire_preview=tampered_packet.protection_info.protected_payload[:64],
            plaintext_accessible=False,
            verification_result=verification,
            gateway_decision=verification.overall_decision,
            failed_checks=list(verification.failed_checks),
            prevented_or_blocked=prevented,
            status_label="PACKET REJECTED" if prevented else "ATTACK SUCCEEDED",
            detail=detail,
            log_id=log_id,
            timestamp=utc_now_iso(),
            original_packet_snapshot=sensor_copy.model_dump(),
            modified_packet_snapshot=tampered_packet.model_dump(),
        )

    def _run_replay_probe(
        self,
        conn: Any,
        replay_pkt: HydataPacket,
        replay_orig_reading: Optional[float],
    ) -> AttackerProbeResult:
        log_id, verification, _ = self.gateway.process_packet(
            conn=conn,
            packet=replay_pkt,
            scenario_type="replay",
            original_reading_sim=replay_orig_reading,
            event_source="SIMULATED_ATTACK_ENGINE",
            attack_rule_id="PROBE_D_REPLAY",
            attack_event_type="Replay Attack — Stale Packet Resend",
            event_summary=(
                f"Attacker captured previously accepted packet '{replay_pkt.message_id}' "
                f"(seq #{replay_pkt.sequence_number}) and replayed it to gateway."
            ),
            sensor_generated_packet=replay_pkt,
        )
        prevented = verification.overall_decision == "REJECTED"
        detail = (
            verification.rejection_reason
            or verification.replay_check.detail
        )
        return AttackerProbeResult(
            category="replay_attack",
            code="REPLAY",
            title="Replay Attack — Captured Packet Resend",
            device_involved=f"REPLAY-CACHE ({replay_pkt.device_id})",
            target_device_id=replay_pkt.device_id,
            attempted_action=(
                f"Resent previously accepted message '{replay_pkt.message_id}' "
                f"(sequence #{replay_pkt.sequence_number}) to inject duplicate data."
            ),
            original_value=replay_orig_reading,
            attempted_value=replay_orig_reading,
            wire_preview=replay_pkt.protection_info.protected_payload[:64],
            plaintext_accessible=False,
            verification_result=verification,
            gateway_decision=verification.overall_decision,
            failed_checks=list(verification.failed_checks),
            prevented_or_blocked=prevented,
            status_label="ATTACK BLOCKED" if prevented else "ATTACK SUCCEEDED",
            detail=detail,
            log_id=log_id,
            timestamp=utc_now_iso(),
            original_packet_snapshot=replay_pkt.model_dump(),
            modified_packet_snapshot=replay_pkt.model_dump(),
        )

    def execute_pipeline(
        self,
        conn: Any,
        device_id: str,
        water_level: float,
        attempted_tamper_reading: Optional[float] = None,
    ) -> InterceptionPipelineResponse:
        device = get_device_internal(conn, device_id)
        if device is None:
            raise ValueError(f"Unknown virtual device '{device_id}'. Register it before transmitting.")

        state = get_system_state(conn)
        active_mode = state["security_mode"]
        provider = get_security_provider(active_mode)
        clean_level = round(float(water_level), 1)
        tamper_target = _compute_tamper_target(clean_level, attempted_tamper_reading)
        next_seq = int(device["last_accepted_seq"]) + 1
        created_at = utc_now_iso()

        if device["status"] == "DISCONNECTED":
            mark_device_rejected(conn, device_id)
            reason = (
                f"Connection interruption: sensor '{device_id}' is DISCONNECTED; "
                f"reading {clean_level:.1f}% never entered transmission channel."
            )
            decision = self.controller.build_untouched_decision(conn, reason=reason, mark_blocked=False)
            latest_state = get_system_state(conn)
            sec_status, _ = compute_security_status(latest_state)
            summary = {
                "total_probes": 0,
                "blocked_probes": 0,
                "original_accepted": False,
                "headline": reason,
            }
            run_id = insert_interception_run(
                conn,
                device_id=device_id,
                original_reading=clean_level,
                attempted_tamper_reading=tamper_target,
                original_log_id=None,
                original_decision="DROPPED_OFFLINE",
                original_packet=None,
                original_verification=None,
                controller_decision=decision.model_dump(),
                probes=[],
                summary=summary,
                created_at=created_at,
            )
            return InterceptionPipelineResponse(
                run_id=run_id,
                device_id=device_id,
                transport_delivered=False,
                original_reading=clean_level,
                attempted_tamper_reading=tamper_target,
                original_log_id=None,
                original_packet=None,
                original_verification=None,
                controller_decision=decision,
                probes=[],
                security_status=sec_status,
                controller_status=decision.controller_status,
                pump_status=decision.new_motor_state,
                summary=summary,
                created_at=created_at,
            )

        # Build the legitimate protected sensor reading BEFORE interception probes execute
        original_packet = provider.build_protected_packet(
            device_id=device["device_id"],
            cred_ref=device["cred_ref"],
            secret_material=device["secret_material"],
            message_id=_new_msg_id("MSG"),
            sequence_number=next_seq,
            sent_at_ms=_now_ms(),
            reading_type="water_level_pct",
            water_level=clean_level,
        )

        # Find an existing accepted packet matching current security mode for Replay Probe D
        replay_record = get_latest_accepted_packet(conn, device_id=device_id)
        if replay_record is None or replay_record["raw_packet"].get("security_mode") != active_mode:
            any_accepted = get_latest_accepted_packet(conn, device_id=None)
            if any_accepted is not None and any_accepted["raw_packet"].get("security_mode") == active_mode:
                replay_record = any_accepted
            else:
                replay_record = None

        probe_a = self._run_auth_probe(
            conn=conn,
            provider=provider,
            target_device=device,
            original_packet=original_packet,
            water_level=clean_level,
            tamper_target=tamper_target,
            next_seq=next_seq,
        )
        probe_b = self._run_encryption_probe(
            provider=provider,
            state=state,
            device=device,
            original_packet=original_packet,
            water_level=clean_level,
        )
        probe_c = self._run_integrity_probe(
            conn=conn,
            provider=provider,
            device=device,
            water_level=clean_level,
            tamper_target=tamper_target,
            next_seq=next_seq,
        )

        orig_log_id: Optional[int] = None
        orig_verification: Optional[GatewayVerificationResult] = None
        controller_decision = None

        if replay_record is not None:
            replay_pkt = HydataPacket.model_validate(replay_record["raw_packet"])
            replay_orig_reading = replay_record.get("recovered_reading") or replay_record.get("original_reading_sim")
            probe_d = self._run_replay_probe(conn=conn, replay_pkt=replay_pkt, replay_orig_reading=replay_orig_reading)

            # Gateway now independently verifies the genuine original sensor packet
            orig_log_id, orig_verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=original_packet,
                scenario_type="normal",
                original_reading_sim=clean_level,
                event_source="SIMULATED_NORMAL_SENSOR",
                attack_rule_id="ORIGINAL_SENSOR_PACKET",
                attack_event_type="Legitimate Sensor Transmission",
                event_summary=(
                    f"Original protected packet '{original_packet.message_id}' ({clean_level:.1f}%) "
                    f"from '{device_id}' evaluated independently by Security Gateway."
                ),
                sensor_generated_packet=original_packet,
            )
        else:
            # No prior accepted packet existed yet (e.g. unseeded fresh DB): verify original first,
            # then attempt replay of that exact accepted packet so Probe D still exercises gateway replay checks.
            orig_log_id, orig_verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=original_packet,
                scenario_type="normal",
                original_reading_sim=clean_level,
                event_source="SIMULATED_NORMAL_SENSOR",
                attack_rule_id="ORIGINAL_SENSOR_PACKET",
                attack_event_type="Legitimate Sensor Transmission",
                event_summary=(
                    f"Original protected packet '{original_packet.message_id}' ({clean_level:.1f}%) "
                    f"from '{device_id}' evaluated independently by Security Gateway."
                ),
                sensor_generated_packet=original_packet,
            )
            probe_d = self._run_replay_probe(
                conn=conn,
                replay_pkt=original_packet,
                replay_orig_reading=clean_level,
            )
            # If the legitimate reading itself was accepted by the controller, do not leave the
            # transient replay probe marking the controller BLOCKED against the valid accepted reading.
            if orig_verification.overall_decision == "ACCEPTED":
                set_controller_blocked(conn, False, None)
                ctrl_status, _, _ = self.controller.sync_staleness_and_get_status(conn)
                controller_decision.controller_status = ctrl_status

        assert orig_verification is not None and controller_decision is not None
        probes: List[AttackerProbeResult] = [probe_a, probe_b, probe_c, probe_d]

        latest_state = get_system_state(conn)
        sec_status, _ = compute_security_status(latest_state)
        ctrl_status, _, _ = self.controller.sync_staleness_and_get_status(conn)
        controller_decision.controller_status = ctrl_status

        blocked_count = sum(1 for p in probes if p.prevented_or_blocked)
        orig_accepted = orig_verification.overall_decision == "ACCEPTED"
        headline = (
            f"All {blocked_count}/{len(probes)} attacker probes blocked/prevented; "
            f"original {clean_level:.1f}% packet ACCEPTED independently by gateway."
            if orig_accepted
            else (
                f"Attacker probes blocked ({blocked_count}/{len(probes)}), and original "
                f"{clean_level:.1f}% packet REJECTED ({orig_verification.rejection_reason})."
            )
        )
        summary = {
            "total_probes": len(probes),
            "blocked_probes": blocked_count,
            "original_accepted": orig_accepted,
            "headline": headline,
            "security_status": sec_status,
            "controller_status": ctrl_status,
            "pump_status": latest_state["motor_state"],
        }

        run_id = insert_interception_run(
            conn,
            device_id=device_id,
            original_reading=clean_level,
            attempted_tamper_reading=tamper_target,
            original_log_id=orig_log_id,
            original_decision=orig_verification.overall_decision,
            original_packet=original_packet.model_dump(),
            original_verification=orig_verification.model_dump(),
            controller_decision=controller_decision.model_dump(),
            probes=[p.model_dump() for p in probes],
            summary=summary,
            created_at=created_at,
        )

        return InterceptionPipelineResponse(
            run_id=run_id,
            device_id=device_id,
            transport_delivered=True,
            original_reading=clean_level,
            attempted_tamper_reading=tamper_target,
            original_log_id=orig_log_id,
            original_packet=original_packet,
            original_verification=orig_verification,
            controller_decision=controller_decision,
            probes=probes,
            security_status=sec_status,
            controller_status=ctrl_status,
            pump_status=latest_state["motor_state"],
            summary=summary,
            created_at=created_at,
        )
