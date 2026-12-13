from __future__ import annotations

import binascii
import json
import os
import random
import sqlite3
import time
import uuid
from typing import Any, Dict, List, Optional

from app.controller import TankController
from app.database import (
    create_tables,
    ensure_default_state_and_devices,
    get_device_internal,
    get_gateway_keys,
    get_latest_accepted_packet,
    get_system_state,
    insert_message_log,
    mark_device_rejected,
    set_device_connection_status,
)
from app.gateway import SecurityGateway
from app.models import (
    AuthInfo,
    HydataPacket,
    ConnectionCycleResponse,
    IntegrityInfo,
    ProtectionInfo,
    SimulationRunRequest,
    SimulationRunResponse,
)
from app.security import get_security_provider


def _new_message_id(prefix: str = "MSG") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


def _now_ms() -> int:
    return int(time.time() * 1000)


def _random_nonce_hex() -> str:
    return binascii.hexlify(os.urandom(16)).decode("ascii")


def initialize_database_with_seed(
    conn: sqlite3.Connection,
    seed_demo_data: bool = True,
) -> None:
    create_tables(conn)
    ensure_default_state_and_devices(conn)
    if seed_demo_data:
        count = conn.execute("SELECT COUNT(*) FROM message_logs").fetchone()[0]
        if count == 0:
            sim = HydataSimulator()
            sim.run_simulation(
                conn,
                SimulationRunRequest(
                    device_id="TANK-SENSOR-01",
                    water_level=68.0,
                    scenario="normal",
                ),
            )


class HydataSimulator:
    """Software-only simulator for virtual smart water tank sensors and cyberattacks."""

    def __init__(self, gateway: Optional[SecurityGateway] = None) -> None:
        self.gateway = gateway or SecurityGateway()
        self.controller = self.gateway.controller

    def generate_water_level(self, current_level: Optional[float] = None) -> float:
        if current_level is None:
            return round(random.uniform(18.0, 88.0), 1)
        # Generate realistic stepped change covering low and high thresholds over demos
        delta = random.choice([-30.0, -20.0, -12.0, 12.0, 22.0, 32.0])
        candidate = max(5.0, min(98.0, current_level + delta))
        return round(candidate, 1)

    def _log_link_interruption(
        self,
        conn: sqlite3.Connection,
        device_id: str,
        water_level: float,
        security_mode: str,
        next_seq: int,
    ) -> SimulationRunResponse:
        msg_id = _new_message_id("DROP")
        reason = (
            f"Connection interruption: device '{device_id}' is DISCONNECTED; "
            f"transmission dropped at virtual link before reaching gateway."
        )
        mark_device_rejected(conn, device_id)
        controller_decision = self.controller.build_untouched_decision(
            conn,
            reason="Transport link interrupted (device DISCONNECTED); motor and accepted readings unchanged.",
            mark_blocked=False,
        )
        dummy_packet = HydataPacket(
            protocol_version="LINK-DOWN",
            security_mode=security_mode,
            device_id=device_id,
            message_id=msg_id,
            sequence_number=next_seq,
            sent_at_ms=_now_ms(),
            reading_type="water_level_pct",
            protection_info=ProtectionInfo(
                mode="not_transmitted",
                encoding="none",
                nonce="00" * 16,
                protected_payload="[NOT TRANSMITTED - VIRTUAL LINK DISCONNECTED]",
                declared_encrypted=False,
            ),
            auth_info=AuthInfo(cred_ref="OFFLINE", scheme="NONE", auth_tag="00" * 16),
            integrity_info=IntegrityInfo(scheme="NONE", integrity_tag="00" * 16),
        )
        log_id = insert_message_log(
            conn=conn,
            message_id=msg_id,
            device_id=device_id,
            sequence_number=next_seq,
            scenario_type="connection_interruption",
            security_mode=security_mode,
            reading_type="water_level_pct",
            original_reading_sim=water_level,
            recovered_reading=None,
            protected_payload_preview="[LINK DISCONNECTED - DROPPED]",
            raw_packet_json=json.dumps(dummy_packet.model_dump()),
            auth_status="FAIL",
            auth_detail="Device offline / link interrupted before gateway authentication.",
            encryption_status="FAIL",
            encryption_detail="No payload delivered to gateway due to connection interruption.",
            integrity_status="FAIL",
            integrity_detail="No payload delivered to gateway due to connection interruption.",
            replay_status="FAIL",
            replay_detail="Sequence not committed because packet never arrived at gateway.",
            overall_decision="REJECTED",
            failed_checks=["connection_interruption"],
            rejection_reason=reason,
            transport_delivered=False,
        )
        return SimulationRunResponse(
            log_id=log_id,
            scenario="connection_interruption",
            transport_delivered=False,
            original_reading=water_level,
            tampered_reading_target=None,
            wire_packet=None,
            gateway_received_packet=None,
            verification=None,
            controller_decision=controller_decision,
            notes=reason,
        )

    def run_simulation(
        self,
        conn: sqlite3.Connection,
        req: SimulationRunRequest,
    ) -> SimulationRunResponse:
        state = get_system_state(conn)
        active_mode = state["security_mode"]
        provider = get_security_provider(active_mode)
        device = get_device_internal(conn, req.device_id)

        base_level = (
            float(req.water_level)
            if req.water_level is not None
            else (20.0 if req.scenario == "modified_reading" else self.generate_water_level(state["current_water_level"]))
        )

        # Auto event-driven channel simulation via IntelligentAttackEngine
        if req.scenario == "auto_channel":
            from app.attack_engine import IntelligentAttackEngine

            engine = IntelligentAttackEngine(gateway=self.gateway)
            return engine.evaluate_and_transmit(
                conn,
                device_id=req.device_id,
                water_level=base_level,
            )

        # Independent 3-pillar configuration path (supports all 8 PASS/FAIL combinations)
        if (
            req.scenario == "custom"
            or req.auth_mode is not None
            or req.encryption_mode is not None
            or req.integrity_mode is not None
        ):
            return self._run_configured_message(conn, req, state, provider, device, base_level)

        # Scenario 2: Unregistered / fake device (isolates Authentication failure cleanly)
        if req.scenario == "fake_device":
            return self._run_configured_message(
                conn=conn,
                req=req.model_copy(
                    update={
                        "auth_mode": "unregistered",
                        "encryption_mode": "protected",
                        "integrity_mode": "original",
                    }
                ),
                state=state,
                provider=provider,
                device=device,
                base_level=base_level,
            )

        if device is None:
            raise ValueError(f"Registered device '{req.device_id}' not found.")

        next_seq = int(device["last_accepted_seq"]) + 1

        # Handle offline virtual device on genuine transmissions
        if req.scenario == "normal" and device["status"] == "DISCONNECTED":
            return self._log_link_interruption(
                conn=conn,
                device_id=req.device_id,
                water_level=base_level,
                security_mode=active_mode,
                next_seq=next_seq,
            )

        if req.scenario == "connection_interruption":
            set_device_connection_status(conn, req.device_id, "DISCONNECTED")
            drop_res = self._log_link_interruption(
                conn=conn,
                device_id=req.device_id,
                water_level=base_level,
                security_mode=active_mode,
                next_seq=next_seq,
            )
            # Reconnect device cleanly so subsequent sends recover
            set_device_connection_status(conn, req.device_id, "ONLINE")
            drop_res.notes = (
                f"Device '{req.device_id}' temporarily disconnected, failed delivery during outage, "
                f"and has now reconnected (ONLINE). Send a valid message or run Connection Cycle to observe recovery."
            )
            return drop_res

        # Scenario 2b: Spoofed registered device ID using wrong secret
        if req.scenario == "spoofed_device":
            packet = provider.build_protected_packet(
                device_id=device["device_id"],
                cred_ref=device["cred_ref"],
                secret_material="attacker-wrong-secret-guess",
                message_id=_new_message_id("SPOOF"),
                sequence_number=next_seq,
                sent_at_ms=_now_ms(),
                reading_type="water_level_pct",
                water_level=base_level,
            )
            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=packet,
                scenario_type="spoofed_device",
                original_reading_sim=base_level,
            )
            return SimulationRunResponse(
                log_id=log_id,
                scenario="spoofed_device",
                transport_delivered=True,
                original_reading=base_level,
                wire_packet=packet,
                gateway_received_packet=packet,
                verification=verification,
                controller_decision=controller_decision,
                notes=f"Spoofed registered ID '{device['device_id']}' without valid secret; auth failed.",
            )

        # Scenario 1: Normal valid sensor message
        if req.scenario == "normal":
            packet = provider.build_protected_packet(
                device_id=device["device_id"],
                cred_ref=device["cred_ref"],
                secret_material=device["secret_material"],
                message_id=_new_message_id("MSG"),
                sequence_number=next_seq,
                sent_at_ms=_now_ms(),
                reading_type="water_level_pct",
                water_level=base_level,
            )
            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=packet,
                scenario_type="normal",
                original_reading_sim=base_level,
                event_source="SIMULATED_NORMAL_SENSOR",
                attack_rule_id="R5_NORMAL",
                attack_event_type="Normal Transmission",
                event_summary=f"Genuine protected sensor reading ({base_level:.1f}%) from '{device['device_id']}'.",
                sensor_generated_packet=packet,
            )
            return SimulationRunResponse(
                log_id=log_id,
                scenario="normal",
                transport_delivered=True,
                original_reading=base_level,
                wire_packet=packet,
                gateway_received_packet=packet,
                verification=verification,
                controller_decision=controller_decision,
                notes="Genuine protected message verified by Security Gateway and forwarded to Controller.",
            )

        # Scenario 3: Unprotected / plaintext message (Encryption fails; Auth & Integrity pass)
        if req.scenario == "unprotected":
            sent_ms = _now_ms()
            msg_id = _new_message_id("PLAIN")
            nonce_hex = _random_nonce_hex()
            canonical_bytes = provider.format_canonical_payload(
                device_id=device["device_id"],
                message_id=msg_id,
                sequence_number=next_seq,
                reading_type="water_level_pct",
                water_level=base_level,
                sent_at_ms=sent_ms,
            )
            plaintext_str = canonical_bytes.decode("utf-8")
            auth_tag = provider.compute_auth_tag(
                secret_material=device["secret_material"],
                cred_ref=device["cred_ref"],
                device_id=device["device_id"],
                message_id=msg_id,
                sequence_number=next_seq,
                sent_at_ms=sent_ms,
                nonce_hex=nonce_hex,
            )
            integrity_tag = provider.compute_integrity_tag(
                secret_material=device["secret_material"],
                cred_ref=device["cred_ref"],
                device_id=device["device_id"],
                message_id=msg_id,
                sequence_number=next_seq,
                reading_type="water_level_pct",
                water_level=base_level,
                sent_at_ms=sent_ms,
                protected_payload=plaintext_str,
                nonce_hex=nonce_hex,
            )
            packet = HydataPacket(
                protocol_version=provider.protocol_version,
                security_mode=active_mode,
                device_id=device["device_id"],
                message_id=msg_id,
                sequence_number=next_seq,
                sent_at_ms=sent_ms,
                reading_type="water_level_pct",
                protection_info=ProtectionInfo(
                    mode="plaintext",
                    encoding="utf8_plaintext",
                    nonce=nonce_hex,
                    protected_payload=plaintext_str,
                    declared_encrypted=req.declared_encrypted_spoof,
                ),
                auth_info=AuthInfo(
                    cred_ref=device["cred_ref"],
                    scheme=provider.auth_scheme,
                    auth_tag=auth_tag,
                ),
                integrity_info=IntegrityInfo(
                    scheme=provider.integrity_scheme,
                    scope="canonical_payload_and_ciphertext",
                    integrity_tag=integrity_tag,
                ),
            )
            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=packet,
                scenario_type="unprotected",
                original_reading_sim=base_level,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="ATTACKER_ENCRYPTION_BYPASS",
                attack_event_type="Encryption Attack — Unprotected Plaintext",
                event_summary=(
                    f"Attacker stripped/omitted payload encryption for {base_level:.1f}% reading "
                    f"(sent plaintext JSON with spoofed declared_encrypted flag)."
                ),
                sensor_generated_packet=packet,
            )
            return SimulationRunResponse(
                log_id=log_id,
                scenario="unprotected",
                transport_delivered=True,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="ATTACKER_ENCRYPTION_BYPASS",
                attack_event_type="Encryption Attack — Unprotected Plaintext",
                event_summary=(
                    f"Attacker sent unprotected plaintext reading ({base_level:.1f}%) across the wire."
                ),
                original_reading=base_level,
                wire_packet=packet,
                gateway_received_packet=packet,
                verification=verification,
                controller_decision=controller_decision,
                notes=(
                    "Sent unprotected plaintext JSON (even with declared_encrypted=True spoof); "
                    "gateway rejected at Encryption verification."
                ),
            )

        # Scenario 4: Modified sensor reading via genuine XOR ciphertext malleability (Integrity fails)
        if req.scenario == "modified_reading":
            tampered_level = (
                float(req.modified_water_level)
                if req.modified_water_level is not None
                else (90.0 if abs(base_level - 90.0) >= 1.0 else 15.0)
            )
            if abs(tampered_level - base_level) < 0.01:
                tampered_level = 90.0 if base_level < 50.0 else 15.0

            sent_ms = _now_ms()
            msg_id = _new_message_id("MITM")
            original_packet = provider.build_protected_packet(
                device_id=device["device_id"],
                cred_ref=device["cred_ref"],
                secret_material=device["secret_material"],
                message_id=msg_id,
                sequence_number=next_seq,
                sent_at_ms=sent_ms,
                reading_type="water_level_pct",
                water_level=base_level,
            )

            # Locate fixed-width `"level":"XXXXXX"` offset in canonical plaintext and flip ciphertext bytes
            orig_canonical = provider.format_canonical_payload(
                device_id=device["device_id"],
                message_id=msg_id,
                sequence_number=next_seq,
                reading_type="water_level_pct",
                water_level=base_level,
                sent_at_ms=sent_ms,
            )
            old_str = f"{base_level:06.2f}".encode("ascii")
            new_str = f"{tampered_level:06.2f}".encode("ascii")
            marker = b'"level":"' + old_str + b'"'
            pos = orig_canonical.index(marker) + len(b'"level":"')

            cipher_bytes = bytearray(binascii.unhexlify(original_packet.protection_info.protected_payload))
            for i in range(len(old_str)):
                cipher_bytes[pos + i] ^= old_str[i] ^ new_str[i]

            tampered_packet = original_packet.model_copy(deep=True)
            tampered_packet.protection_info.protected_payload = binascii.hexlify(bytes(cipher_bytes)).decode("ascii")

            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=tampered_packet,
                scenario_type="modified_reading",
                original_reading_sim=base_level,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="R3_TRANSIT_MODIFICATION",
                attack_event_type="Transit Modification",
                event_summary=(
                    f"Simulated MITM transit modification changed reading {base_level:.1f}% to {tampered_level:.1f}%."
                ),
                sensor_generated_packet=original_packet,
            )
            return SimulationRunResponse(
                log_id=log_id,
                scenario="modified_reading",
                transport_delivered=True,
                original_reading=base_level,
                tampered_reading_target=tampered_level,
                wire_packet=original_packet,
                gateway_received_packet=tampered_packet,
                verification=verification,
                controller_decision=controller_decision,
                notes=(
                    f"Attacker flipped ciphertext reading bytes from {base_level:.1f}% to {tampered_level:.1f}% in transit. "
                    f"Auth and Encryption passed, but Integrity caught the tampering and rejected the packet."
                ),
            )

        # Scenario 5: Replayed old message (Replay check fails; Auth/Enc/Integrity pass)
        if req.scenario == "replay":
            prev_log = get_latest_accepted_packet(conn, device_id=device["device_id"])
            if prev_log is None:
                prev_log = get_latest_accepted_packet(conn, device_id=None)

            if prev_log is not None and prev_log["security_mode"] == active_mode:
                replayed_packet = HydataPacket(**prev_log["raw_packet"])
                orig_val = prev_log.get("recovered_reading")
            else:
                # Fallback if DB has zero prior accepted packets in active mode
                stale_seq = max(0, int(device["last_accepted_seq"]))
                replayed_packet = provider.build_protected_packet(
                    device_id=device["device_id"],
                    cred_ref=device["cred_ref"],
                    secret_material=device["secret_material"],
                    message_id=_new_message_id("STALE"),
                    sequence_number=stale_seq,
                    sent_at_ms=_now_ms(),
                    reading_type="water_level_pct",
                    water_level=base_level,
                )
                orig_val = base_level

            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=replayed_packet,
                scenario_type="replay",
                original_reading_sim=orig_val,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="ATTACKER_REPLAY_INJECT",
                attack_event_type="Replay Attack — Stale Packet Resend",
                event_summary=(
                    f"Attacker captured previously accepted packet '{replayed_packet.message_id}' "
                    f"(seq #{replayed_packet.sequence_number}) and replayed it to the gateway."
                ),
                sensor_generated_packet=replayed_packet,
            )
            return SimulationRunResponse(
                log_id=log_id,
                scenario="replay",
                transport_delivered=True,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="ATTACKER_REPLAY_INJECT",
                attack_event_type="Replay Attack — Stale Packet Resend",
                event_summary=(
                    f"Replayed captured packet '{replayed_packet.message_id}' (seq #{replayed_packet.sequence_number})."
                ),
                original_reading=orig_val,
                wire_packet=replayed_packet,
                gateway_received_packet=replayed_packet,
                verification=verification,
                controller_decision=controller_decision,
                notes=(
                    f"Re-transmitted previously accepted packet (seq #{replayed_packet.sequence_number}); "
                    f"Auth, Encryption, and Integrity passed, and Replay protection blocked it."
                ),
            )

        # Scenario 6: Combined attack (Auth + Encryption + Integrity + Replay all fail simultaneously)
        if req.scenario == "combined":
            tampered_level = (
                float(req.modified_water_level)
                if req.modified_water_level is not None
                else (95.0 if base_level < 50.0 else 5.0)
            )
            stale_seq = max(0, int(device["last_accepted_seq"]))
            sent_ms = _now_ms()
            msg_id = _new_message_id("COMB")
            nonce_hex = _random_nonce_hex()

            # Plaintext payload carrying tampered reading with bogus auth & integrity tags
            tampered_plain = provider.format_canonical_payload(
                device_id=device["device_id"],
                message_id=msg_id,
                sequence_number=stale_seq,
                reading_type="water_level_pct",
                water_level=tampered_level,
                sent_at_ms=sent_ms,
            ).decode("utf-8")

            combined_packet = HydataPacket(
                protocol_version=provider.protocol_version,
                security_mode=active_mode,
                device_id=device["device_id"],
                message_id=msg_id,
                sequence_number=stale_seq,
                sent_at_ms=sent_ms,
                reading_type="water_level_pct",
                protection_info=ProtectionInfo(
                    mode="plaintext",
                    encoding="utf8_plaintext",
                    nonce=nonce_hex,
                    protected_payload=tampered_plain,
                    declared_encrypted=True,
                ),
                auth_info=AuthInfo(
                    cred_ref=device["cred_ref"],
                    scheme=provider.auth_scheme,
                    auth_tag="deadbeef" * 4,
                ),
                integrity_info=IntegrityInfo(
                    scheme=provider.integrity_scheme,
                    scope="canonical_payload_and_ciphertext",
                    integrity_tag="cafebabe" * 4,
                ),
            )
            log_id, verification, controller_decision = self.gateway.process_packet(
                conn=conn,
                packet=combined_packet,
                scenario_type="combined",
                original_reading_sim=base_level,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="ATTACKER_COMBINED_BREACH",
                attack_event_type="Combined Multi-Layer Attack",
                event_summary=(
                    f"Attacker combined forged credentials, plaintext exposure, tampering ({base_level:.1f}% -> {tampered_level:.1f}%), "
                    f"and stale sequence #{stale_seq}."
                ),
                sensor_generated_packet=combined_packet,
            )
            return SimulationRunResponse(
                log_id=log_id,
                scenario="combined",
                transport_delivered=True,
                event_source="SIMULATED_ATTACK_ENGINE",
                attack_rule_id="ATTACKER_COMBINED_BREACH",
                attack_event_type="Combined Multi-Layer Attack",
                event_summary="Combined attack across Authentication, Encryption, Integrity, and Replay.",
                original_reading=base_level,
                tampered_reading_target=tampered_level,
                wire_packet=combined_packet,
                gateway_received_packet=combined_packet,
                verification=verification,
                controller_decision=controller_decision,
                notes=(
                    "Combined attack executed (forged auth tag + unprotected plaintext + tampered reading + stale sequence); "
                    "all 4 security checks failed simultaneously."
                ),
            )

        raise ValueError(f"Unsupported simulation scenario: {req.scenario}")

    def _run_configured_message(
        self,
        conn: sqlite3.Connection,
        req: SimulationRunRequest,
        state: Dict[str, Any],
        provider: Any,
        device: Optional[Dict[str, Any]],
        base_level: float,
    ) -> SimulationRunResponse:
        auth_mode = req.auth_mode or "registered"
        encryption_mode = req.encryption_mode or "protected"
        integrity_mode = req.integrity_mode or "original"
        active_mode = state["security_mode"]
        gateway_keys = get_gateway_keys(conn)

        if auth_mode == "registered":
            if device is None:
                raise ValueError(f"Registered device '{req.device_id}' not found.")
            if device["status"] == "DISCONNECTED":
                return self._log_link_interruption(
                    conn=conn,
                    device_id=req.device_id,
                    water_level=base_level,
                    security_mode=active_mode,
                    next_seq=int(device["last_accepted_seq"]) + 1,
                )
            sender_id = device["device_id"]
            cred_ref = device["cred_ref"]
            auth_secret = device["secret_material"]
            seq = int(device["last_accepted_seq"]) + 1
        elif auth_mode == "spoofed":
            if device is None:
                raise ValueError(f"Registered device '{req.device_id}' not found.")
            sender_id = device["device_id"]
            cred_ref = device["cred_ref"]
            auth_secret = "attacker-wrong-secret-guess"
            seq = int(device["last_accepted_seq"]) + 1
        else:
            sender_id = "FAKE-SENSOR-99"
            cred_ref = "CRED-ROGUE-99"
            auth_secret = "rogue-unprovisioned-secret-key"
            seq = 1

        tampered_level: Optional[float] = None
        if integrity_mode == "tampered":
            tampered_level = (
                float(req.modified_water_level)
                if req.modified_water_level is not None
                else (90.0 if base_level < 50.0 else 15.0)
            )
            if abs(tampered_level - base_level) < 0.01:
                tampered_level = 90.0 if base_level < 50.0 else 15.0

        sent_ms = _now_ms()
        msg_id = _new_message_id("MSG")
        nonce_hex = _random_nonce_hex()
        nonce_bytes = binascii.unhexlify(nonce_hex)

        canonical_bytes = provider.format_canonical_payload(
            device_id=sender_id,
            message_id=msg_id,
            sequence_number=seq,
            reading_type="water_level_pct",
            water_level=base_level,
            sent_at_ms=sent_ms,
        )

        if encryption_mode == "protected":
            cipher_bytes = provider.encrypt_bytes(
                plain_bytes=canonical_bytes,
                secret_material=gateway_keys["channel_enc_key"],
                nonce_bytes=nonce_bytes,
                sequence_number=seq,
            )
            wire_payload = binascii.hexlify(cipher_bytes).decode("ascii")
            p_mode = provider.protection_mode
            p_encoding = "hex"
        else:
            wire_payload = canonical_bytes.decode("utf-8")
            p_mode = "plaintext"
            p_encoding = "utf8_plaintext"

        auth_tag = provider.compute_auth_tag(
            secret_material=auth_secret,
            cred_ref=cred_ref,
            device_id=sender_id,
            message_id=msg_id,
            sequence_number=seq,
            sent_at_ms=sent_ms,
            nonce_hex=nonce_hex,
        )
        integrity_tag = provider.compute_integrity_tag(
            secret_material=gateway_keys["channel_int_key"],
            cred_ref=cred_ref,
            device_id=sender_id,
            message_id=msg_id,
            sequence_number=seq,
            reading_type="water_level_pct",
            water_level=base_level,
            sent_at_ms=sent_ms,
            protected_payload=wire_payload,
            nonce_hex=nonce_hex,
        )

        original_packet = HydataPacket(
            protocol_version=provider.protocol_version,
            security_mode=active_mode,
            device_id=sender_id,
            message_id=msg_id,
            sequence_number=seq,
            sent_at_ms=sent_ms,
            reading_type="water_level_pct",
            protection_info=ProtectionInfo(
                mode=p_mode,
                encoding=p_encoding,
                nonce=nonce_hex,
                protected_payload=wire_payload,
                key_scope="network_channel",
                declared_encrypted=req.declared_encrypted_spoof,
            ),
            auth_info=AuthInfo(
                cred_ref=cred_ref,
                scheme=provider.auth_scheme,
                auth_tag=auth_tag,
            ),
            integrity_info=IntegrityInfo(
                scheme=provider.integrity_scheme,
                scope="canonical_payload_and_ciphertext",
                key_scope="network_channel",
                integrity_tag=integrity_tag,
            ),
        )

        transmitted_packet = original_packet.model_copy(deep=True)
        if tampered_level is not None:
            old_str = f"{base_level:06.2f}".encode("ascii")
            new_str = f"{tampered_level:06.2f}".encode("ascii")
            if encryption_mode == "protected":
                marker = b'"level":"' + old_str + b'"'
                pos = canonical_bytes.index(marker) + len(b'"level":"')
                mutated = bytearray(binascii.unhexlify(original_packet.protection_info.protected_payload))
                for i in range(len(old_str)):
                    mutated[pos + i] ^= old_str[i] ^ new_str[i]
                transmitted_packet.protection_info.protected_payload = binascii.hexlify(bytes(mutated)).decode("ascii")
            else:
                old_field = f'"level":"{old_str.decode("ascii")}"'
                new_field = f'"level":"{new_str.decode("ascii")}"'
                transmitted_packet.protection_info.protected_payload = wire_payload.replace(old_field, new_field, 1)

        # Map audit label cleanly based on configured security properties
        failures = sum(
            [
                auth_mode != "registered",
                encryption_mode != "protected",
                integrity_mode != "original",
            ]
        )
        if failures == 0:
            audit_scenario = "normal"
        elif failures > 1:
            audit_scenario = "combined"
        elif auth_mode != "registered":
            audit_scenario = "fake_device"
        elif encryption_mode != "protected":
            audit_scenario = "unprotected"
        else:
            audit_scenario = "modified_reading"

        if audit_scenario == "normal":
            ev_source = "SIMULATED_NORMAL_SENSOR"
            ev_rule = "NORMAL_PROTECTED_TX"
            ev_type = "Legitimate Protected Transmission"
            ev_summary = f"Genuine protected sensor reading ({base_level:.1f}%) from '{sender_id}'."
        elif audit_scenario == "fake_device":
            ev_source = "SIMULATED_ATTACK_ENGINE"
            ev_rule = "ATTACKER_AUTH_IMPERSONATION"
            ev_type = "Authentication Attack — Fake Device Impersonation"
            ev_summary = f"Attacker transmitted reading ({base_level:.1f}%) using unauthorized device ID '{sender_id}'."
        elif audit_scenario == "unprotected":
            ev_source = "SIMULATED_ATTACK_ENGINE"
            ev_rule = "ATTACKER_ENCRYPTION_BYPASS"
            ev_type = "Encryption Attack — Unprotected Plaintext"
            ev_summary = f"Attacker transmitted reading ({base_level:.1f}%) without payload encryption."
        elif audit_scenario == "modified_reading":
            ev_source = "SIMULATED_ATTACK_ENGINE"
            ev_rule = "ATTACKER_INTEGRITY_TAMPER"
            ev_type = "Integrity Attack — Payload Modification"
            ev_summary = f"Attacker tampered reading in transit from {base_level:.1f}% to {tampered_level:.1f}%."
        else:
            ev_source = "SIMULATED_ATTACK_ENGINE"
            ev_rule = "ATTACKER_MULTI_VECTOR"
            ev_type = "Combined Security Violation"
            ev_summary = f"Multiple security rules violated on reading ({base_level:.1f}%) from '{sender_id}'."

        log_id, verification, controller_decision = self.gateway.process_packet(
            conn=conn,
            packet=transmitted_packet,
            scenario_type=audit_scenario,
            original_reading_sim=base_level,
            event_source=ev_source,
            attack_rule_id=ev_rule,
            attack_event_type=ev_type,
            event_summary=ev_summary,
            sensor_generated_packet=original_packet,
        )

        notes = (
            f"Prepared message from '{sender_id}' with reading {base_level:.1f}% "
            f"(auth={auth_mode}, encryption={encryption_mode}, integrity={integrity_mode}"
            + (f" -> tampered to {tampered_level:.1f}%" if tampered_level is not None else "")
            + f"). Gateway decision: {verification.overall_decision}."
        )

        return SimulationRunResponse(
            log_id=log_id,
            scenario=audit_scenario,
            transport_delivered=True,
            event_source=ev_source,
            attack_rule_id=ev_rule,
            attack_event_type=ev_type,
            event_summary=ev_summary,
            original_reading=base_level,
            tampered_reading_target=tampered_level,
            wire_packet=original_packet,
            gateway_received_packet=transmitted_packet,
            verification=verification,
            controller_decision=controller_decision,
            notes=notes,
        )

    def run_connection_cycle(
        self,
        conn: sqlite3.Connection,
        device_id: str,
        water_level: Optional[float] = None,
    ) -> ConnectionCycleResponse:
        device = get_device_internal(conn, device_id)
        if device is None:
            raise ValueError(f"Device '{device_id}' not found.")

        state = get_system_state(conn)
        level = (
            float(water_level)
            if water_level is not None
            else self.generate_water_level(state["current_water_level"])
        )

        steps: List[Dict[str, Any]] = []

        # Step 1: Simulate sudden connection drop
        set_device_connection_status(conn, device_id, "DISCONNECTED")
        steps.append(
            {
                "step": 1,
                "event": "DEVICE_DISCONNECTED",
                "status": "DISCONNECTED",
                "detail": f"Simulated network outage: '{device_id}' lost connectivity.",
            }
        )

        # Step 2: Sensor tries to transmit reading during outage
        next_seq = int(device["last_accepted_seq"]) + 1
        drop_res = self._log_link_interruption(
            conn=conn,
            device_id=device_id,
            water_level=level,
            security_mode=state["security_mode"],
            next_seq=next_seq,
        )
        steps.append(
            {
                "step": 2,
                "event": "OUTAGE_SEND_DROPPED",
                "status": "DROPPED",
                "log_id": drop_res.log_id,
                "detail": drop_res.notes,
            }
        )

        # Step 3: Device reconnects
        set_device_connection_status(conn, device_id, "ONLINE")
        steps.append(
            {
                "step": 3,
                "event": "DEVICE_RECONNECTED",
                "status": "ONLINE",
                "detail": f"Connectivity restored: '{device_id}' reconnected with intact sequence state #{device['last_accepted_seq']}.",
            }
        )

        # Step 4: Device transmits fresh valid reading post-reconnect
        recovery_res = self.run_simulation(
            conn,
            SimulationRunRequest(
                device_id=device_id,
                water_level=level,
                scenario="normal",
            ),
        )
        steps.append(
            {
                "step": 4,
                "event": "RECOVERY_MESSAGE_ACCEPTED",
                "status": recovery_res.verification.overall_decision if recovery_res.verification else "UNKNOWN",
                "log_id": recovery_res.log_id,
                "detail": f"Post-reconnect message seq #{recovery_res.verification.sequence_number if recovery_res.verification else next_seq} verified and ACCEPTED.",
            }
        )

        return ConnectionCycleResponse(
            device_id=device_id,
            steps=steps,
            final_device_status="ONLINE",
            verification=recovery_res.verification,
            controller_decision=recovery_res.controller_decision,
        )
