from __future__ import annotations

import binascii
import os
import sqlite3
import time
import uuid
from typing import Any, Dict, Optional

from app.database import (
    get_device_internal,
    get_gateway_keys,
    get_latest_accepted_packet,
    get_system_state,
    increment_channel_tx_counter,
)
from app.gateway import SecurityGateway
from app.models import (
    AuthInfo,
    HydataPacket,
    IntegrityInfo,
    ProtectionInfo,
    SimulationRunResponse,
)
from app.security import get_security_provider


def _new_msg_id(prefix: str = "MSG") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


def _now_ms() -> int:
    return int(time.time() * 1000)


def _nonce_hex() -> str:
    return binascii.hexlify(os.urandom(16)).decode("ascii")


class IntelligentAttackEngine:
    """Transparent, reproducible rule-based communication-channel event simulator.

    Note: Uses explicit deterministic rule-based channel evaluation (not AI/ML)
    driven by channel profile, transmission sequence history, and device status —
    never by arbitrary water-level values. The engine constructs or modifies packets
    before forwarding them to the SecurityGateway, which independently computes
    ACCEPT / REJECT verdicts.
    """

    def __init__(self, gateway: Optional[SecurityGateway] = None) -> None:
        self.gateway = gateway or SecurityGateway()

    def _select_rule(
        self,
        *,
        tx_num: int,
        channel_profile: str,
        device: Optional[Dict[str, Any]],
        has_replay_candidate: bool,
        force_rule: Optional[str] = None,
    ) -> str:
        if force_rule is not None:
            return force_rule

        if device is None or device["status"] == "REVOKED":
            return "R1_IDENTITY_ANOMALY"

        if channel_profile == "CLEAN_CHANNEL":
            return "R5_NORMAL"

        # Deterministic 7-step reproducible cycle independent of water-level value:
        # 1: Normal, 2: Identity Anomaly, 3: Normal, 4: Missing Protection,
        # 5: Transit Modification, 6: Normal, 7: Replay (if history exists, else Normal)
        slot = ((tx_num - 1) % 7) + 1
        if slot == 2:
            return "R1_IDENTITY_ANOMALY"
        if slot == 4:
            return "R2_MISSING_PROTECTION"
        if slot == 5:
            return "R3_TRANSIT_MODIFICATION"
        if slot == 7:
            return "R4_REPLAY" if has_replay_candidate else "R5_NORMAL"
        return "R5_NORMAL"

    def _build_channel_packet(
        self,
        *,
        provider: Any,
        active_mode: str,
        gateway_keys: Dict[str, str],
        device_id: str,
        cred_ref: str,
        auth_secret: str,
        seq: int,
        water_level: float,
        protected: bool,
        msg_prefix: str = "MSG",
    ) -> tuple[HydataPacket, bytes]:
        sent_ms = _now_ms()
        msg_id = _new_msg_id(msg_prefix)
        nonce_hex = _nonce_hex()
        nonce_bytes = binascii.unhexlify(nonce_hex)

        canonical_bytes = provider.format_canonical_payload(
            device_id=device_id,
            message_id=msg_id,
            sequence_number=seq,
            reading_type="water_level_pct",
            water_level=water_level,
            sent_at_ms=sent_ms,
        )

        if protected:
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
            device_id=device_id,
            message_id=msg_id,
            sequence_number=seq,
            sent_at_ms=sent_ms,
            nonce_hex=nonce_hex,
        )
        integrity_tag = provider.compute_integrity_tag(
            secret_material=gateway_keys["channel_int_key"],
            cred_ref=cred_ref,
            device_id=device_id,
            message_id=msg_id,
            sequence_number=seq,
            reading_type="water_level_pct",
            water_level=water_level,
            sent_at_ms=sent_ms,
            protected_payload=wire_payload,
            nonce_hex=nonce_hex,
        )

        packet = HydataPacket(
            protocol_version=provider.protocol_version,
            security_mode=active_mode,
            device_id=device_id,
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
                declared_encrypted=True,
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
        return packet, canonical_bytes

    def evaluate_and_transmit(
        self,
        conn: sqlite3.Connection,
        *,
        device_id: str,
        water_level: float,
        force_rule: Optional[str] = None,
    ) -> SimulationRunResponse:
        state = get_system_state(conn)
        active_mode = state["security_mode"]
        provider = get_security_provider(active_mode)
        gateway_keys = get_gateway_keys(conn)
        device = get_device_internal(conn, device_id)

        if device is None and force_rule is None:
            raise ValueError(f"Registered device '{device_id}' not found.")

        # Respect simulated physical sensor disconnection before channel transmission
        if device is not None and device["status"] == "DISCONNECTED":
            from app.simulator import HydataSimulator

            sim = HydataSimulator(gateway=self.gateway)
            return sim._log_link_interruption(
                conn=conn,
                device_id=device_id,
                water_level=water_level,
                security_mode=active_mode,
                next_seq=int(device["last_accepted_seq"]) + 1,
            )

        tx_num = increment_channel_tx_counter(conn)
        prev_accepted = get_latest_accepted_packet(conn, device_id=device_id) or get_latest_accepted_packet(
            conn, device_id=None
        )
        has_replay_candidate = (
            prev_accepted is not None and prev_accepted["security_mode"] == active_mode
        )

        selected_rule = self._select_rule(
            tx_num=tx_num,
            channel_profile=state.get("channel_profile", "AUTO_EVENT_ENGINE"),
            device=device,
            has_replay_candidate=has_replay_candidate,
            force_rule=force_rule,
        )

        tampered_target: Optional[float] = None

        if selected_rule == "R1_IDENTITY_ANOMALY":
            rogue_id = "FAKE-SENSOR-99"
            sensor_packet, _ = self._build_channel_packet(
                provider=provider,
                active_mode=active_mode,
                gateway_keys=gateway_keys,
                device_id=rogue_id,
                cred_ref="CRED-ROGUE-99",
                auth_secret="rogue-unprovisioned-secret",
                seq=1,
                water_level=water_level,
                protected=True,
                msg_prefix="ROGUE",
            )
            transmitted_packet = sensor_packet.model_copy(deep=True)
            event_source = "SIMULATED_ATTACK_ENGINE"
            event_type = "Device Identity Anomaly"
            event_summary = (
                f"Rule R1 (TX #{tx_num}): Simulated unauthorized node '{rogue_id}' attempted "
                f"to transmit reading {water_level:.1f}% over the channel."
            )
            scenario_type = "fake_device"

        elif selected_rule == "R2_MISSING_PROTECTION":
            assert device is not None
            seq = int(device["last_accepted_seq"]) + 1
            sensor_packet, _ = self._build_channel_packet(
                provider=provider,
                active_mode=active_mode,
                gateway_keys=gateway_keys,
                device_id=device["device_id"],
                cred_ref=device["cred_ref"],
                auth_secret=device["secret_material"],
                seq=seq,
                water_level=water_level,
                protected=False,
                msg_prefix="PLAIN",
            )
            transmitted_packet = sensor_packet.model_copy(deep=True)
            event_source = "SIMULATED_ATTACK_ENGINE"
            event_type = "Missing Message Protection"
            event_summary = (
                f"Rule R2 (TX #{tx_num}): Channel encryption stripped / plaintext fallback "
                f"transmitted {water_level:.1f}% unprotected on the wire."
            )
            scenario_type = "unprotected"

        elif selected_rule == "R3_TRANSIT_MODIFICATION":
            assert device is not None
            seq = int(device["last_accepted_seq"]) + 1
            sensor_packet, canonical_bytes = self._build_channel_packet(
                provider=provider,
                active_mode=active_mode,
                gateway_keys=gateway_keys,
                device_id=device["device_id"],
                cred_ref=device["cred_ref"],
                auth_secret=device["secret_material"],
                seq=seq,
                water_level=water_level,
                protected=True,
                msg_prefix="MITM",
            )
            # Deterministically compute a distinct modified value to demonstrate tampering
            tampered_target = (
                round(min(98.0, water_level + 70.0), 1)
                if water_level <= 50.0
                else round(max(5.0, water_level - 70.0), 1)
            )
            if abs(tampered_target - water_level) < 1.0:
                tampered_target = 90.0 if water_level < 50.0 else 15.0

            old_str = f"{water_level:06.2f}".encode("ascii")
            new_str = f"{tampered_target:06.2f}".encode("ascii")
            marker = b'"level":"' + old_str + b'"'
            pos = canonical_bytes.index(marker) + len(b'"level":"')
            mutated = bytearray(binascii.unhexlify(sensor_packet.protection_info.protected_payload))
            for i in range(len(old_str)):
                mutated[pos + i] ^= old_str[i] ^ new_str[i]

            transmitted_packet = sensor_packet.model_copy(deep=True)
            transmitted_packet.protection_info.protected_payload = binascii.hexlify(bytes(mutated)).decode("ascii")
            event_source = "SIMULATED_ATTACK_ENGINE"
            event_type = "Transit Modification"
            event_summary = (
                f"Rule R3 (TX #{tx_num}): Simulated transit relay intercepted protected reading "
                f"{water_level:.1f}% and altered payload bytes to {tampered_target:.1f}%."
            )
            scenario_type = "modified_reading"

        elif selected_rule == "R4_REPLAY":
            if has_replay_candidate and prev_accepted is not None:
                sensor_packet = HydataPacket(**prev_accepted["raw_packet"])
                captured_level = prev_accepted.get("recovered_reading")
                event_summary = (
                    f"Rule R4 (TX #{tx_num}): Channel buffer re-injected previously accepted packet "
                    f"'{sensor_packet.message_id}' (seq #{sensor_packet.sequence_number}, {captured_level}%)."
                )
            else:
                assert device is not None
                stale_seq = max(0, int(device["last_accepted_seq"]))
                sensor_packet, _ = self._build_channel_packet(
                    provider=provider,
                    active_mode=active_mode,
                    gateway_keys=gateway_keys,
                    device_id=device["device_id"],
                    cred_ref=device["cred_ref"],
                    auth_secret=device["secret_material"],
                    seq=stale_seq,
                    water_level=water_level,
                    protected=True,
                    msg_prefix="STALE",
                )
                captured_level = water_level
                event_summary = (
                    f"Rule R4 (TX #{tx_num}): Channel re-injected stale sequence #{stale_seq}."
                )

            transmitted_packet = sensor_packet.model_copy(deep=True)
            water_level = float(captured_level) if captured_level is not None else water_level
            event_source = "SIMULATED_ATTACK_ENGINE"
            event_type = "Replay Attack"
            scenario_type = "replay"

        else:
            # Rule R5: Normal genuine protected transmission
            assert device is not None
            seq = int(device["last_accepted_seq"]) + 1
            sensor_packet, _ = self._build_channel_packet(
                provider=provider,
                active_mode=active_mode,
                gateway_keys=gateway_keys,
                device_id=device["device_id"],
                cred_ref=device["cred_ref"],
                auth_secret=device["secret_material"],
                seq=seq,
                water_level=water_level,
                protected=True,
                msg_prefix="MSG",
            )
            transmitted_packet = sensor_packet.model_copy(deep=True)
            event_source = "SIMULATED_NORMAL_SENSOR"
            event_type = "Normal Transmission"
            event_summary = (
                f"Rule R5 (TX #{tx_num}): Normal channel transmission from '{device['device_id']}' "
                f"carrying protected reading {water_level:.1f}% (seq #{seq})."
            )
            scenario_type = "normal"

        log_id, verification, controller_decision = self.gateway.process_packet(
            conn=conn,
            packet=transmitted_packet,
            scenario_type=scenario_type,
            original_reading_sim=water_level,
            event_source=event_source,
            attack_rule_id=selected_rule,
            attack_event_type=event_type,
            event_summary=event_summary,
            sensor_generated_packet=sensor_packet,
        )

        return SimulationRunResponse(
            log_id=log_id,
            scenario=scenario_type,
            transport_delivered=True,
            event_source=event_source,
            attack_rule_id=selected_rule,
            attack_event_type=event_type,
            event_summary=event_summary,
            original_reading=water_level,
            tampered_reading_target=tampered_target,
            sensor_generated_packet=sensor_packet,
            wire_packet=sensor_packet,
            gateway_received_packet=transmitted_packet,
            verification=verification,
            controller_decision=controller_decision,
            notes=event_summary,
        )
