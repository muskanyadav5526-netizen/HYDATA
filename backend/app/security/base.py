from __future__ import annotations

import binascii
import json
from dataclasses import dataclass
from typing import Optional, Tuple

from app.models import HydataPacket


@dataclass
class DecryptionAttempt:
    success: bool
    water_level: Optional[float]
    canonical_payload_bytes: Optional[bytes]
    reason: str
    is_plaintext_leak: bool = False


def constant_time_equal(a: str, b: str) -> bool:
    """Compare two equal-role hex strings in constant time without external crypto imports."""
    if len(a) != len(b):
        return False
    diff = 0
    for ch_a, ch_b in zip(a.encode("utf-8"), b.encode("utf-8")):
        diff |= ch_a ^ ch_b
    return diff == 0


class SecurityProvider:
    """Modular security provider interface for HYDATA packet protection and verification.

    Allows swapping between the primary educational experimental protocol
    (`experimental_hydata_v1`) and the optional standard primitive wrapper
    (`standard_hmac_optional`) without modifying gateway or controller logic.
    """

    mode_name: str = ""
    protocol_version: str = ""
    protection_mode: str = ""
    auth_scheme: str = ""
    integrity_scheme: str = ""
    is_experimental: bool = True
    guarantee_label: str = ""

    def format_canonical_payload(
        self,
        device_id: str,
        message_id: str,
        sequence_number: int,
        reading_type: str,
        water_level: float,
        sent_at_ms: int,
    ) -> bytes:
        # Fixed-width 6-char level ("020.00") ensures deterministic canonical formatting
        # and lets the integrity simulation demonstrate byte-offset ciphertext malleability.
        formatted_level = f"{water_level:06.2f}"
        payload_str = (
            f'{{"device_id":"{device_id}",'
            f'"message_id":"{message_id}",'
            f'"seq":{sequence_number},'
            f'"type":"{reading_type}",'
            f'"level":"{formatted_level}",'
            f'"unit":"%",'
            f'"ts":{sent_at_ms}}}'
        )
        return payload_str.encode("utf-8")

    def _try_parse_canonical_json(
        self,
        raw_bytes: bytes,
        packet: HydataPacket,
    ) -> Tuple[bool, Optional[float], str]:
        try:
            text = raw_bytes.decode("utf-8")
            obj = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, None, "Payload did not decode to valid UTF-8 JSON."

        if not isinstance(obj, dict):
            return False, None, "Decoded payload must be a JSON object."

        if obj.get("device_id") != packet.device_id:
            return False, None, "Inner device_id does not match packet header."
        if obj.get("message_id") != packet.message_id:
            return False, None, "Inner message_id does not match packet header."
        if obj.get("seq") != packet.sequence_number:
            return False, None, "Inner sequence number does not match packet header."
        if obj.get("type") != packet.reading_type:
            return False, None, "Inner reading type does not match packet header."
        if obj.get("ts") != packet.sent_at_ms:
            return False, None, "Inner timestamp does not match packet header."

        try:
            level = float(obj["level"])
        except (KeyError, TypeError, ValueError):
            return False, None, "Decoded payload missing valid numeric water level."

        if not (0.0 <= level <= 100.0):
            return False, None, f"Recovered water level {level} is out of valid range [0, 100]."

        return True, round(level, 2), "Canonical inner payload validated."

    def _inspect_unprotected_or_malformed(
        self,
        packet: HydataPacket,
    ) -> Tuple[Optional[bytes], Optional[bytes], Optional[bytes], Optional[str]]:
        """Validate protection metadata and detect unprotected plaintext payloads before decrypting.

        Returns `(cipher_bytes, nonce_bytes, plaintext_leak_bytes, failure_reason)`.
        """
        p_info = packet.protection_info
        raw_payload = p_info.protected_payload.strip()

        # Check if payload is directly readable plaintext JSON (even if declared_encrypted=True)
        if raw_payload.startswith("{"):
            leak_bytes = raw_payload.encode("utf-8", errors="replace")
            return (
                None,
                None,
                leak_bytes,
                "Unprotected plaintext JSON transmitted directly on the wire; "
                "declared_encrypted metadata is untrusted and rejected.",
            )

        if p_info.mode != self.protection_mode or p_info.encoding != "hex":
            # Also try extracting plaintext bytes if attacker transmitted raw UTF-8 text
            leak_bytes = raw_payload.encode("utf-8", errors="replace")
            return (
                None,
                None,
                leak_bytes,
                f"Expected protection mode '{self.protection_mode}' with hex encoding, "
                f"received mode='{p_info.mode}', encoding='{p_info.encoding}'.",
            )

        try:
            nonce_bytes = binascii.unhexlify(p_info.nonce)
        except (binascii.Error, ValueError):
            return None, None, None, "Invalid protection nonce format (expected 16-byte hex)."

        if len(nonce_bytes) != 16:
            return None, None, None, "Invalid protection nonce length (expected 16 bytes)."

        try:
            cipher_bytes = binascii.unhexlify(raw_payload)
        except (binascii.Error, ValueError):
            return None, None, None, "Protected payload is not valid hex ciphertext."

        if len(cipher_bytes) < 20:
            return None, None, None, "Protected payload length is too short to contain valid sensor data."

        # Catch hex-encoded plaintext masquerading as ciphertext
        ok_plain, _, _ = self._try_parse_canonical_json(cipher_bytes, packet)
        if ok_plain:
            return (
                None,
                None,
                cipher_bytes,
                "Payload is readable plaintext encoded as hex without actual encryption.",
            )

        return cipher_bytes, nonce_bytes, None, None

    def _decrypt_bytes(
        self,
        cipher_bytes: bytes,
        secret_material: str,
        nonce_bytes: bytes,
        sequence_number: int,
    ) -> bytes:
        raise NotImplementedError

    def encrypt_bytes(
        self,
        plain_bytes: bytes,
        secret_material: str,
        nonce_bytes: bytes,
        sequence_number: int,
    ) -> bytes:
        raise NotImplementedError

    def decrypt_and_verify_protection(
        self,
        packet: HydataPacket,
        secret_material: str,
    ) -> DecryptionAttempt:
        cipher_bytes, nonce_bytes, leak_bytes, precheck_error = self._inspect_unprotected_or_malformed(packet)
        if precheck_error is not None:
            leak_level: Optional[float] = None
            valid_leak_bytes: Optional[bytes] = None
            if leak_bytes is not None:
                ok_leak, parsed_level, _ = self._try_parse_canonical_json(leak_bytes, packet)
                if ok_leak:
                    leak_level = parsed_level
                    valid_leak_bytes = leak_bytes
            return DecryptionAttempt(
                success=False,
                water_level=leak_level,
                canonical_payload_bytes=valid_leak_bytes,
                reason=precheck_error,
                is_plaintext_leak=True,
            )

        assert cipher_bytes is not None and nonce_bytes is not None
        recovered_bytes = self._decrypt_bytes(
            cipher_bytes=cipher_bytes,
            secret_material=secret_material,
            nonce_bytes=nonce_bytes,
            sequence_number=packet.sequence_number,
        )
        ok, level, parse_msg = self._try_parse_canonical_json(recovered_bytes, packet)
        if not ok:
            return DecryptionAttempt(
                success=False,
                water_level=None,
                canonical_payload_bytes=None,
                reason=f"Ciphertext decryption failed verification: {parse_msg}",
                is_plaintext_leak=False,
            )

        return DecryptionAttempt(
            success=True,
            water_level=level,
            canonical_payload_bytes=recovered_bytes,
            reason=(
                f"Payload recovered via {self.protection_mode}; "
                f"ciphertext prevented passive reading on the wire."
            ),
            is_plaintext_leak=False,
        )

    def build_protected_packet(
        self,
        device_id: str,
        cred_ref: str,
        secret_material: str,
        message_id: str,
        sequence_number: int,
        sent_at_ms: int,
        reading_type: str,
        water_level: float,
        nonce_hex: Optional[str] = None,
    ) -> HydataPacket:
        if nonce_hex is None:
            import os
            nonce_bytes = os.urandom(16)
            nonce_hex = binascii.hexlify(nonce_bytes).decode("ascii")
        else:
            nonce_bytes = binascii.unhexlify(nonce_hex)

        canonical_bytes = self.format_canonical_payload(
            device_id=device_id,
            message_id=message_id,
            sequence_number=sequence_number,
            reading_type=reading_type,
            water_level=water_level,
            sent_at_ms=sent_at_ms,
        )
        cipher_bytes = self.encrypt_bytes(
            plain_bytes=canonical_bytes,
            secret_material=secret_material,
            nonce_bytes=nonce_bytes,
            sequence_number=sequence_number,
        )
        protected_hex = binascii.hexlify(cipher_bytes).decode("ascii")

        auth_tag = self.compute_auth_tag(
            secret_material=secret_material,
            cred_ref=cred_ref,
            device_id=device_id,
            message_id=message_id,
            sequence_number=sequence_number,
            sent_at_ms=sent_at_ms,
            nonce_hex=nonce_hex,
        )
        integrity_tag = self.compute_integrity_tag(
            secret_material=secret_material,
            cred_ref=cred_ref,
            device_id=device_id,
            message_id=message_id,
            sequence_number=sequence_number,
            reading_type=reading_type,
            water_level=water_level,
            sent_at_ms=sent_at_ms,
            protected_payload=protected_hex,
            nonce_hex=nonce_hex,
        )

        from app.models import AuthInfo, IntegrityInfo, ProtectionInfo

        return HydataPacket(
            protocol_version=self.protocol_version,
            security_mode=self.mode_name,
            device_id=device_id,
            message_id=message_id,
            sequence_number=sequence_number,
            sent_at_ms=sent_at_ms,
            reading_type=reading_type,
            protection_info=ProtectionInfo(
                mode=self.protection_mode,
                encoding="hex",
                nonce=nonce_hex,
                protected_payload=protected_hex,
                declared_encrypted=True,
            ),
            auth_info=AuthInfo(
                cred_ref=cred_ref,
                scheme=self.auth_scheme,
                auth_tag=auth_tag,
            ),
            integrity_info=IntegrityInfo(
                scheme=self.integrity_scheme,
                scope="canonical_payload_and_ciphertext",
                integrity_tag=integrity_tag,
            ),
        )

    def compute_auth_tag(
        self,
        secret_material: str,
        cred_ref: str,
        device_id: str,
        message_id: str,
        sequence_number: int,
        sent_at_ms: int,
        nonce_hex: str,
    ) -> str:
        raise NotImplementedError

    def verify_auth_tag(
        self,
        packet: HydataPacket,
        expected_cred_ref: str,
        secret_material: str,
    ) -> Tuple[bool, str]:
        if packet.auth_info.cred_ref != expected_cred_ref:
            return (
                False,
                f"Credential reference mismatch: expected '{expected_cred_ref}', got '{packet.auth_info.cred_ref}'.",
            )
        if packet.auth_info.scheme != self.auth_scheme:
            return (
                False,
                f"Authentication scheme mismatch: expected '{self.auth_scheme}', got '{packet.auth_info.scheme}'.",
            )
        expected_tag = self.compute_auth_tag(
            secret_material=secret_material,
            cred_ref=expected_cred_ref,
            device_id=packet.device_id,
            message_id=packet.message_id,
            sequence_number=packet.sequence_number,
            sent_at_ms=packet.sent_at_ms,
            nonce_hex=packet.protection_info.nonce,
        )
        if not constant_time_equal(packet.auth_info.auth_tag, expected_tag):
            return (
                False,
                "Sender authentication tag verification failed (invalid device credential proof).",
            )
        return (
            True,
            f"Device '{packet.device_id}' authenticated via {self.auth_scheme} using credential '{expected_cred_ref}'.",
        )

    def compute_integrity_tag(
        self,
        secret_material: str,
        cred_ref: str,
        device_id: str,
        message_id: str,
        sequence_number: int,
        reading_type: str,
        water_level: float,
        sent_at_ms: int,
        protected_payload: str,
        nonce_hex: str,
    ) -> str:
        raise NotImplementedError

    def verify_integrity_tag(
        self,
        packet: HydataPacket,
        expected_cred_ref: str,
        secret_material: str,
        recovered_water_level: Optional[float],
    ) -> Tuple[bool, str]:
        if recovered_water_level is None:
            return (
                False,
                "Cannot verify message integrity because payload could not be recovered.",
            )
        if packet.integrity_info.scheme != self.integrity_scheme:
            return (
                False,
                f"Integrity scheme mismatch: expected '{self.integrity_scheme}', got '{packet.integrity_info.scheme}'.",
            )
        expected_tag = self.compute_integrity_tag(
            secret_material=secret_material,
            cred_ref=expected_cred_ref,
            device_id=packet.device_id,
            message_id=packet.message_id,
            sequence_number=packet.sequence_number,
            reading_type=packet.reading_type,
            water_level=recovered_water_level,
            sent_at_ms=packet.sent_at_ms,
            protected_payload=packet.protection_info.protected_payload,
            nonce_hex=packet.protection_info.nonce,
        )
        if not constant_time_equal(packet.integrity_info.integrity_tag, expected_tag):
            return (
                False,
                f"Integrity verification failed: payload tag mismatch for recovered reading {recovered_water_level:.2f}% (tampering detected).",
            )
        return (
            True,
            f"Integrity verified via {self.integrity_scheme}: message contents and reading {recovered_water_level:.2f}% are untampered.",
        )
