from __future__ import annotations

import hashlib
import hmac
import struct

from app.security.base import SecurityProvider


class StandardOptionalProvider(SecurityProvider):
    """OPTIONAL Standard-Primitive Reference Provider (HYDATA-PROTO/1.0-STD-OPT).

    Separately documented optional module using Python standard-library RFC 2104
    HMAC-SHA256 for domain-separated authentication/integrity and SHA-256 CTR
    stream masking (Encrypt-then-MAC).

    Included strictly as an optional comparison mode to contrast standardized
    cryptographic primitives against the experimental hackathon protocol.
    Production IoT deployments should additionally use standardized AEAD
    (AES-256-GCM / ChaCha20-Poly1305) over TLS 1.3 / DTLS 1.3 with hardware key storage.
    """

    mode_name = "standard_optional"
    protocol_version = "HYDATA-PROTO/1.0-STD-OPT"
    protection_mode = "standard_sha256_ctr"
    auth_scheme = "HMAC-SHA256-AUTH"
    integrity_scheme = "HMAC-SHA256-INT"
    is_experimental = False
    guarantee_label = "Optional Standard Primitive Mode (HMAC-SHA256 + SHA256-CTR)"

    def _derive_subkey(self, secret_material: str, purpose: bytes) -> bytes:
        return hmac.new(
            secret_material.encode("utf-8"),
            purpose,
            hashlib.sha256,
        ).digest()

    def _keystream(
        self,
        secret_material: str,
        nonce_bytes: bytes,
        sequence_number: int,
        length: int,
    ) -> bytes:
        enc_key = self._derive_subkey(secret_material, b"HYDATA-STD-ENC-KEY")
        out = bytearray()
        counter = 0
        while len(out) < length:
            block_input = nonce_bytes + struct.pack(">QI", sequence_number, counter)
            out.extend(hmac.new(enc_key, block_input, hashlib.sha256).digest())
            counter += 1
        return bytes(out[:length])

    def encrypt_bytes(
        self,
        plain_bytes: bytes,
        secret_material: str,
        nonce_bytes: bytes,
        sequence_number: int,
    ) -> bytes:
        ks = self._keystream(secret_material, nonce_bytes, sequence_number, len(plain_bytes))
        return bytes(b ^ k for b, k in zip(plain_bytes, ks))

    def _decrypt_bytes(
        self,
        cipher_bytes: bytes,
        secret_material: str,
        nonce_bytes: bytes,
        sequence_number: int,
    ) -> bytes:
        return self.encrypt_bytes(cipher_bytes, secret_material, nonce_bytes, sequence_number)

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
        auth_key = self._derive_subkey(secret_material, b"HYDATA-STD-AUTH-KEY")
        msg = f"{cred_ref}|{device_id}|{message_id}|{sequence_number}|{sent_at_ms}|{nonce_hex}".encode(
            "utf-8"
        )
        return hmac.new(auth_key, msg, hashlib.sha256).hexdigest()[:32]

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
        int_key = self._derive_subkey(secret_material, b"HYDATA-STD-INT-KEY")
        canonical = self.format_canonical_payload(
            device_id=device_id,
            message_id=message_id,
            sequence_number=sequence_number,
            reading_type=reading_type,
            water_level=water_level,
            sent_at_ms=sent_at_ms,
        )
        msg = (
            canonical
            + b"|"
            + cred_ref.encode("utf-8")
            + b"|"
            + nonce_hex.encode("ascii")
            + b"|"
            + protected_payload.encode("utf-8")
        )
        return hmac.new(int_key, msg, hashlib.sha256).hexdigest()[:32]
