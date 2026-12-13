from __future__ import annotations

import binascii
import struct
from typing import List

from app.security.base import SecurityProvider


# Odd 32-bit initialization constants for the experimental ARX sponge state.
_INITIAL_STATE: List[int] = [
    0x9E3779B9,
    0x7F4A7C15,
    0xF39CC060,
    0x5CEDC834,
    0x1082276B,
    0xF3A27251,
    0x8B6D2A53,
    0xC6EF3720,
]


def _rotl32(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (32 - shift))) & 0xFFFFFFFF


def _quarter_round(state: List[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _arx_permute(state: List[int], rounds: int = 10) -> None:
    """10-round 8-word ARX permutation (experimental educational primitive)."""
    for rnd in range(rounds):
        _quarter_round(state, 0, 4, 1, 5)
        _quarter_round(state, 2, 6, 3, 7)
        _quarter_round(state, 0, 5, 2, 7)
        _quarter_round(state, 1, 6, 3, 4)
        state[0] = (state[0] ^ (rnd + 0x13572468)) & 0xFFFFFFFF


def _sponge_absorb_and_squeeze(
    domain: bytes,
    secret_bytes: bytes,
    message: bytes,
    output_len: int,
) -> bytes:
    """Absorb domain-separated key and payload in 16-byte blocks and squeeze output_len bytes."""
    state = list(_INITIAL_STATE)
    framed_input = (
        struct.pack(">I", len(domain))
        + domain
        + struct.pack(">I", len(secret_bytes))
        + secret_bytes
        + struct.pack(">I", len(message))
        + message
    )
    # Pad with 0x80 and zeros to a 16-byte rate block boundary
    padded = bytearray(framed_input)
    padded.append(0x80)
    while len(padded) % 16 != 0:
        padded.append(0x00)

    for offset in range(0, len(padded), 16):
        w0, w1, w2, w3 = struct.unpack_from(">4I", padded, offset)
        state[0] ^= w0
        state[1] ^= w1
        state[2] ^= w2
        state[3] ^= w3
        _arx_permute(state)

    out = bytearray()
    while len(out) < output_len:
        out.extend(struct.pack(">4I", state[0], state[1], state[2], state[3]))
        if len(out) < output_len:
            _arx_permute(state)

    return bytes(out[:output_len])


class ExperimentalHydataProvider(SecurityProvider):
    """EXPERIMENTAL PROTOTYPE (Non-Production) Security Protocol: HYDATA-PROTO/1.0-EXP.

    Design Goals:
    - Original lightweight protocol built without AES, RSA, SHA-256, HMAC, or TLS.
    - Demonstrates clear separation of Authentication (`HYDATA-AUTH-EXP`),
      Stream Confidentiality (`experimental_arx_stream`), and Integrity (`HYDATA-INT-EXP`).
    - Stream XOR masking intentionally models why confidentiality alone is malleable
      against targeted byte-flipping unless coupled with an integrity verification tag.

    Security Honesty Notice:
    - NOT cryptographically proven or production-grade cryptography.
    - Should not be used on real infrastructure without standardized AEAD + TLS/DTLS.
    """

    mode_name = "experimental"
    protocol_version = "HYDATA-PROTO/1.0-EXP"
    protection_mode = "experimental_arx_stream"
    auth_scheme = "HYDATA-AUTH-EXP"
    integrity_scheme = "HYDATA-INT-EXP"
    is_experimental = True
    guarantee_label = "Experimental Prototype (Educational / Non-Production)"

    def _keystream(
        self,
        secret_material: str,
        nonce_bytes: bytes,
        sequence_number: int,
        length: int,
    ) -> bytes:
        context = nonce_bytes + struct.pack(">Q", sequence_number)
        return _sponge_absorb_and_squeeze(
            domain=b"HYDATA-KDF-ENC-V1",
            secret_bytes=secret_material.encode("utf-8"),
            message=context,
            output_len=length,
        )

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
        # Stream cipher XOR is symmetric between encryption and decryption.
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
        header_msg = f"{cred_ref}|{device_id}|{message_id}|{sequence_number}|{sent_at_ms}|{nonce_hex}".encode(
            "utf-8"
        )
        tag = _sponge_absorb_and_squeeze(
            domain=b"HYDATA-AUTH-EXP-V1",
            secret_bytes=secret_material.encode("utf-8"),
            message=header_msg,
            output_len=16,
        )
        return binascii.hexlify(tag).decode("ascii")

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
        canonical = self.format_canonical_payload(
            device_id=device_id,
            message_id=message_id,
            sequence_number=sequence_number,
            reading_type=reading_type,
            water_level=water_level,
            sent_at_ms=sent_at_ms,
        )
        integrity_msg = (
            canonical
            + b"|"
            + cred_ref.encode("utf-8")
            + b"|"
            + nonce_hex.encode("ascii")
            + b"|"
            + protected_payload.encode("utf-8")
        )
        tag = _sponge_absorb_and_squeeze(
            domain=b"HYDATA-INT-EXP-V1",
            secret_bytes=secret_material.encode("utf-8"),
            message=integrity_msg,
            output_len=16,
        )
        return binascii.hexlify(tag).decode("ascii")
