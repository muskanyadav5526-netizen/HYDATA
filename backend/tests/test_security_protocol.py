from __future__ import annotations

import binascii
import pytest

from app.security import get_security_provider


@pytest.mark.parametrize("mode", ["experimental", "standard_optional"])
def test_round_trip_protection_and_verification(mode: str) -> None:
    provider = get_security_provider(mode)
    secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    packet = provider.build_protected_packet(
        device_id="TANK-SENSOR-01",
        cred_ref="CRED-TS01-V1",
        secret_material=secret,
        message_id="MSG-ROUNDTRIP-1",
        sequence_number=1,
        sent_at_ms=1734000000000,
        reading_type="water_level_pct",
        water_level=20.0,
    )

    # Original reading must not appear directly in wire protected_payload
    assert "020.00" not in packet.protection_info.protected_payload
    assert "20.0" not in packet.protection_info.protected_payload

    auth_ok, _ = provider.verify_auth_tag(packet, "CRED-TS01-V1", secret)
    assert auth_ok is True

    dec = provider.decrypt_and_verify_protection(packet, secret)
    assert dec.success is True
    assert dec.water_level == 20.0

    int_ok, _ = provider.verify_integrity_tag(packet, "CRED-TS01-V1", secret, dec.water_level)
    assert int_ok is True


@pytest.mark.parametrize("mode", ["experimental", "standard_optional"])
def test_stream_malleability_caught_by_integrity_only(mode: str) -> None:
    provider = get_security_provider(mode)
    secret = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
    sent_ms = 1734000000123

    packet = provider.build_protected_packet(
        device_id="TANK-SENSOR-01",
        cred_ref="CRED-TS01-V1",
        secret_material=secret,
        message_id="MSG-TAMPER-1",
        sequence_number=2,
        sent_at_ms=sent_ms,
        reading_type="water_level_pct",
        water_level=20.0,
    )

    canonical = provider.format_canonical_payload(
        device_id="TANK-SENSOR-01",
        message_id="MSG-TAMPER-1",
        sequence_number=2,
        reading_type="water_level_pct",
        water_level=20.0,
        sent_at_ms=sent_ms,
    )
    pos = canonical.index(b'"level":"020.00"') + len(b'"level":"')
    cipher_bytes = bytearray(binascii.unhexlify(packet.protection_info.protected_payload))
    for i, (old_b, new_b) in enumerate(zip(b"020.00", b"090.00")):
        cipher_bytes[pos + i] ^= old_b ^ new_b
    packet.protection_info.protected_payload = binascii.hexlify(bytes(cipher_bytes)).decode("ascii")

    # Auth and encryption remain valid, integrity must catch 20% -> 90%
    auth_ok, _ = provider.verify_auth_tag(packet, "CRED-TS01-V1", secret)
    assert auth_ok is True

    dec = provider.decrypt_and_verify_protection(packet, secret)
    assert dec.success is True
    assert dec.water_level == 90.0

    int_ok, _ = provider.verify_integrity_tag(packet, "CRED-TS01-V1", secret, dec.water_level)
    assert int_ok is False
