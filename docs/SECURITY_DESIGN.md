# HYDATA Security Architecture & Protocol Design

> **Hackathon Track**: Problem Statement 4 — Protecting the City's Data  
> **Scope**: Software-Only Smart Water Tank & Pump Control IoT Security Simulation

---

## 1. System Architecture & Trust Boundaries

HYDATA enforces a strict trust boundary between untrusted network inputs (virtual sensors / attackers) and smart-city actuation (water pump controller):

```text
+-----------------------+     Wire Packet      +-------------------------+
| Virtual Water Sensors | ===================> |    Security Gateway     |
|  & Attack Simulator   |  (HYDATA-PROTO/1.0-EXP)  |  (7-Step Verification)  |
+-----------------------+                      +------------+------------+
                                                            |
                              +-----------------------------+-----------------------------+
                              | ALL 4 CHECKS PASS                                         | ANY CHECK FAILS
                              v                                                           v
               +-----------------------------+                             +-----------------------------+
               |     Smart Tank Controller   |                             |   Attack Audit & Drop Log   |
               | (Hysteresis Motor Logic)    |                             |  (Motor & Graph Untouched)  |
               +--------------+--------------+                             +-----------------------------+
                              |
                              v
               +-----------------------------+
               |   Virtual Pump Motor (ON/   |
               |   OFF) & Accepted Telemetry |
               +-----------------------------+
```

### Key Architectural Rules
1. **Backend Authority**: The React frontend never evaluates packet authenticity or decides whether a message is accepted. All verification occurs strictly inside the FastAPI `SecurityGateway`.
2. **Fail-Closed Dispatch**: The `TankController` is only invoked after `Authentication`, `Encryption`, `Integrity`, and `Replay` all return `PASS`.
3. **Secret Isolation**: Per-device secrets (`secret_material`) are generated and stored exclusively in SQLite server-side. Only non-sensitive `cred_ref` identifiers (`CRED-TS01-V1`) are returned to the API or frontend.
4. **Sequence Window Protection**: Rejected packets (even with high forged sequence numbers) never advance `last_accepted_seq` or mark `message_id` as seen, preventing sequence-desynchronization denial-of-service.

---

## 2. Device Registration & Provisioning

1. Each authorized sensor registers with a unique `device_id`, descriptive `device_name`, and `tank_id`.
2. On registration (`POST /api/devices/register`), the backend generates:
   - `cred_ref`: public credential identifier included in message headers (`auth_info.cred_ref`).
   - `secret_material`: 256-bit random secret stored only in the backend `devices` table.
   - `last_accepted_seq`: initialized to `0`.
3. Unregistered or revoked devices fail immediately at gateway authentication.

---

## 3. Structured Communication Envelope (`HydataPacket`)

```json
{
  "protocol_version": "HYDATA-PROTO/1.0-EXP",
  "security_mode": "experimental",
  "device_id": "TANK-SENSOR-01",
  "message_id": "MSG-A1B2C3D4E5",
  "sequence_number": 2,
  "sent_at_ms": 1734000000000,
  "reading_type": "water_level_pct",
  "protection_info": {
    "mode": "experimental_arx_stream",
    "encoding": "hex",
    "nonce": "<16-byte hex nonce>",
    "protected_payload": "<opaque hex ciphertext>",
    "declared_encrypted": true
  },
  "auth_info": {
    "cred_ref": "CRED-TS01-V1",
    "scheme": "HYDATA-AUTH-EXP",
    "auth_tag": "<128-bit hex authentication tag>"
  },
  "integrity_info": {
    "scheme": "HYDATA-INT-EXP",
    "scope": "canonical_payload_and_ciphertext",
    "integrity_tag": "<128-bit hex integrity tag>"
  }
}
```

### Why `declared_encrypted` is Never Trusted
Attackers or misconfigured firmware can set `declared_encrypted: true` on raw JSON payloads. The gateway ignores `declared_encrypted` as proof and instead:
1. Checks that `protection_info.mode` matches the active encrypted scheme (`experimental_arx_stream` or `standard_sha256_ctr`) and `encoding == "hex"`.
2. Rejects directly readable JSON or hex-encoded plaintext.
3. Decrypts `protected_payload` using the device's secret + nonce + sequence number and validates that the recovered UTF-8 JSON matches outer envelope fields (`device_id`, `message_id`, `seq`, `type`, `ts`, and `0 <= level <= 100`).

---

## 4. Ordered 7-Step Gateway Decision Pipeline

1. **Receive packet** at `SecurityGateway.process_packet`.
2. **Identify sender** via SQLite `devices` table lookup (`device_id`).
3. **Verify Authentication (`auth_info`)**: Confirm `device_id` exists, is not `REVOKED`, matches `cred_ref`, and passes `auth_tag` verification over header identity fields.
4. **Verify Encryption / Confidentiality (`protection_info`)**: Confirm protected format, decrypt ciphertext with device keystream, and validate canonical inner payload schema.
5. **Verify Integrity (`integrity_info`)**: Recompute keyed integrity tag over the recovered canonical payload, `cred_ref`, `nonce`, and `protected_payload` bytes. Reject on mismatch.
6. **Verify Replay & Freshness**: Confirm `sequence_number > 0`, `sequence_number > last_accepted_seq`, and `(device_id, message_id)` has not been previously accepted.
7. **Final Decision**: `ACCEPTED` only if all four checks pass; otherwise `REJECTED` with every failed check and diagnostic explanation recorded in `message_logs`.

---

## 5. Security Honesty: Experimental Prototype vs. Optional Standard Mode

### Primary Mode (`experimental_hydata_v1` — Experimental Prototype)
- **Implementation**: `backend/app/security/experimental_protocol.py`
- **Mechanism**: An original lightweight 256-bit (8 × 32-bit word) **Add-Rotate-XOR (ARX) sponge permutation** with domain-separated subkey absorption (`HYDATA-AUTH-EXP-V1`, `HYDATA-KDF-ENC-V1`, `HYDATA-INT-EXP-V1`). No AES, RSA, SHA-256, HMAC, or TLS is used in this primary mode.
- **Educational Purpose**: Clearly separates Authentication, Stream Confidentiality, Integrity, and Replay protection, and intentionally demonstrates **stream-cipher malleability** (`C' = C ⊕ P_old ⊕ P_new`): flipping ciphertext reading bytes from `20.0%` to `90.0%` still passes Authentication and Encryption format/decryption checks, proving why **Confidentiality alone without Integrity cannot prevent silent data tampering**.
- **Limitation Notice**: This custom ARX mechanism is an **experimental educational prototype** and is **NOT production-grade cryptography**. It has not undergone formal cryptanalytic evaluation against differential, linear, or algebraic attacks.

### Optional Standard Mode (`standard_hmac_optional`)
- **Implementation**: `backend/app/security/standard_optional.py`
- **Mechanism**: Separately modularized comparison provider using Python standard library `hmac` + `hashlib.sha256` (RFC 2104 HMAC-SHA256 authentication & integrity tags paired with SHA-256-CTR stream encryption in Encrypt-then-MAC).
- **Production Recommendation**: Real smart-city deployments should use standardized AEAD ciphers (`AES-256-GCM`, `ChaCha20-Poly1305`, or `ASCON` for constrained MCUs) over `TLS 1.3` / `DTLS 1.3`, with public-key provisioning / mutual TLS (`mTLS`) and per-session ephemeral key exchange.

### Software-Only Simulation Limitations
1. **No Hardware Secret Protection**: Because both virtual sensors and the gateway run in software on one host, this prototype **cannot prevent physical extraction of secrets from real microcontroller flash memory**. Production nodes require hardware Secure Elements (`ATECC608B`, TPM 2.0, or ARM TrustZone).
2. **Pre-Shared Symmetric Keys**: Both modes use symmetric per-device secrets rather than asymmetric PKI/ECDH key agreement.
3. **Local Transport Simulation**: Connection interruption and packet interception are modeled in software without radio-layer jamming or physical network interfaces.
