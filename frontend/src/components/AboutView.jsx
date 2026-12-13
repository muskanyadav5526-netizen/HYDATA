import React from 'react';
import { AlertTriangle, Cpu, Fingerprint, Lock, ShieldCheck, ShieldOff } from 'lucide-react';

export function AboutView({ protocolInfo }) {
  const disclosures = [
    {
      title: 'Experimental Lightweight Protocol',
      badge: 'HYDATA-PROTO/1.0-EXP',
      text: (
        <>
          Uses a custom 8-word 32-bit Add-Rotate-XOR (ARX) sponge permutation built for hackathon education
          without AES, RSA, SHA-256, HMAC, or TLS. It is <strong>not production-grade cryptography</strong>.
        </>
      ),
    },
    {
      title: 'Optional Standard Comparison Mode',
      badge: 'STANDARD OPTIONAL',
      text: (
        <>
          An optional <code className="mono">HMAC-SHA256 + CTR</code> provider is modularized separately under{' '}
          <em>Settings</em> to contrast standard cryptographic primitives with the experimental prototype.
        </>
      ),
    },
    {
      title: 'Physical Thresholds vs. Verification',
      badge: 'INDEPENDENT LAYERS',
      text: (
        <>
          Operating bands (default demo: <code className="mono">0–25% Low</code>,{' '}
          <code className="mono">26–75% Medium</code>, <code className="mono">76–100% High</code>) are
          configurable and independent of security checks. Any reading fails if Auth, Encryption, Integrity, or Replay fails.
        </>
      ),
    },
    {
      title: 'Dynamic Security & Fail-Safe Lifecycle',
      badge: 'FAIL-CLOSED',
      text: (
        <>
          Security Status tracks <code className="mono">ACTIVE</code>, <code className="mono">ALERT</code>,{' '}
          <code className="mono">DEGRADED</code> (fail-closed rejection), and <code className="mono">OFFLINE</code>.
          Controller Status tracks <code className="mono">READY</code>, <code className="mono">PROCESSING</code>,{' '}
          <code className="mono">BLOCKED</code>, <code className="mono">SAFE MODE</code> (<code className="mono">FORCE_OFF</code> /{' '}
          <code className="mono">HOLD_LAST</code> / <code className="mono">FORCE_ON</code>), and <code className="mono">OFFLINE</code>.
        </>
      ),
    },
    {
      title: 'Transparent Rule & Interception Engine',
      badge: 'REPRODUCIBLE',
      text: (
        <>
          Backend modules construct genuine impersonation, wire interception, ciphertext tampering, and replay probes
          using deterministic rules (no fake AI/ML claims). Every packet verdict is computed independently by the Security Gateway.
        </>
      ),
    },
    {
      title: 'Software-Only Simulation Boundary',
      badge: 'HW LIMITATION',
      text: (
        <>
          Because virtual sensors and gateway execute in software, this prototype cannot stop physical flash extraction
          on field microcontrollers. Production deployments require hardware Secure Elements and standardized TLS/AEAD.
        </>
      ),
    },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Hero Architectural Blueprint Strip */}
      <div className="about-blueprint-hero">
        <div className="about-hero-overlay" />
        <div className="about-hero-content">
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', marginBottom: '6px' }}>
              <ShieldCheck size={18} color="#38bdf8" />
              <h3 style={{ margin: 0, fontSize: '1.08rem', color: '#f8fafc' }}>
                HYDATA — Smart City IoT Security Architecture
              </h3>
              <span className="badge badge-pass mono">
                <Lock size={11} /> Backend Enforced
              </span>
            </div>
            <p style={{ margin: 0, fontSize: '0.83rem', lineHeight: 1.55, color: '#cbd5e1', maxWidth: '760px' }}>
              Software-only smart water-tank monitoring and pump control simulation built for Problem Statement 4
              (<em>Protecting the City&apos;s Data</em>). Every sensor packet is verified across Authentication, Confidentiality,
              Integrity, and Replay gates before reaching the PLC Controller or trend graph.
            </p>
          </div>

          <div className="about-engine-specs mono">
            <div><span>MODE:</span> <strong>{protocolInfo.mode_name}</strong></div>
            <div><span>VERSION:</span> <strong>{protocolInfo.protocol_version}</strong></div>
            <div><span>AUTH:</span> <strong>{protocolInfo.auth_scheme}</strong></div>
            <div><span>INTEGRITY:</span> <strong>{protocolInfo.integrity_scheme}</strong></div>
          </div>
        </div>
      </div>

      {/* 3-Pillar Cryptographic Verification Pipeline */}
      <div className="about-pillars-grid">
        <div className="card-panel">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px', color: '#60a5fa', fontWeight: 700, fontSize: '0.88rem' }}>
            <Fingerprint size={16} />
            1. Device Authentication
          </div>
          <p style={{ margin: 0, fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            Registered sensors use server-side 256-bit secrets paired with public credential references
            (<code className="mono">cred_ref</code>). Unregistered (<code className="mono">ROGUE-01</code>) or spoofed identities fail verification.
          </p>
        </div>

        <div className="card-panel">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px', color: '#38bdf8', fontWeight: 700, fontSize: '0.88rem' }}>
            <Lock size={16} />
            2. Payload Confidentiality
          </div>
          <p style={{ margin: 0, fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            Sensor readings are sealed into hex ciphertext prior to wire transit. The gateway ignores untrusted
            flags (<code className="mono">declared_encrypted=true</code>) and rejects readable plaintext frames.
          </p>
        </div>

        <div className="card-panel">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px', color: '#34d399', fontWeight: 700, fontSize: '0.88rem' }}>
            <ShieldOff size={16} />
            3. Integrity &amp; Replay Defense
          </div>
          <p style={{ margin: 0, fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            Keyed payload tags catch in-transit modification (e.g., <code className="mono">68% → 90%</code>), while per-device
            monotonic sequence numbers and seen-ID checks drop replayed packets.
          </p>
        </div>
      </div>

      {/* Security Honesty 2-Column Scannable Grid */}
      <div className="card-panel" style={{ borderColor: 'rgba(245, 158, 11, 0.34)' }}>
        <div className="card-header" style={{ marginBottom: '12px' }}>
          <h3 className="card-title" style={{ color: '#fbbf24' }}>
            <AlertTriangle size={17} color="#fbbf24" />
            Security Honesty: Prototype Design &amp; Operational Boundaries
          </h3>
          <span className="badge badge-neutral mono">
            <Cpu size={12} color="#38bdf8" /> Judge Disclosure Matrix
          </span>
        </div>

        <div className="about-disclosures-grid">
          {disclosures.map((d) => (
            <div key={d.title} className="inspect-pane">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
                <strong style={{ fontSize: '0.82rem', color: '#f1f5f9' }}>{d.title}</strong>
                <span className="badge badge-neutral mono" style={{ fontSize: '0.62rem' }}>{d.badge}</span>
              </div>
              <p style={{ margin: 0, fontSize: '0.76rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                {d.text}
              </p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
