import React from 'react';
import {
  CircleSlash,
  History,
  LockOpen,
  ShieldAlert,
  Zap,
} from 'lucide-react';

export function AttackSimulationPanel({
  waterLevel,
  tamperedWaterLevel,
  onChangeTamperedWaterLevel,
  onTriggerAttack,
  busy,
}) {
  const currentNum = waterLevel === '' ? 20 : Math.max(0, Math.min(100, Number(waterLevel) || 0));

  return (
    <section className="card-panel attack-panel" aria-label="Attack Simulation">
      <div className="attack-panel-head">
        <div>
          <h3 className="card-title">
            <ShieldAlert size={17} color="#fb7185" />
            Attack Simulation
          </h3>
          <p className="attack-panel-sub">
            Deliberately transmit a malicious or unprotected message to test gateway detection (normal sensor sends remain secure)
          </p>
        </div>

        <div className="tamper-inline-box">
          <span style={{ color: '#fda4af', fontWeight: 600, fontSize: '0.75rem' }}>
            Tamper Target ({Math.round(currentNum)}% &rarr;)
          </span>
          <div className="reading-input-wrap" style={{ borderColor: 'rgba(244, 63, 94, 0.5)' }}>
            <input
              type="number"
              min="0"
              max="100"
              step="1"
              aria-label="Tamper Target Reading"
              className="reading-input"
              style={{ width: '48px', padding: '4px 6px', fontSize: '0.82rem' }}
              value={tamperedWaterLevel}
              onChange={(e) => onChangeTamperedWaterLevel(e.target.value)}
              disabled={busy}
            />
            <span className="reading-unit" style={{ padding: '4px 7px', fontSize: '0.74rem' }}>%</span>
          </div>
        </div>
      </div>

      <div className="attack-btn-grid">
        <button
          type="button"
          className="attack-trigger-btn"
          onClick={() => onTriggerAttack('fake_device')}
          disabled={busy}
        >
          <CircleSlash size={16} color="#fb7185" />
          <span>
            <span className="attack-btn-title">Fake Device Attack</span>
            <span className="attack-btn-sub">Unregistered FAKE-SENSOR-99 &rarr; Auth FAIL</span>
          </span>
        </button>

        <button
          type="button"
          className="attack-trigger-btn"
          onClick={() => onTriggerAttack('unprotected')}
          disabled={busy}
        >
          <LockOpen size={16} color="#fbbf24" />
          <span>
            <span className="attack-btn-title">Unprotected Message Attack</span>
            <span className="attack-btn-sub">Plaintext payload without cipher &rarr; Encryption FAIL</span>
          </span>
        </button>

        <button
          type="button"
          className="attack-trigger-btn"
          onClick={() => onTriggerAttack('modified_reading')}
          disabled={busy}
        >
          <Zap size={16} color="#fb7185" />
          <span>
            <span className="attack-btn-title">Message Tampering Attack</span>
            <span className="attack-btn-sub">
              Alter {Math.round(currentNum)}% &rarr; {Math.round(Number(tamperedWaterLevel) || 0)}% in transit &rarr; Integrity FAIL
            </span>
          </span>
        </button>

        <button
          type="button"
          className="attack-trigger-btn"
          onClick={() => onTriggerAttack('replay')}
          disabled={busy}
        >
          <History size={16} color="#a78bfa" />
          <span>
            <span className="attack-btn-title">Replay Attack</span>
            <span className="attack-btn-sub">Re-send old accepted packet &rarr; Replay FAIL</span>
          </span>
        </button>
      </div>
    </section>
  );
}
