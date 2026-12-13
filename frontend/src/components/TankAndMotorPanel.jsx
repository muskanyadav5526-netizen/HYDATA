import React, { useEffect, useState } from 'react';
import { Gauge, Settings2, Waves } from 'lucide-react';

export function TankAndMotorPanel({ systemState, onSaveConfig, busy }) {
  const [lowThreshold, setLowThreshold] = useState(systemState.low_threshold);
  const [highThreshold, setHighThreshold] = useState(systemState.high_threshold);
  const [securityMode, setSecurityMode] = useState(systemState.security_mode);
  const [editing, setEditing] = useState(false);

  useEffect(() => {
    setLowThreshold(systemState.low_threshold);
    setHighThreshold(systemState.high_threshold);
    setSecurityMode(systemState.security_mode);
  }, [systemState.low_threshold, systemState.high_threshold, systemState.security_mode]);

  const level = Math.max(0, Math.min(100, Number(systemState.current_water_level ?? 0)));
  const motorOn = systemState.motor_state === 'ON';

  const handleSubmit = async (e) => {
    e.preventDefault();
    await onSaveConfig({
      low_threshold: Number(lowThreshold),
      high_threshold: Number(highThreshold),
      security_mode: securityMode,
    });
    setEditing(false);
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            <Waves size={18} color="#22d3ee" />
            Smart Water Tank & Controller
          </h2>
          <p className="panel-subtitle">
            Only ACCEPTED gateway readings drive pump control logic
          </p>
        </div>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => setEditing((v) => !v)}
          disabled={busy}
        >
          <Settings2 size={14} />
          {editing ? 'Close Config' : 'Configure'}
        </button>
      </div>

      <div className="tank-layout">
        <div className="tank-vessel" aria-label={`Water level ${level}%`}>
          <div className="tank-water" style={{ height: `${level}%` }} />
          <div
            className="tank-threshold-line"
            style={{
              bottom: `${systemState.high_threshold}%`,
              borderColor: '#f59e0b',
              color: '#fbbf24',
            }}
          >
            HIGH {systemState.high_threshold}%
          </div>
          <div
            className="tank-threshold-line"
            style={{
              bottom: `${systemState.low_threshold}%`,
              borderColor: '#f43f5e',
              color: '#fda4af',
            }}
          >
            LOW {systemState.low_threshold}%
          </div>
          <div className="tank-level-overlay">
            <span style={{ fontSize: '1.35rem' }}>{level.toFixed(1)}%</span>
            <span style={{ fontSize: '0.68rem', color: '#cbd5e1' }}>ACCEPTED</span>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '10px 12px',
              borderRadius: '10px',
              background: 'var(--bg-elevated)',
              border: `1px solid ${motorOn ? 'rgba(16,185,129,0.45)' : 'var(--border-subtle)'}`,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Gauge size={18} color={motorOn ? '#34d399' : '#94a3b8'} />
              <div>
                <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                  Virtual Pump Motor
                </div>
                <div style={{ fontWeight: 700, color: motorOn ? '#34d399' : '#e2e8f0' }}>
                  {motorOn ? 'RUNNING (ON)' : 'STANDBY (OFF)'}
                </div>
              </div>
            </div>
            <span className={`badge ${motorOn ? 'badge-online' : 'badge-neutral'}`}>
              {systemState.motor_state}
            </span>
          </div>

          <div
            style={{
              padding: '10px 12px',
              borderRadius: '10px',
              background: 'var(--bg-input)',
              border: '1px solid var(--border-subtle)',
              fontSize: '0.79rem',
              lineHeight: 1.45,
            }}
          >
            <div style={{ color: 'var(--text-muted)', fontSize: '0.7rem', marginBottom: '3px' }}>
              LATEST CONTROLLER DECISION
            </div>
            <div>{systemState.last_controller_reason}</div>
          </div>

          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', fontSize: '0.75rem' }}>
            <span className="badge badge-neutral">
              Pump ON &le; {systemState.low_threshold}%
            </span>
            <span className="badge badge-neutral">
              Pump OFF &ge; {systemState.high_threshold}%
            </span>
          </div>
        </div>
      </div>

      {editing && (
        <form
          onSubmit={handleSubmit}
          style={{
            marginTop: '14px',
            paddingTop: '14px',
            borderTop: '1px solid var(--border-subtle)',
          }}
        >
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
            <div className="field-group">
              <label className="field-label" htmlFor="cfg-low">
                Low Threshold (Pump ON %)
              </label>
              <input
                id="cfg-low"
                type="number"
                min="0"
                max="98"
                step="1"
                className="input"
                value={lowThreshold}
                onChange={(e) => setLowThreshold(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label className="field-label" htmlFor="cfg-high">
                High Threshold (Pump OFF %)
              </label>
              <input
                id="cfg-high"
                type="number"
                min="2"
                max="100"
                step="1"
                className="input"
                value={highThreshold}
                onChange={(e) => setHighThreshold(e.target.value)}
              />
            </div>
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor="cfg-mode">
              Security Protocol Provider
            </label>
            <select
              id="cfg-mode"
              className="select"
              value={securityMode}
              onChange={(e) => setSecurityMode(e.target.value)}
            >
              <option value="experimental">
                Experimental Prototype (CG-PROTO/1.0-EXP — Custom ARX Lightweight)
              </option>
              <option value="standard_optional">
                Optional Standard Mode (CG-PROTO/1.0-STD-OPT — HMAC-SHA256 + CTR)
              </option>
            </select>
          </div>

          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            Save Thresholds & Protocol Mode
          </button>
        </form>
      )}
    </div>
  );
}
