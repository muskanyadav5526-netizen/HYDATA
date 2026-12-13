import React from 'react';
import { Play, ShieldAlert, SlidersHorizontal, Sparkles } from 'lucide-react';

function getIllustrativeBand(level, lowThreshold, highThreshold) {
  if (level <= lowThreshold) return { label: 'Low', color: '#fb7185' };
  if (level >= highThreshold) return { label: 'High', color: '#fbbf24' };
  return { label: 'Medium', color: '#38bdf8' };
}

const PRESET_OPTIONS = [
  {
    id: 'automatic_attack_sequence',
    label: 'Automatic Attack Sequence',
    tag: 'DEFAULT PRESET',
    hint: 'Runs Auth → Encryption → Integrity → Replay sequentially, then verifies original packet.',
  },
  {
    id: 'normal_transmission',
    label: 'Normal Transmission',
    tag: 'BASELINE',
    hint: 'Clean protected channel delivery without attacker interference.',
  },
  {
    id: 'custom_attack',
    label: 'Custom Attack',
    tag: 'SINGLE VECTOR',
    hint: 'Demonstrate one selected attack scenario independently.',
  },
];

const CUSTOM_ATTACK_OPTIONS = [
  { id: 'authentication_attack', label: '1. Authentication Attack (Rogue Impersonation)' },
  { id: 'encryption_attack', label: '2. Encryption Attack (Ciphertext Interception)' },
  { id: 'integrity_attack', label: '3. Integrity Attack (Payload Tampering -> 90%)' },
  { id: 'replay_attack', label: '4. Replay Attack (Stale Packet Resend)' },
];

export function ConfigureSimulation({
  devices,
  selectedDeviceId,
  onSelectDeviceId,
  waterLevel,
  onChangeWaterLevel,
  preset,
  onChangePreset,
  customAttackType,
  onChangeCustomAttackType,
  lowThreshold,
  highThreshold,
  onRunSimulation,
  simProgressText,
  simStage,
  busy,
}) {
  const numericVal = waterLevel === '' ? 0 : Math.max(0, Math.min(100, Number(waterLevel) || 0));
  const band = getIllustrativeBand(numericVal, lowThreshold, highThreshold);
  const selectedPresetMeta = PRESET_OPTIONS.find((p) => p.id === preset) || PRESET_OPTIONS[0];

  return (
    <section className="card-panel config-strip-panel" aria-label="Configure Simulation">
      <div className="config-top-row">
        <div className="config-strip-title">
          <SlidersHorizontal size={15} color="#a78bfa" />
          <span>Configure Simulation</span>
        </div>

        <div className="config-status-right">
          {simProgressText && (
            <span className={`badge ${busy ? 'badge-violet' : 'badge-neutral'} mono`}>
              <Sparkles size={11} />
              {simProgressText}
            </span>
          )}
          <span className="badge badge-neutral" style={{ color: band.color, fontSize: '0.68rem' }}>
            Band: {band.label}
          </span>
        </div>
      </div>

      <div className={`config-controls-grid ${preset === 'custom_attack' ? 'with-custom-attack' : ''}`}>
        {/* 1. Sensor Selector */}
        <div className="config-field-group">
          <label htmlFor="hydata-sensor-select" className="config-mini-label">
            Select Sensor
          </label>
          <select
            id="hydata-sensor-select"
            className="select mono"
            value={selectedDeviceId}
            onChange={(e) => onSelectDeviceId(e.target.value)}
            disabled={busy}
          >
            {devices.map((d) => (
              <option key={d.device_id} value={d.device_id}>
                {d.device_id} — {d.device_name} ({d.status})
              </option>
            ))}
          </select>
        </div>

        {/* 2. Reading Value Slider + Numeric Input */}
        <div className="config-field-group config-slider-col">
          <div className="config-slider-head">
            <label htmlFor="hydata-reading-input" className="config-mini-label" style={{ marginBottom: 0 }}>
              Water-Level Reading: <strong className="mono" style={{ color: '#38bdf8', fontSize: '0.84rem' }}>{numericVal}%</strong>
            </label>
          </div>
          <div className="config-slider-row">
            <div style={{ flex: 1, minWidth: 0 }}>
              <input
                type="range"
                min="0"
                max="100"
                step="1"
                aria-label="Reading Value Slider"
                className="hydata-slider"
                value={numericVal}
                style={{
                  background: `linear-gradient(90deg, #8b5cf6 0%, #38bdf8 ${numericVal}%, rgba(148, 163, 184, 0.24) ${numericVal}%, rgba(148, 163, 184, 0.24) 100%)`,
                }}
                onChange={(e) => onChangeWaterLevel(e.target.value)}
                disabled={busy}
              />
              <div className="slider-scale-labels mono">
                <span>0%</span>
                <span>50%</span>
                <span>100%</span>
              </div>
            </div>

            <div className="reading-input-wrap">
              <input
                id="hydata-reading-input"
                type="number"
                min="0"
                max="100"
                step="1"
                className="reading-input"
                value={waterLevel}
                onChange={(e) => onChangeWaterLevel(e.target.value)}
                disabled={busy}
              />
              <span className="reading-unit">%</span>
            </div>
          </div>
        </div>

        {/* 3. Scenario Preset Selector (3 Presets) */}
        <div className="config-field-group">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '6px', marginBottom: '4px' }}>
            <label htmlFor="hydata-preset-select" className="config-mini-label" style={{ marginBottom: 0 }}>
              Scenario Preset
            </label>
            {preset === 'automatic_attack_sequence' && (
              <span className="preset-default-badge">DEFAULT PRESET</span>
            )}
          </div>
          <select
            id="hydata-preset-select"
            className="select"
            value={preset}
            onChange={(e) => onChangePreset(e.target.value)}
            disabled={busy}
          >
            {PRESET_OPTIONS.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.label}{opt.id === 'automatic_attack_sequence' ? ' (Default)' : ''}
              </option>
            ))}
          </select>
        </div>

        {/* 4. Conditional Custom Attack Selector (visible ONLY when Custom Attack is active) */}
        {preset === 'custom_attack' && (
          <div className="config-field-group view-animate">
            <label htmlFor="hydata-custom-attack-select" className="config-mini-label" style={{ color: '#fda4af' }}>
              <ShieldAlert size={11} style={{ verticalAlign: '-1px', marginRight: '4px' }} />
              Select Attack
            </label>
            <select
              id="hydata-custom-attack-select"
              className="select"
              value={customAttackType}
              onChange={(e) => onChangeCustomAttackType(e.target.value)}
              disabled={busy}
              style={{ borderColor: 'rgba(244, 63, 94, 0.4)' }}
            >
              {CUSTOM_ATTACK_OPTIONS.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* 5. Single Primary CTA: RUN SIMULATION */}
        <div className="config-cta-col">
          <button
            type="button"
            className="send-reading-btn"
            onClick={onRunSimulation}
            disabled={busy}
          >
            <Play size={15} fill="currentColor" />
            {busy ? (simStage ? 'Simulating...' : 'Starting...') : 'RUN SIMULATION'}
          </button>
        </div>
      </div>

      <div className="config-preset-hint">{selectedPresetMeta.hint}</div>
    </section>
  );
}
