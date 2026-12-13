import React from 'react';
import { Play, RefreshCw, ShieldAlert, Sparkles, Wifi, WifiOff } from 'lucide-react';

const SCENARIOS = [
  {
    id: 'normal',
    label: '1. Normal Valid Message',
    desc: 'Registered device, encrypted, intact & fresh',
    isAttack: false,
  },
  {
    id: 'fake_device',
    label: '2. Fake / Rogue Device',
    desc: 'Unregistered FAKE-SENSOR-99 fails auth',
    isAttack: true,
  },
  {
    id: 'unprotected',
    label: '3. Unprotected Plaintext',
    desc: 'Plaintext JSON (spoofed encrypted flag) fails encryption',
    isAttack: true,
  },
  {
    id: 'modified_reading',
    label: '4. Modified Reading (MITM)',
    desc: 'Ciphertext bit-flip (e.g. 20% -> 90%) fails integrity',
    isAttack: true,
  },
  {
    id: 'replay',
    label: '5. Replayed Old Message',
    desc: 'Re-sends accepted packet; fails replay sequence check',
    isAttack: true,
  },
  {
    id: 'combined',
    label: '6. Combined Attack',
    desc: 'Invalid auth + plaintext + tampered + stale sequence',
    isAttack: true,
  },
  {
    id: 'connection_interruption',
    label: '7. Connection Interruption',
    desc: 'Disconnect -> outage drop -> reconnect -> recovery',
    isAttack: true,
  },
];

export function SimulationControls({
  devices,
  selectedDeviceId,
  onSelectDeviceId,
  waterLevel,
  onChangeWaterLevel,
  modifiedWaterLevel,
  onChangeModifiedWaterLevel,
  scenario,
  onChangeScenario,
  onGenerateReading,
  onRunSimulation,
  onRunConnectionCycle,
  onToggleConnection,
  busy,
}) {
  const selectedDevice = devices.find((d) => d.device_id === selectedDeviceId) || devices[0];
  const isOffline = selectedDevice?.status === 'DISCONNECTED';

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            <ShieldAlert size={18} color="#38bdf8" />
            Simulation & Attack Lab
          </h2>
          <p className="panel-subtitle">
            Generates real wire packets and executes backend gateway verification
          </p>
        </div>
        {selectedDevice && (
          <button
            type="button"
            className={`btn btn-sm ${isOffline ? 'btn-primary' : 'btn-danger'}`}
            onClick={() => onToggleConnection(selectedDevice.device_id, isOffline ? 'ONLINE' : 'DISCONNECTED')}
            disabled={busy}
          >
            {isOffline ? <Wifi size={14} /> : <WifiOff size={14} />}
            {isOffline ? 'Reconnect Sensor' : 'Simulate Disconnect'}
          </button>
        )}
      </div>

      <div className="field-group">
        <label className="field-label" htmlFor="sim-device-select">
          <span>Registered Virtual Sensor</span>
          {selectedDevice && (
            <span className="mono" style={{ color: isOffline ? '#fb7185' : '#34d399' }}>
              {selectedDevice.status} | seq #{selectedDevice.last_accepted_seq}
            </span>
          )}
        </label>
        <select
          id="sim-device-select"
          className="select"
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

      <div className="field-group">
        <label className="field-label" htmlFor="water-level-input">
          <span>
            {scenario === 'modified_reading' ? 'Original Sensor Reading (%)' : 'Water-Level Reading (%)'}
          </span>
          <span className="mono">{Number(waterLevel).toFixed(1)}%</span>
        </label>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
          <input
            id="water-level-input"
            type="number"
            min="0"
            max="100"
            step="0.5"
            className="input"
            value={waterLevel}
            onChange={(e) => onChangeWaterLevel(e.target.value)}
            disabled={busy}
          />
          <button
            type="button"
            className="btn"
            style={{ whiteSpace: 'nowrap' }}
            onClick={onGenerateReading}
            disabled={busy}
            title="Generate a realistic new water-level reading"
          >
            <Sparkles size={15} color="#22d3ee" />
            Generate
          </button>
        </div>
        <input
          type="range"
          min="0"
          max="100"
          step="1"
          value={Number(waterLevel) || 0}
          onChange={(e) => onChangeWaterLevel(e.target.value)}
          style={{ width: '100%', marginTop: '6px', accentColor: '#22d3ee' }}
          disabled={busy}
        />
      </div>

      {(scenario === 'modified_reading' || scenario === 'combined') && (
        <div className="field-group">
          <label className="field-label" htmlFor="tampered-level-input">
            <span style={{ color: '#fb7185' }}>Attacker Tampered Value (%)</span>
            <span className="mono" style={{ color: '#fb7185' }}>
              {Number(waterLevel).toFixed(1)}% → {Number(modifiedWaterLevel).toFixed(1)}%
            </span>
          </label>
          <input
            id="tampered-level-input"
            type="number"
            min="0"
            max="100"
            step="0.5"
            className="input"
            value={modifiedWaterLevel}
            onChange={(e) => onChangeModifiedWaterLevel(e.target.value)}
            disabled={busy}
          />
        </div>
      )}

      <div className="field-group">
        <div className="field-label">
          <span>Select Security Scenario</span>
        </div>
        <div className="scenario-grid">
          {SCENARIOS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => onChangeScenario(item.id)}
              className={`scenario-btn ${item.isAttack ? 'attack' : ''} ${scenario === item.id ? 'active' : ''}`}
              disabled={busy}
            >
              <span className="scenario-name">{item.label}</span>
              <span className="scenario-desc">{item.desc}</span>
            </button>
          ))}
        </div>
      </div>

      {scenario === 'connection_interruption' ? (
        <button
          type="button"
          className="btn btn-primary"
          style={{ width: '100%' }}
          onClick={onRunConnectionCycle}
          disabled={busy}
        >
          <RefreshCw size={16} />
          {busy ? 'Running Outage & Recovery Cycle...' : 'Run Outage & Recovery Cycle'}
        </button>
      ) : (
        <button
          type="button"
          className={`btn ${scenario === 'normal' ? 'btn-primary' : 'btn-danger'}`}
          style={{ width: '100%' }}
          onClick={onRunSimulation}
          disabled={busy}
        >
          <Play size={16} />
          {busy ? 'Transmitting to Gateway...' : 'Send Message to Security Gateway'}
        </button>
      )}
    </div>
  );
}
