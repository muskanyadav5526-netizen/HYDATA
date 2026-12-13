import React, { useEffect, useState } from 'react';
import { PlusCircle, RotateCcw, Settings, X } from 'lucide-react';

export function SettingsModal({
  open,
  onClose,
  systemState,
  protocolInfo,
  onSaveConfig,
  onOpenRegister,
  onResetDemo,
  busy,
}) {
  const [lowThreshold, setLowThreshold] = useState(systemState.low_threshold);
  const [highThreshold, setHighThreshold] = useState(systemState.high_threshold);
  const [securityMode, setSecurityMode] = useState(systemState.security_mode);
  const [staleTimeout, setStaleTimeout] = useState(systemState.stale_timeout_seconds ?? 120);
  const [safeModePolicy, setSafeModePolicy] = useState(systemState.safe_mode_policy || 'FORCE_OFF');
  const [channelProfile, setChannelProfile] = useState(
    systemState.channel_profile || 'AUTO_EVENT_ENGINE'
  );

  useEffect(() => {
    setLowThreshold(systemState.low_threshold);
    setHighThreshold(systemState.high_threshold);
    setSecurityMode(systemState.security_mode);
    setStaleTimeout(systemState.stale_timeout_seconds ?? 120);
    setSafeModePolicy(systemState.safe_mode_policy || 'FORCE_OFF');
    setChannelProfile(systemState.channel_profile || 'AUTO_EVENT_ENGINE');
  }, [
    systemState.low_threshold,
    systemState.high_threshold,
    systemState.security_mode,
    systemState.stale_timeout_seconds,
    systemState.safe_mode_policy,
    systemState.channel_profile,
    open,
  ]);

  if (!open) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    await onSaveConfig({
      low_threshold: Number(lowThreshold),
      high_threshold: Number(highThreshold),
      security_mode: securityMode,
      stale_timeout_seconds: Number(staleTimeout),
      safe_mode_policy: safeModePolicy,
      channel_profile: channelProfile,
    });
    onClose();
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="HYDATA Settings">
      <div className="modal-card">
        <div className="card-header">
          <h3 className="card-title">
            <Settings size={17} color="#38bdf8" />
            HYDATA System Settings
          </h3>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', marginBottom: '8px' }}>
            <div>
              <label className="field-label" htmlFor="set-low">
                Low Band Max (Pump ON %)
              </label>
              <input
                id="set-low"
                type="number"
                min="0"
                max="98"
                className="input"
                value={lowThreshold}
                onChange={(e) => setLowThreshold(e.target.value)}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="set-high">
                High Band Min (Pump OFF %)
              </label>
              <input
                id="set-high"
                type="number"
                min="2"
                max="100"
                className="input"
                value={highThreshold}
                onChange={(e) => setHighThreshold(e.target.value)}
              />
            </div>
          </div>
          <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '12px' }}>
            Illustrative demo bands (0&ndash;{lowThreshold}% Low, {Number(lowThreshold) + 1}&ndash;{Number(highThreshold) - 1}% Medium, {highThreshold}&ndash;100% High) — configurable demonstration thresholds, not universal water-safety standards.
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', marginBottom: '12px' }}>
            <div>
              <label className="field-label" htmlFor="set-stale-timeout">
                Stale Reading Timeout (sec)
              </label>
              <input
                id="set-stale-timeout"
                type="number"
                min="5"
                max="86400"
                className="input"
                value={staleTimeout}
                onChange={(e) => setStaleTimeout(e.target.value)}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="set-safe-policy">
                Safe Mode Fail-Safe Policy
              </label>
              <select
                id="set-safe-policy"
                className="select"
                value={safeModePolicy}
                onChange={(e) => setSafeModePolicy(e.target.value)}
              >
                <option value="FORCE_OFF">FORCE_OFF (Demo: Turn Pump OFF)</option>
                <option value="HOLD_LAST">HOLD_LAST (Demo: Keep Last State)</option>
                <option value="FORCE_ON">FORCE_ON (Demo: Keep Pump ON)</option>
              </select>
            </div>
          </div>

          <div style={{ marginBottom: '12px' }}>
            <label className="field-label" htmlFor="set-channel-profile">
              Channel Simulation Engine Profile
            </label>
            <select
              id="set-channel-profile"
              className="select"
              value={channelProfile}
              onChange={(e) => setChannelProfile(e.target.value)}
            >
              <option value="AUTO_EVENT_ENGINE">
                AUTO_EVENT_ENGINE — Deterministic Rule-Based Attack Engine
              </option>
              <option value="CLEAN_CHANNEL">
                CLEAN_CHANNEL — Normal Protected Transmissions Only
              </option>
            </select>
          </div>

          <div style={{ marginBottom: '12px' }}>
            <label className="field-label" htmlFor="set-mode">
              Gateway Security Protocol Mode
            </label>
            <select
              id="set-mode"
              className="select"
              value={securityMode}
              onChange={(e) => setSecurityMode(e.target.value)}
            >
              <option value="experimental">
                HYDATA-PROTO/1.0-EXP — Experimental Prototype (Custom ARX Lightweight)
              </option>
              <option value="standard_optional">
                HYDATA-PROTO/1.0-STD-OPT — Optional Standard Mode (HMAC-SHA256 + CTR)
              </option>
            </select>
            <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)', marginTop: '5px' }}>
              Active: {protocolInfo.guarantee_label}
            </div>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', justifyContent: 'space-between', marginTop: '16px' }}>
            <div style={{ display: 'flex', gap: '8px' }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  onClose();
                  onOpenRegister();
                }}
              >
                <PlusCircle size={14} color="#38bdf8" />
                Register Sensor
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={async () => {
                  await onResetDemo();
                  onClose();
                }}
                disabled={busy}
              >
                <RotateCcw size={14} />
                Reset Demo
              </button>
            </div>

            <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
              Save Settings
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
