import React from 'react';
import { Droplet, Power, Radio, Server, ShieldAlert, ShieldCheck, Check, WifiOff, AlertTriangle } from 'lucide-react';

function formatReadingTimeOnly(iso) {
  if (!iso) return '--:--:--';
  return new Date(iso).toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function formatReadingDateShort(iso) {
  if (!iso) return 'Awaiting data';
  return new Date(iso).toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

function getSecurityAppearance(status) {
  switch (status) {
    case 'ACTIVE':
      return { tone: 'green', textColor: '#34d399', icon: ShieldCheck, sub: 'Checks online' };
    case 'ALERT':
      return { tone: 'amber', textColor: '#fbbf24', icon: ShieldAlert, sub: 'Threats Detected' };
    case 'DEGRADED':
      return { tone: 'red', textColor: '#fb7185', icon: AlertTriangle, sub: 'Service fault' };
    case 'OFFLINE':
    default:
      return { tone: 'grey', textColor: '#cbd5e1', icon: WifiOff, sub: 'Gateway offline' };
  }
}

function getControllerAppearance(status) {
  switch (status) {
    case 'READY':
      return { tone: 'green', textColor: '#34d399', sub: 'Operational' };
    case 'PROCESSING':
      return { tone: 'blue', textColor: '#60a5fa', sub: 'Evaluating...' };
    case 'BLOCKED':
      return { tone: 'amber', textColor: '#fbbf24', sub: 'Packet blocked' };
    case 'SAFE MODE':
      return { tone: 'red', textColor: '#fb7185', sub: 'Awaiting Valid Data' };
    case 'OFFLINE':
    default:
      return { tone: 'grey', textColor: '#cbd5e1', sub: 'Ctrl offline' };
  }
}

function MiniWaveSpark({ color, active = true }) {
  return (
    <svg viewBox="0 0 36 22" width="34" height="22" fill="none" aria-hidden="true" style={{ opacity: active ? 0.85 : 0.35, flexShrink: 0 }}>
      <path
        d="M2 18 C 8 16, 12 13, 16 11 C 21 9, 26 5, 34 4"
        stroke={color}
        strokeWidth="1.7"
        strokeLinecap="round"
      />
      <rect x="4" y="16" width="2.2" height="5" rx="1" fill={color} opacity="0.35" />
      <rect x="10" y="13" width="2.2" height="8" rx="1" fill={color} opacity="0.48" />
      <rect x="16" y="10" width="2.2" height="11" rx="1" fill={color} opacity="0.62" />
      <rect x="22" y="7" width="2.2" height="14" rx="1" fill={color} opacity="0.76" />
      <rect x="28" y="5" width="2.2" height="16" rx="1" fill={color} opacity="0.9" />
    </svg>
  );
}

export function SummaryCards({
  systemState,
  latestAccepted,
  flowPhase,
  backendOffline,
  onAcknowledgeSecurity,
  onClearControllerBlock,
  busy,
}) {
  const numericLevel =
    systemState.current_water_level !== null && systemState.current_water_level !== undefined
      ? Math.max(0, Math.min(100, Number(systemState.current_water_level)))
      : null;
  const level = numericLevel !== null ? `${Math.round(numericLevel)}%` : '--';
  const band = systemState.operating_band || 'Medium';
  const lastTime = formatReadingTimeOnly(latestAccepted?.recorded_at || null);
  const lastDate = formatReadingDateShort(latestAccepted?.recorded_at || null);

  const effectiveSecurityStatus = backendOffline
    ? 'OFFLINE'
    : systemState.security_status || 'ACTIVE';
  const secReason = backendOffline
    ? 'Backend gateway API unreachable.'
    : systemState.security_status_reason;

  const effectiveControllerStatus = backendOffline
    ? 'OFFLINE'
    : flowPhase === 'processing_controller'
    ? 'PROCESSING'
    : systemState.controller_status || 'READY';
  const ctrlReason = backendOffline
    ? 'Controller API unreachable.'
    : systemState.controller_status_reason;

  const pumpStatus = systemState.pump_status || systemState.motor_state || 'OFF';
  const pumpOn = pumpStatus === 'ON';

  const secMeta = getSecurityAppearance(effectiveSecurityStatus);
  const ctrlMeta = getControllerAppearance(effectiveControllerStatus);
  const SecIcon = secMeta.icon;

  return (
    <section className="kpi-strip-5" aria-label="System Summary">
      {/* 1. Water Level */}
      <div className="kpi-card tone-cyan" title={`Latest accepted reading (${band} operating band)`}>
        <div className="kpi-icon-ring cyan">
          <Droplet size={19} />
        </div>
        <div className="kpi-body">
          <div className="kpi-label">Water Level</div>
          <div className="kpi-val mono">{level}</div>
          <div className="kpi-progress-track">
            <div className="kpi-progress-fill" style={{ width: `${numericLevel ?? 0}%` }} />
          </div>
        </div>
        <MiniWaveSpark color="#38bdf8" />
      </div>

      {/* 2. Security Status */}
      <div className={`kpi-card tone-${secMeta.tone}`} title={secReason}>
        <div className={`kpi-icon-ring ${secMeta.tone}`}>
          <SecIcon size={19} />
        </div>
        <div className="kpi-body">
          <div className="kpi-label">Security Status</div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '7px', flexWrap: 'wrap' }}>
            <div className="kpi-val" style={{ color: secMeta.textColor, fontSize: '1.12rem' }}>
              {effectiveSecurityStatus}
            </div>
            {effectiveSecurityStatus === 'ALERT' && onAcknowledgeSecurity && (
              <button
                type="button"
                className="summary-action-btn"
                onClick={onAcknowledgeSecurity}
                disabled={busy}
              >
                Acknowledge
              </button>
            )}
          </div>
          <div className="kpi-sub-row">
            <span>{secMeta.sub}</span>
          </div>
        </div>
        <MiniWaveSpark color={secMeta.textColor} />
      </div>

      {/* 3. Last Reading */}
      <div className="kpi-card tone-sky" title="Timestamp of most recent gateway-accepted reading">
        <div className="kpi-icon-ring sky">
          <Radio size={18} />
        </div>
        <div className="kpi-body">
          <div className="kpi-label">Last Reading</div>
          <div className="kpi-val mono" style={{ fontSize: '1.12rem' }}>{lastTime}</div>
          <div className="kpi-sub-row">
            <span>
              {systemState.reading_age_seconds !== null && systemState.reading_age_seconds !== undefined
                ? `${lastDate} · ${Math.round(systemState.reading_age_seconds)}s ago`
                : lastDate}
            </span>
          </div>
        </div>
        <MiniWaveSpark color="#22d3ee" />
      </div>

      {/* 4. Controller Status */}
      <div className={`kpi-card tone-${ctrlMeta.tone}`} title={ctrlReason}>
        <div className={`kpi-icon-ring ${ctrlMeta.tone}`}>
          <Server size={18} />
        </div>
        <div className="kpi-body">
          <div className="kpi-label">Controller Status</div>
          <div className="kpi-val" style={{ color: ctrlMeta.textColor, fontSize: '1.12rem' }}>
            {effectiveControllerStatus}
          </div>
          <div className="kpi-sub-row">
            <span>
              {effectiveControllerStatus === 'SAFE MODE'
                ? `${systemState.safe_mode_policy}`
                : ctrlMeta.sub}
            </span>
            {effectiveControllerStatus === 'BLOCKED' && onClearControllerBlock && (
              <button
                type="button"
                className="summary-action-btn"
                onClick={onClearControllerBlock}
                disabled={busy}
              >
                Ready
              </button>
            )}
          </div>
        </div>
        <MiniWaveSpark color={ctrlMeta.textColor} />
      </div>

      {/* 5. Pump Status */}
      <div
        className={`kpi-card ${pumpOn ? 'tone-green' : 'tone-slate'}`}
        title="Simulated water pump motor state (updated only by trusted controller decisions)"
      >
        <div className={`kpi-icon-ring ${pumpOn ? 'green' : 'slate'}`}>
          <Power size={18} />
        </div>
        <div className="kpi-body">
          <div className="kpi-label">Pump Status</div>
          <div
            className="kpi-val mono"
            style={{ color: pumpOn ? '#34d399' : '#f1f5f9', display: 'flex', alignItems: 'center', gap: '6px' }}
          >
            <span
              className={pumpOn ? 'live-beacon' : ''}
              style={{
                width: '7px',
                height: '7px',
                borderRadius: '50%',
                background: pumpOn ? '#10b981' : '#64748b',
                display: 'inline-block',
              }}
            />
            {pumpStatus}
          </div>
          <div className="kpi-sub-row">
            <span>{pumpOn ? 'Actuator filling tank' : 'Standby'}</span>
          </div>
        </div>
        <MiniWaveSpark color={pumpOn ? '#34d399' : '#64748b'} active={pumpOn} />
      </div>
    </section>
  );
}
