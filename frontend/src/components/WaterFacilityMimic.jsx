import React from 'react';
import { Activity, Droplets, Gauge } from 'lucide-react';

export function WaterFacilityMimic({ systemState, devices = [] }) {
  const rawLevel = systemState?.current_water_level;
  const level =
    rawLevel !== null && rawLevel !== undefined ? Math.max(0, Math.min(100, Number(rawLevel))) : 0;
  const hasLevel = rawLevel !== null && rawLevel !== undefined;

  const lowT = Number(systemState?.low_threshold ?? 25);
  const highT = Number(systemState?.high_threshold ?? 76);
  const pumpOn = (systemState?.pump_status || systemState?.motor_state) === 'ON';
  const ctrlStatus = systemState?.controller_status || 'READY';
  const band = systemState?.operating_band || 'Unknown';
  const onlineSensors = devices.filter((d) => d.status === 'ONLINE').length;

  const fillHeight = hasLevel ? Math.max(4, Math.round(level)) : 0;
  const fillTopY = 130 - fillHeight;
  const lowLineY = 130 - Math.max(0, Math.min(100, lowT));
  const highLineY = 130 - Math.max(0, Math.min(100, highT));
  const levelStroke = level <= lowT ? '#fb7185' : level >= highT ? '#f59e0b' : '#38bdf8';

  return (
    <div className="card-panel">
      <div className="card-header" style={{ marginBottom: '12px', flexWrap: 'wrap' }}>
        <h3 className="card-title">
          <Gauge size={16} color="#38bdf8" />
          Municipal Tank &amp; Pump Station Mimic
        </h3>
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
          <span className={`badge ${pumpOn ? 'badge-pass' : 'badge-neutral'} mono`}>
            Pump: {pumpOn ? 'ACTIVE (ON)' : 'STANDBY (OFF)'}
          </span>
          <span className="badge badge-neutral mono">
            {onlineSensors}/{devices.length} Sensors Online
          </span>
        </div>
      </div>

      <div className="scada-mimic-grid">
        {/* Architectural Tank Cutaway + Steel Piping + Centrifugal Pump */}
        <svg
          viewBox="0 0 320 176"
          width="100%"
          height="180"
          fill="none"
          role="img"
          aria-label={`Industrial tank showing ${hasLevel ? `${level.toFixed(1)}%` : 'no reading'} water level and pump ${pumpOn ? 'ON' : 'OFF'}`}
          style={{
            background: 'rgba(6, 10, 17, 0.84)',
            borderRadius: '10px',
            border: '1px solid rgba(148, 163, 184, 0.14)',
          }}
        >
          <defs>
            <linearGradient id="steelShellMon" x1="28" y1="24" x2="128" y2="140" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#1e293b" />
              <stop offset="50%" stopColor="#0f172a" />
              <stop offset="100%" stopColor="#1e293b" />
            </linearGradient>
            <linearGradient id="fluidFillMon" x1="78" y1="30" x2="78" y2="132" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#0ea5e9" stopOpacity="0.86" />
              <stop offset="100%" stopColor="#1e3a8a" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="pipeMetalMon" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#475569" />
              <stop offset="50%" stopColor="#1e293b" />
              <stop offset="100%" stopColor="#334155" />
            </linearGradient>
          </defs>

          <line x1="12" y1="150" x2="308" y2="150" stroke="#334155" strokeWidth="1.4" />
          <rect x="26" y="138" width="104" height="12" rx="2" fill="#1e293b" stroke="#475569" strokeWidth="1.2" />
          <rect x="30" y="26" width="96" height="112" rx="6" fill="url(#steelShellMon)" stroke="#64748b" strokeWidth="1.6" />
          <ellipse cx="78" cy="26" rx="48" ry="8" fill="#1e293b" stroke="#64748b" strokeWidth="1.5" />
          <rect x="38" y="30" width="80" height="100" rx="2" fill="#050810" stroke="rgba(148,163,184,0.22)" strokeWidth="1" />

          {hasLevel && fillHeight > 0 && (
            <>
              <rect x="39" y={fillTopY} width="78" height={fillHeight} fill="url(#fluidFillMon)" />
              <line x1="39" y1={fillTopY} x2="117" y2={fillTopY} stroke={levelStroke} strokeWidth="2" />
            </>
          )}

          <line x1="36" y1={highLineY} x2="122" y2={highLineY} stroke="#f59e0b" strokeWidth="1" strokeDasharray="3 2" opacity="0.85" />
          <line x1="36" y1={lowLineY} x2="122" y2={lowLineY} stroke="#f43f5e" strokeWidth="1" strokeDasharray="3 2" opacity="0.85" />
          <text x="125" y={highLineY + 3} fill="#fbbf24" fontSize="8" fontFamily="monospace">H {Math.round(highT)}%</text>
          <text x="125" y={lowLineY + 3} fill="#fda4af" fontSize="8" fontFamily="monospace">L {Math.round(lowT)}%</text>

          <rect x="69" y="10" width="18" height="12" rx="2" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.3" />
          <line x1="78" y1="22" x2="78" y2="30" stroke="#38bdf8" strokeWidth="1.5" />
          {hasLevel && (
            <line x1="78" y1="30" x2="78" y2={Math.max(32, fillTopY - 2)} stroke="rgba(56, 189, 248, 0.35)" strokeWidth="1.2" strokeDasharray="2 3" />
          )}
          <circle cx="78" cy="16" r="2.2" fill="#38bdf8" />

          <path d="M126 118H210" stroke="#334155" strokeWidth="10" strokeLinecap="round" />
          <path d="M126 118H210" stroke="url(#pipeMetalMon)" strokeWidth="6" />
          {pumpOn && (
            <line x1="205" y1="118" x2="129" y2="118" stroke="#34d399" strokeWidth="2.4" className="scada-pipe-flowing" />
          )}

          <rect x="160" y="110" width="16" height="16" rx="2" fill="#0f172a" stroke={pumpOn ? '#10b981' : '#64748b'} strokeWidth="1.4" />
          <circle cx="168" cy="118" r="3" fill={pumpOn ? '#10b981' : '#64748b'} />

          <rect x="206" y="88" width="84" height="62" rx="6" fill="#0f172a" stroke={pumpOn ? 'rgba(16, 185, 129, 0.55)' : '#475569'} strokeWidth="1.5" />
          <circle cx="242" cy="118" r="19" fill="#070b12" stroke={pumpOn ? '#10b981' : '#64748b'} strokeWidth="2" />
          <g className={pumpOn ? 'scada-impeller-spin' : ''} style={{ transformOrigin: '242px 118px' }}>
            <line x1="242" y1="104" x2="242" y2="132" stroke={pumpOn ? '#34d399' : '#64748b'} strokeWidth="2.4" strokeLinecap="round" />
            <line x1="228" y1="118" x2="256" y2="118" stroke={pumpOn ? '#34d399' : '#64748b'} strokeWidth="2.4" strokeLinecap="round" />
            <circle cx="242" cy="118" r="4" fill={pumpOn ? '#34d399' : '#94a3b8'} />
          </g>
          <circle cx="277" cy="99" r="3.5" fill={pumpOn ? '#10b981' : '#64748b'} />
          <text x="248" y="82" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace" fontWeight="700">
            PUMP STATION A-01
          </text>
          <text x="78" y="164" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace" fontWeight="700">
            TANK · {hasLevel ? `${level.toFixed(1)}%` : '--'}
          </text>
        </svg>

        {/* Precision Non-Wrapping Readout Stack */}
        <div className="scada-telemetry-readout">
          <div className="scada-metric-box">
            <div className="scada-metric-label">Tank Level</div>
            <div className="scada-metric-val mono" style={{ color: hasLevel ? levelStroke : '#94a3b8' }}>
              {hasLevel ? `${level.toFixed(1)}%` : '--'}
            </div>
            <div className="scada-metric-sub">Band: {band}</div>
          </div>

          <div className="scada-metric-box">
            <div className="scada-metric-label">Controller</div>
            <div
              className="scada-metric-val mono"
              style={{
                color:
                  ctrlStatus === 'READY'
                    ? '#34d399'
                    : ctrlStatus === 'BLOCKED' || ctrlStatus === 'SAFE MODE'
                    ? '#fbbf24'
                    : '#94a3b8',
              }}
            >
              {ctrlStatus}
            </div>
            <div className="scada-metric-sub">{systemState?.gateway_online ? 'Gateway Online' : 'Gateway Offline'}</div>
          </div>

          <div className="scada-metric-box">
            <div className="scada-metric-label">Actuator</div>
            <div className="scada-metric-val mono" style={{ color: pumpOn ? '#34d399' : '#cbd5e1', display: 'flex', alignItems: 'center', gap: '5px' }}>
              <Droplets size={13} color={pumpOn ? '#34d399' : '#64748b'} />
              {pumpOn ? 'PUMPING' : 'IDLE'}
            </div>
            <div className="scada-metric-sub">Policy: {systemState?.safe_mode_policy || 'FORCE_OFF'}</div>
          </div>

          <div className="scada-metric-box">
            <div className="scada-metric-label">Thresholds</div>
            <div className="scada-metric-val mono" style={{ fontSize: '0.86rem', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <Activity size={13} color="#38bdf8" />
              {lowT}% / {highT}%
            </div>
            <div className="scada-metric-sub">Low ON · High OFF</div>
          </div>
        </div>
      </div>
    </div>
  );
}
