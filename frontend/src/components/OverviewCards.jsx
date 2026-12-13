import React from 'react';
import {
  Activity,
  CheckCircle2,
  Cpu,
  Droplets,
  Power,
  ShieldAlert,
} from 'lucide-react';

export function OverviewCards({ systemState, stats, devices }) {
  const onlineCount = devices.filter((d) => d.status === 'ONLINE').length;
  const currentLevel =
    systemState.current_water_level !== null && systemState.current_water_level !== undefined
      ? `${Number(systemState.current_water_level).toFixed(1)}%`
      : '--';
  const motorOn = systemState.motor_state === 'ON';

  return (
    <section className="kpi-grid" aria-label="System Overview">
      <div className="kpi-card">
        <div className="kpi-label">
          <span>Accepted Water Level</span>
          <Droplets size={15} color="#22d3ee" />
        </div>
        <div className="kpi-value" style={{ color: '#22d3ee' }}>
          {currentLevel}
        </div>
        <div className="kpi-sub">Gateway-verified readings only</div>
      </div>

      <div className="kpi-card">
        <div className="kpi-label">
          <span>Simulated Motor</span>
          <Power size={15} color={motorOn ? '#34d399' : '#94a3b8'} />
        </div>
        <div className="kpi-value" style={{ color: motorOn ? '#34d399' : '#e2e8f0' }}>
          {systemState.motor_state}
        </div>
        <div className="kpi-sub">
          Pump {motorOn ? 'active (filling)' : 'idle (standby)'}
        </div>
      </div>

      <div className="kpi-card">
        <div className="kpi-label">
          <span>Registered Devices</span>
          <Cpu size={15} color="#38bdf8" />
        </div>
        <div className="kpi-value">{devices.length}</div>
        <div className="kpi-sub">
          {onlineCount} ONLINE / {devices.length - onlineCount} OFFLINE
        </div>
      </div>

      <div className="kpi-card">
        <div className="kpi-label">
          <span>Total Messages</span>
          <Activity size={15} color="#a78bfa" />
        </div>
        <div className="kpi-value">{stats.total_messages}</div>
        <div className="kpi-sub">Processed by Security Gateway</div>
      </div>

      <div className="kpi-card">
        <div className="kpi-label">
          <span>Accepted Messages</span>
          <CheckCircle2 size={15} color="#10b981" />
        </div>
        <div className="kpi-value" style={{ color: '#34d399' }}>
          {stats.accepted_messages}
        </div>
        <div className="kpi-sub">Passed all 4 mandatory checks</div>
      </div>

      <div className="kpi-card">
        <div className="kpi-label">
          <span>Rejected / Attacks</span>
          <ShieldAlert size={15} color="#f43f5e" />
        </div>
        <div className="kpi-value" style={{ color: '#fb7185' }}>
          {stats.rejected_messages}
        </div>
        <div className="kpi-sub">Blocked before controller</div>
      </div>
    </section>
  );
}
