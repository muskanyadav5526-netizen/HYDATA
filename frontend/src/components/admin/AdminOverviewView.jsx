import React from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  MapPin,
  Radio,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { formatShortTimestamp, RiskBadge } from './adminBadges';

export function AdminOverviewView({
  overview,
  loading,
  onNavigateSubView,
  onSelectSensor,
  onInspectEventById,
}) {
  if (loading && !overview) {
    return (
      <div className="card-panel" style={{ textAlign: 'center', padding: '40px' }}>
        Loading database-derived infrastructure overview...
      </div>
    );
  }

  const m = overview?.metrics || {};
  const dist = m.risk_distribution || {};
  const attentionSensors = overview?.attention_sensors || [];
  const recentActivity = overview?.recent_sensor_activity || [];

  return (
    <div className="view-animate" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Primary Database-Derived Overview Metric Grid */}
      <div className="admin-kpi-grid">
        <div className="kpi-card tone-cyan">
          <div className="kpi-icon-ring cyan">
            <Cpu size={18} />
          </div>
          <div className="kpi-body">
            <div className="kpi-label">Registered Sensors</div>
            <div className="kpi-val mono">{m.total_registered_sensors ?? 'Unavailable'}</div>
            <div className="kpi-sub-row">
              Active: {m.active_sensors ?? 0} · Inactive: {m.inactive_sensors ?? 0}
            </div>
          </div>
        </div>

        <div className="kpi-card tone-sky">
          <div className="kpi-icon-ring sky">
            <Radio size={18} />
          </div>
          <div className="kpi-body">
            <div className="kpi-label">Total Messages</div>
            <div className="kpi-val mono">{m.total_transmitted_messages ?? 'Unavailable'}</div>
            <div className="kpi-sub-row">Distinct gateway packet logs</div>
          </div>
        </div>

        <div className="kpi-card tone-green">
          <div className="kpi-icon-ring green">
            <CheckCircle2 size={18} />
          </div>
          <div className="kpi-body">
            <div className="kpi-label">Accepted Readings</div>
            <div className="kpi-val mono" style={{ color: '#34d399' }}>
              {m.accepted_readings ?? 'Unavailable'}
            </div>
            <div className="kpi-sub-row">Verified &amp; trusted telemetry</div>
          </div>
        </div>

        <div className="kpi-card tone-red">
          <div className="kpi-icon-ring red">
            <XCircle size={18} />
          </div>
          <div className="kpi-body">
            <div className="kpi-label">Rejected Readings</div>
            <div className="kpi-val mono" style={{ color: '#fda4af' }}>
              {m.rejected_readings ?? 'Unavailable'}
            </div>
            <div className="kpi-sub-row">Blocked by Security Gateway</div>
          </div>
        </div>

        <div className="kpi-card tone-amber">
          <div className="kpi-icon-ring amber">
            <ShieldAlert size={18} />
          </div>
          <div className="kpi-body">
            <div className="kpi-label">Suspicious Events</div>
            <div className="kpi-val mono" style={{ color: '#fbbf24' }}>
              {m.suspicious_security_events ?? 'Unavailable'}
            </div>
            <div className="kpi-sub-row">
              Incl. {m.unregistered_device_attempts ?? 0} rogue/unregistered probes
            </div>
          </div>
        </div>

        <div className="kpi-card tone-amber">
          <div className="kpi-icon-ring amber">
            <AlertTriangle size={18} />
          </div>
          <div className="kpi-body">
            <div className="kpi-label">Sensors Need Attention</div>
            <div className="kpi-val mono" style={{ color: m.sensors_requiring_attention > 0 ? '#fda4af' : '#34d399' }}>
              {m.sensors_requiring_attention ?? 'Unavailable'}
            </div>
            <div className="kpi-sub-row">
              High Risk: {dist.high_risk ?? 0} · Attention: {dist.attention ?? 0}
            </div>
          </div>
        </div>
      </div>

      {/* Risk Distribution + Quick Navigation */}
      <div className="admin-overview-split">
        <div className="card-panel">
          <div className="card-header" style={{ marginBottom: '12px' }}>
            <h3 className="card-title">
              <AlertTriangle size={16} color="#a78bfa" />
              Sensor Supervision Priority
            </h3>
            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => onNavigateSubView('sensors')}
              >
                Registered Sensors <ArrowRight size={13} />
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => onNavigateSubView('map')}
              >
                <MapPin size={13} color="#38bdf8" />
                Geographical Map
              </button>
            </div>
          </div>

          <div className="admin-risk-summary-bar">
            <div className="admin-risk-chip healthy">
              <span>Healthy</span>
              <strong className="mono">{dist.healthy ?? 0}</strong>
            </div>
            <div className="admin-risk-chip attention">
              <span>Attention</span>
              <strong className="mono">{dist.attention ?? 0}</strong>
            </div>
            <div className="admin-risk-chip high">
              <span>High Risk</span>
              <strong className="mono">{dist.high_risk ?? 0}</strong>
            </div>
            <div className="admin-risk-chip unknown">
              <span>Insufficient Data</span>
              <strong className="mono">{dist.insufficient_data ?? 0}</strong>
            </div>
          </div>

          {attentionSensors.length === 0 ? (
            <div className="empty-state">
              No registered sensors currently meet Attention or High Risk thresholds.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '12px' }}>
              {attentionSensors.map((s) => (
                <button
                  key={s.device_id}
                  type="button"
                  className="admin-attention-row"
                  onClick={() => onSelectSensor(s.device_id)}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: '3px', minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <strong className="mono" style={{ color: '#f8fafc', fontSize: '0.84rem' }}>
                        {s.device_id}
                      </strong>
                      <RiskBadge riskLevel={s.risk_level} />
                      <span className="badge badge-neutral" style={{ fontSize: '0.66rem' }}>
                        {s.location_display}
                      </span>
                    </div>
                    <span style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', textAlign: 'left' }}>
                      {s.risk_reason}
                    </span>
                  </div>
                  <ArrowRight size={15} color="#a78bfa" style={{ flexShrink: 0 }} />
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Recent Sensor Activity Feed */}
        <div className="card-panel">
          <div className="card-header" style={{ marginBottom: '12px' }}>
            <h3 className="card-title">
              <Activity size={16} color="#38bdf8" />
              Recent Sensor Activity
            </h3>
            <span className="badge badge-neutral mono">{recentActivity.length} latest logs</span>
          </div>

          {recentActivity.length === 0 ? (
            <div className="empty-state">No transmitted packets recorded in selected window.</div>
          ) : (
            <div className="activity-list">
              {recentActivity.map((ev) => {
                const ok = ev.overall_decision === 'ACCEPTED';
                return (
                  <div
                    key={ev.log_id}
                    className="activity-row"
                    role="button"
                    tabIndex={0}
                    onClick={() => onInspectEventById(ev.log_id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onInspectEventById(ev.log_id);
                      }
                    }}
                    title="Inspect wire packet details"
                  >
                    <span className={`activity-dot ${ok ? 'pass' : 'fail'}`} />
                    <span className="activity-time mono">{formatShortTimestamp(ev.created_at)}</span>
                    <strong className="mono" style={{ fontSize: '0.74rem', color: '#e2e8f0' }}>
                      {ev.device_id}
                    </strong>
                    <span className={`badge ${ok ? 'badge-pass' : 'badge-fail'} mono`} style={{ fontSize: '0.62rem' }}>
                      {ev.overall_decision}
                    </span>
                    <span className="activity-reason">
                      {ev.rejection_reason || ev.attack_event_type || 'Verified sensor reading'}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
