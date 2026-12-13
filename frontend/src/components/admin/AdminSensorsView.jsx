import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Cpu,
  Eye,
  MapPin,
  Search,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react';
import { api } from '../../api/client';
import { formatShortTimestamp, OperationalBadge, RiskBadge } from './adminBadges';

export function AdminSensorsView({
  sensorsData,
  loading,
  selectedSensorId,
  onSelectSensorId,
  onRefresh,
  onInspectEventById,
  windowRange,
}) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [zoneFilter, setZoneFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('recent');

  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [editingLoc, setEditingLoc] = useState(false);
  const [zoneInput, setZoneInput] = useState('');
  const [latInput, setLatInput] = useState('');
  const [lngInput, setLngInput] = useState('');
  const [noteInput, setNoteInput] = useState('');
  const [locMsg, setLocMsg] = useState('');
  const [locErr, setLocErr] = useState('');

  const sensors = sensorsData?.sensors || [];

  const zoneOptions = useMemo(() => {
    const names = new Set();
    sensors.forEach((s) => {
      if (s.zone) names.add(s.zone);
    });
    return Array.from(names).sort();
  }, [sensors]);

  const filteredSensors = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = sensors.filter((s) => {
      if (q && !s.device_id.toLowerCase().includes(q) && !s.device_name.toLowerCase().includes(q)) {
        return false;
      }
      if (statusFilter !== 'ALL' && s.operational_status !== statusFilter) return false;
      if (riskFilter !== 'ALL' && s.risk_level !== riskFilter) return false;
      if (zoneFilter === 'UNCONFIGURED' && s.location_configured) return false;
      if (zoneFilter !== 'ALL' && zoneFilter !== 'UNCONFIGURED' && s.zone !== zoneFilter) return false;
      return true;
    });

    const sorted = [...list];
    sorted.sort((a, b) => {
      if (sortBy === 'rejection_rate') {
        return (b.rejection_rate_pct ?? -1) - (a.rejection_rate_pct ?? -1);
      }
      if (sortBy === 'suspicious') {
        return (b.suspicious_events || 0) - (a.suspicious_events || 0);
      }
      if (sortBy === 'id') {
        return a.device_id.localeCompare(b.device_id);
      }
      const ta = a.last_communication_at ? new Date(a.last_communication_at).getTime() : 0;
      const tb = b.last_communication_at ? new Date(b.last_communication_at).getTime() : 0;
      return tb - ta;
    });
    return sorted;
  }, [sensors, search, statusFilter, riskFilter, zoneFilter, sortBy]);

  const activeId = selectedSensorId || (filteredSensors[0]?.device_id || null);

  useEffect(() => {
    let cancelled = false;
    if (!activeId) {
      setDetail(null);
      return undefined;
    }
    setDetailLoading(true);
    api
      .getAdminSensorDetail(activeId, windowRange)
      .then((res) => {
        if (!cancelled) {
          setDetail(res);
          const s = res.sensor;
          setZoneInput(s.zone || '');
          setLatInput(s.latitude != null ? String(s.latitude) : '');
          setLngInput(s.longitude != null ? String(s.longitude) : '');
          setNoteInput(s.location_note || 'Simulated Demo Sensor Coordinates');
          setLocMsg('');
          setLocErr('');
        }
      })
      .catch(() => {
        if (!cancelled) setDetail(null);
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeId, windowRange]);

  const handleSaveLocation = async (e) => {
    e.preventDefault();
    if (!activeId) return;
    setLocMsg('');
    setLocErr('');

    const hasLat = latInput.trim() !== '';
    const hasLng = lngInput.trim() !== '';
    if (hasLat !== hasLng) {
      setLocErr('Provide both simulated latitude and longitude, or leave both blank.');
      return;
    }

    try {
      const res = await api.updateSensorLocation(activeId, {
        zone: zoneInput.trim() || null,
        latitude: hasLat ? Number(latInput) : null,
        longitude: hasLng ? Number(lngInput) : null,
        is_simulated_location: true,
        location_note: noteInput.trim() || 'Simulated Demo Coordinates',
      });
      setEditingLoc(false);
      setLocMsg('Simulated demo location saved.');
      if (res?.sensor) {
        setDetail((prev) => (prev ? { ...prev, sensor: res.sensor } : prev));
      }
      if (onRefresh) onRefresh();
    } catch (err) {
      setLocErr(err.message || 'Failed to save simulated location.');
    }
  };

  if (loading && sensors.length === 0) {
    return (
      <div className="card-panel" style={{ textAlign: 'center', padding: '40px' }}>
        Loading Registered Sensor Intelligence...
      </div>
    );
  }

  return (
    <div className="view-animate" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Unified Notice + Filter & Sort Controls */}
      <div className="card-panel">
        <div className="card-header" style={{ marginBottom: '12px', flexWrap: 'wrap' }}>
          <div>
            <h3 className="card-title">
              <Cpu size={17} color="#a78bfa" />
              Registered Sensor Intelligence ({filteredSensors.length}/{sensors.length})
            </h3>
            <p style={{ margin: '4px 0 0', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Populated automatically from the existing Sensor Registry (`System Settings → Register Sensor`). Operational status and security risk are evaluated independently.
            </p>
          </div>
          <span className="badge badge-violet mono">Rule-Based Scoring Active</span>
        </div>

        <div className="admin-filters-bar">
          <div className="admin-search-wrap">
            <Search size={14} color="#64748b" />
            <input
              type="text"
              className="admin-search-input"
              aria-label="Search sensor by ID or name"
              placeholder="Search sensor ID or name..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <select
            aria-label="Filter by operational status"
            className="select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="ALL">Status: All</option>
            <option value="ONLINE">Status: ONLINE</option>
            <option value="DISCONNECTED">Status: DISCONNECTED</option>
            <option value="REVOKED">Status: REVOKED</option>
          </select>

          <select
            aria-label="Filter by security risk"
            className="select"
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
          >
            <option value="ALL">Risk: All Levels</option>
            <option value="HIGH_RISK">Risk: HIGH RISK</option>
            <option value="ATTENTION">Risk: ATTENTION</option>
            <option value="HEALTHY">Risk: HEALTHY</option>
            <option value="INSUFFICIENT_DATA">Risk: Insufficient Data</option>
          </select>

          <select
            aria-label="Filter by zone"
            className="select"
            value={zoneFilter}
            onChange={(e) => setZoneFilter(e.target.value)}
          >
            <option value="ALL">Zone: All</option>
            {zoneOptions.map((z) => (
              <option key={z} value={z}>{z}</option>
            ))}
            <option value="UNCONFIGURED">Location not configured</option>
          </select>

          <select
            aria-label="Sort sensors"
            className="select"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
          >
            <option value="recent">Sort: Recent Activity</option>
            <option value="rejection_rate">Sort: Rejection Rate</option>
            <option value="suspicious">Sort: Suspicious Events</option>
            <option value="id">Sort: Sensor ID</option>
          </select>
        </div>
      </div>

      {/* Master List + Detailed Sensor Inspector */}
      <div className="admin-sensors-split">
        <div className="card-panel" style={{ minWidth: 0 }}>
          {filteredSensors.length === 0 ? (
            <div className="empty-state">No registered sensors match the active filters.</div>
          ) : (
            <div className="table-wrap" style={{ maxHeight: '560px' }}>
              <table>
                <thead>
                  <tr>
                    <th>Sensor</th>
                    <th>Zone / Type</th>
                    <th>Operational</th>
                    <th>Security Risk</th>
                    <th>Msgs (Acc / Rej)</th>
                    <th>Auth / Int / Rpl</th>
                    <th>Suspicious</th>
                    <th>Last Comm</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredSensors.map((s) => {
                    const isSelected = s.device_id === activeId;
                    return (
                      <tr
                        key={s.device_id}
                        className={`clickable-row ${isSelected ? 'selected-row' : ''}`}
                        onClick={() => onSelectSensorId(s.device_id)}
                      >
                        <td>
                          <div className="mono" style={{ fontWeight: 700, color: '#f8fafc' }}>
                            {s.device_id}
                          </div>
                          <div style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
                            {s.device_name}
                          </div>
                        </td>
                        <td>
                          <div style={{ fontSize: '0.75rem', color: s.location_configured ? '#7dd3fc' : 'var(--text-muted)' }}>
                            {s.location_display}
                          </div>
                          <div className="mono" style={{ fontSize: '0.66rem', color: 'var(--text-muted)' }}>
                            {s.sensor_type}
                          </div>
                        </td>
                        <td>
                          <OperationalBadge status={s.operational_status} />
                        </td>
                        <td>
                          <RiskBadge riskLevel={s.risk_level} />
                        </td>
                        <td className="mono">
                          <div>{s.total_messages}</div>
                          <div style={{ fontSize: '0.68rem' }}>
                            <span style={{ color: '#34d399' }}>{s.accepted_readings}</span> /{' '}
                            <span style={{ color: '#fda4af' }}>{s.rejected_readings}</span>
                            {s.rejection_rate_pct !== null && (
                              <span style={{ color: 'var(--text-muted)' }}> ({s.rejection_rate_pct}%)</span>
                            )}
                          </div>
                        </td>
                        <td className="mono" style={{ fontSize: '0.73rem' }}>
                          {s.auth_failures} / {s.integrity_failures} / {s.replay_attempts}
                        </td>
                        <td className="mono" style={{ fontWeight: 700, color: s.suspicious_events > 0 ? '#fbbf24' : '#94a3b8' }}>
                          {s.suspicious_events}
                        </td>
                        <td className="mono" style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
                          {formatShortTimestamp(s.last_communication_at)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Individual Sensor Detail View */}
        <aside className="card-panel admin-sensor-detail" aria-label="Selected Sensor Details">
          {detailLoading ? (
            <div className="empty-state">Loading sensor diagnostics...</div>
          ) : !detail?.sensor ? (
            <div className="empty-state">Click a sensor in the table to inspect telemetry and security events.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '10px', flexWrap: 'wrap' }}>
                <div>
                  <h4 className="mono" style={{ margin: 0, fontSize: '1.05rem', color: '#f8fafc' }}>
                    {detail.sensor.device_id}
                  </h4>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                    {detail.sensor.device_name} · <span className="mono">{detail.sensor.tank_id}</span>
                  </div>
                </div>
                <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                  <OperationalBadge status={detail.sensor.operational_status} />
                  <RiskBadge riskLevel={detail.sensor.risk_level} />
                </div>
              </div>

              {/* Risk Explanation */}
              <div className="inspect-pane">
                <div className="event-stage-title" style={{ color: '#a78bfa' }}>
                  <AlertTriangle size={12} style={{ verticalAlign: '-1px', marginRight: '5px' }} />
                  Security Risk Assessment {detail.sensor.risk_score !== null ? `(Score ${detail.sensor.risk_score}/100)` : ''}
                </div>
                <p style={{ margin: 0, fontSize: '0.78rem', color: '#e2e8f0', lineHeight: 1.48 }}>
                  {detail.sensor.risk_reason}
                </p>
              </div>

              {/* Assigned Geographical Location + Simulated Coordinate Configurator */}
              <div className="inspect-pane">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                  <span className="event-stage-title" style={{ marginBottom: 0 }}>
                    <MapPin size={12} style={{ verticalAlign: '-1px', marginRight: '4px' }} />
                    Geographical Location
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setEditingLoc((p) => !p)}
                  >
                    <SlidersHorizontal size={12} />
                    {editingLoc ? 'Cancel' : 'Assign Demo Location'}
                  </button>
                </div>

                {!editingLoc ? (
                  <div style={{ fontSize: '0.78rem', color: '#cbd5e1' }}>
                    {detail.sensor.location_configured ? (
                      <>
                        <div>
                          Zone: <strong>{detail.sensor.zone}</strong>{' '}
                          <span className="badge badge-neutral" style={{ fontSize: '0.62rem' }}>
                            Simulated Demo
                          </span>
                        </div>
                        <div className="mono" style={{ fontSize: '0.72rem', color: '#7dd3fc', marginTop: '3px' }}>
                          {detail.sensor.latitude}, {detail.sensor.longitude}
                        </div>
                      </>
                    ) : (
                      <span style={{ color: '#fbbf24' }}>Location not configured — assign simulated demo coordinates for map monitoring.</span>
                    )}
                  </div>
                ) : (
                  <form onSubmit={handleSaveLocation} style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '6px' }}>
                    <input
                      type="text"
                      className="input"
                      placeholder="Zone (e.g. Central Zone)"
                      value={zoneInput}
                      onChange={(e) => setZoneInput(e.target.value)}
                    />
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
                      <input
                        type="number"
                        step="0.0001"
                        className="input mono"
                        placeholder="Lat (e.g. 28.6139)"
                        value={latInput}
                        onChange={(e) => setLatInput(e.target.value)}
                      />
                      <input
                        type="number"
                        step="0.0001"
                        className="input mono"
                        placeholder="Lng (e.g. 77.2090)"
                        value={lngInput}
                        onChange={(e) => setLngInput(e.target.value)}
                      />
                    </div>
                    <input
                      type="text"
                      className="input"
                      placeholder="Simulated Demo Note"
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                    />
                    <button type="submit" className="btn btn-primary btn-sm">
                      Save Simulated Demo Location
                    </button>
                  </form>
                )}
                {locErr && <div style={{ color: '#fda4af', fontSize: '0.74rem', marginTop: '6px' }}>{locErr}</div>}
                {locMsg && <div style={{ color: '#6ee7b7', fontSize: '0.74rem', marginTop: '6px' }}>{locMsg}</div>}
              </div>

              {/* Communication Summary Grid */}
              <div className="admin-detail-stats mono">
                <div><span>Accepted</span><strong style={{ color: '#34d399' }}>{detail.sensor.accepted_readings}</strong></div>
                <div><span>Rejected</span><strong style={{ color: '#fda4af' }}>{detail.sensor.rejected_readings}</strong></div>
                <div><span>Suspicious</span><strong style={{ color: '#fbbf24' }}>{detail.sensor.suspicious_events}</strong></div>
                <div><span>Auth / Imp</span><strong>{detail.sensor.auth_failures}</strong></div>
                <div><span>Integrity</span><strong>{detail.sensor.integrity_failures}</strong></div>
                <div><span>Replay</span><strong>{detail.sensor.replay_attempts}</strong></div>
              </div>

              {/* Related Events Linking cleanly to Existing Event/Packet Inspector */}
              <div className="inspect-pane">
                <div className="event-stage-title" style={{ color: '#38bdf8' }}>
                  <Activity size={12} style={{ verticalAlign: '-1px', marginRight: '5px' }} />
                  Recent Security &amp; Telemetry Events ({detail.related_events.length})
                </div>
                {detail.related_events.length === 0 ? (
                  <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                    No events recorded for this sensor yet.
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', maxHeight: '220px', overflowY: 'auto' }}>
                    {detail.related_events.map((ev) => (
                      <div key={ev.log_id} className="admin-mini-event-row">
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                            <span className={`badge ${ev.overall_decision === 'ACCEPTED' ? 'badge-pass' : 'badge-fail'} mono`} style={{ fontSize: '0.6rem', padding: '1px 6px' }}>
                              {ev.overall_decision}
                            </span>
                            <code className="mono" style={{ fontSize: '0.7rem', color: '#e2e8f0' }}>
                              {ev.message_id}
                            </code>
                            <span style={{ fontSize: '0.66rem', color: 'var(--text-muted)' }}>
                              {ev.attribution}
                            </span>
                          </div>
                          <div style={{ fontSize: '0.71rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
                            {ev.rejection_reason || `Accepted (${ev.recovered_reading ?? '--'}%)`}
                          </div>
                        </div>

                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onInspectEventById(ev.log_id)}
                          title="Open in HYDATA Packet & Event Inspector"
                        >
                          <Eye size={12} color="#38bdf8" />
                          Inspect
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
