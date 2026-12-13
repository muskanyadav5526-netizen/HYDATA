import React from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, Power, Radio } from 'lucide-react';

function formatTime(iso) {
  if (!iso) return '--';
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function LiveMonitoringCharts({
  acceptedReadings,
  motorHistory,
  devices,
  systemState,
  onToggleConnection,
  busy,
}) {
  const chartData = acceptedReadings.map((r, idx) => ({
    index: idx + 1,
    seq: `#${r.sequence_number}`,
    time: formatTime(r.recorded_at),
    water_level: r.water_level,
    device: r.device_id,
  }));

  return (
    <section className="two-col" aria-label="Live Monitoring">
      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <Activity size={18} color="#22d3ee" />
              Accepted Water-Level Telemetry
            </h2>
            <p className="panel-subtitle">
              Strictly excludes rejected & tampered readings; dashed lines show pump thresholds
            </p>
          </div>
          <span className="badge badge-accepted">{acceptedReadings.length} Accepted Points</span>
        </div>

        <div style={{ width: '100%', height: 245 }}>
          <ResponsiveContainer>
            <AreaChart data={chartData} margin={{ top: 10, right: 14, left: -12, bottom: 0 }}>
              <defs>
                <linearGradient id="waterFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.45} />
                  <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.03} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
              <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
              <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} unit="%" />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0f172a',
                  border: '1px solid #334155',
                  borderRadius: '8px',
                  fontSize: '0.8rem',
                }}
                formatter={(val) => [`${Number(val).toFixed(1)}%`, 'Accepted Level']}
              />
              <ReferenceLine
                y={systemState.low_threshold}
                stroke="#f43f5e"
                strokeDasharray="4 4"
                label={{ value: `Low ${systemState.low_threshold}%`, fill: '#fda4af', fontSize: 10 }}
              />
              <ReferenceLine
                y={systemState.high_threshold}
                stroke="#f59e0b"
                strokeDasharray="4 4"
                label={{ value: `High ${systemState.high_threshold}%`, fill: '#fde68a', fontSize: 10 }}
              />
              <Area
                type="monotone"
                dataKey="water_level"
                stroke="#22d3ee"
                strokeWidth={2.5}
                fillOpacity={1}
                fill="url(#waterFill)"
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div style={{ marginTop: '14px' }}>
          <div className="field-label" style={{ marginBottom: '8px' }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Power size={14} color="#34d399" />
              Motor ON/OFF Decision History
            </span>
          </div>
          <div className="table-wrap" style={{ maxHeight: '150px' }}>
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>State</th>
                  <th>Level</th>
                  <th>Controller Reason</th>
                </tr>
              </thead>
              <tbody>
                {motorHistory.map((m) => (
                  <tr key={m.id}>
                    <td className="mono">{formatTime(m.changed_at)}</td>
                    <td>
                      <span
                        className={`badge ${m.motor_state === 'ON' ? 'badge-online' : 'badge-neutral'}`}
                      >
                        {m.motor_state}
                      </span>
                    </td>
                    <td className="mono">
                      {m.water_level !== null && m.water_level !== undefined
                        ? `${Number(m.water_level).toFixed(1)}%`
                        : '--'}
                    </td>
                    <td style={{ color: 'var(--text-secondary)' }}>{m.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <Radio size={18} color="#38bdf8" />
              Registered IoT Sensor Fleet
            </h2>
            <p className="panel-subtitle">
              Device connection status, sequence state, and credential references (no secrets leaked)
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          {devices.map((d) => {
            const online = d.status === 'ONLINE';
            return (
              <div
                key={d.device_id}
                style={{
                  padding: '12px 14px',
                  borderRadius: '10px',
                  background: 'var(--bg-elevated)',
                  border: `1px solid ${online ? 'var(--border-subtle)' : 'rgba(244,63,94,0.45)'}`,
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '8px',
                    marginBottom: '6px',
                  }}
                >
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '0.9rem' }} className="mono">
                      {d.device_id}
                    </div>
                    <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                      {d.device_name} · Tank <span className="mono">{d.tank_id}</span>
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span className={`badge ${online ? 'badge-online' : 'badge-offline'}`}>
                      {d.status}
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() =>
                        onToggleConnection(d.device_id, online ? 'DISCONNECTED' : 'ONLINE')
                      }
                    >
                      {online ? 'Disconnect' : 'Reconnect'}
                    </button>
                  </div>
                </div>

                <div
                  style={{
                    display: 'flex',
                    flexWrap: 'wrap',
                    gap: '12px',
                    fontSize: '0.75rem',
                    color: 'var(--text-muted)',
                  }}
                >
                  <span>
                    Cred Ref: <code style={{ color: '#cbd5e1' }}>{d.cred_ref}</code>
                  </span>
                  <span>
                    Last Seq: <code style={{ color: '#38bdf8' }}>#{d.last_accepted_seq}</code>
                  </span>
                  <span>
                    Accepted: <strong style={{ color: '#34d399' }}>{d.accepted_messages}</strong>
                  </span>
                  <span>
                    Rejected: <strong style={{ color: '#fb7185' }}>{d.rejected_messages}</strong>
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
