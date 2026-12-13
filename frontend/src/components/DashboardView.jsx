import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Eye,
  FileCode2,
  Lock,
  PlusCircle,
  Radio,
  ServerCrash,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
  Zap,
} from 'lucide-react';
import { LiveDashboardChart } from './LiveDashboardChart';
import { MessageInspector } from './MessageInspector';
import { AttackMonitoringTable } from './AttackMonitoringTable';
import { WaterFacilityMimic } from './WaterFacilityMimic';

function formatTime(iso) {
  if (!iso) return '--:--:--';
  return new Date(iso).toLocaleTimeString('en-GB', { hour12: false });
}

function summarizeDetectionResult(probe) {
  if (probe.category === 'encryption_interception') {
    return probe.plaintext_accessible
      ? 'FAIL: Plaintext leaked'
      : 'PASS Confidentiality (Keyless decrypt failed)';
  }
  const vr = probe.verification_result;
  if (!vr) return probe.detail || 'Blocked by gateway';
  if (probe.category === 'integrity_modification') {
    const orig = probe.original_value != null ? `${probe.original_value}%` : '?';
    const att = probe.attempted_value != null ? `${probe.attempted_value}%` : '?';
    return `Integrity ${vr.integrity?.status || 'FAIL'} (${orig} -> ${att})`;
  }
  if (probe.category === 'authentication_impersonation') {
    return `Authentication ${vr.authentication?.status || 'FAIL'} (${probe.device_involved})`;
  }
  if (probe.category === 'replay_attack') {
    return `Replay Check ${vr.replay_check?.status || 'FAIL'} (Seq #${vr.sequence_number ?? '?'})`;
  }
  return `${vr.overall_decision}`;
}

export function DashboardView({
  dashboard,
  selectedDeviceId,
  selectedMessage,
  onSelectMessage,
  onRunConnectionCycle,
  onToggleConnection,
  onOpenRegister,
  onToggleFault,
  onSimulateStale,
  onAcknowledgeSecurity,
  connectionCycle,
  busy,
}) {
  const [subTab, setSubTab] = useState('threats');
  const [threatViewMode, setThreatViewMode] = useState('probes'); // 'probes' | 'audit'
  const [selectedProbeKey, setSelectedProbeKey] = useState(null);
  const [selectedRunIndex, setSelectedRunIndex] = useState(0);
  const [healthExpanded, setHealthExpanded] = useState(true);
  const [fleetExpanded, setFleetExpanded] = useState(true);

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, [subTab]);

  const {
    system_state: systemState,
    stats,
    devices,
    accepted_readings: acceptedReadings,
    motor_history: motorHistory,
    recent_messages: recentMessages = [],
    attack_logs: attackLogs = [],
    interception_history: interceptionHistory = [],
  } = dashboard;

  const activeRun =
    interceptionHistory[selectedRunIndex] || interceptionHistory[0] || null;

  const threatRows = [];
  interceptionHistory.forEach((run) => {
    (run.probes || []).forEach((probe, idx) => {
      threatRows.push({
        rowKey: `${run.run_id}-${probe.category}-${idx}`,
        runId: run.run_id,
        runCreatedAt: run.created_at,
        probe,
      });
    });
  });

  const activeProbeRow =
    threatRows.find((r) => r.rowKey === selectedProbeKey) || threatRows[0] || null;

  const countByScenario = (scenarioId) =>
    attackLogs.filter((m) => m.scenario_type === scenarioId).length;
  const maxThreatCount = Math.max(
    1,
    countByScenario('fake_device') + countByScenario('spoofed_device'),
    countByScenario('unprotected'),
    countByScenario('modified_reading'),
    countByScenario('replay'),
    countByScenario('combined'),
    countByScenario('connection_interruption'),
  );

  const threatBreakdown = [
    {
      label: 'Fake / Spoofed',
      count: countByScenario('fake_device') + countByScenario('spoofed_device'),
      color: '#f43f5e',
    },
    {
      label: 'Plaintext',
      count: countByScenario('unprotected'),
      color: '#f59e0b',
    },
    {
      label: 'Tampered',
      count: countByScenario('modified_reading'),
      color: '#fb7185',
    },
    {
      label: 'Replay',
      count: countByScenario('replay'),
      color: '#a78bfa',
    },
    {
      label: 'Combined',
      count: countByScenario('combined'),
      color: '#ef4444',
    },
    {
      label: 'Link Drops',
      count: countByScenario('connection_interruption'),
      color: '#64748b',
    },
  ];

  const handleOpenInPackets = (logId) => {
    if (logId) {
      const match =
        recentMessages.find((m) => m.id === logId) || attackLogs.find((m) => m.id === logId);
      if (match) {
        onSelectMessage(match);
      }
    }
    setSubTab('packets');
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Operations Console Sub-Nav Bar */}
      <div className="dash-subnav-bar">
        <div className="dashboard-subtabs" role="tablist" aria-label="Dashboard sections">
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'threats'}
            className={`subtab-btn ${subTab === 'threats' ? 'active' : ''}`}
            onClick={() => setSubTab('threats')}
          >
            <ShieldAlert size={15} color={subTab === 'threats' ? '#fb7185' : '#64748b'} />
            Threats ({threatRows.length + attackLogs.length})
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'packets'}
            className={`subtab-btn ${subTab === 'packets' ? 'active' : ''}`}
            onClick={() => setSubTab('packets')}
          >
            <FileCode2 size={15} color={subTab === 'packets' ? '#38bdf8' : '#64748b'} />
            Packets
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'monitoring'}
            className={`subtab-btn ${subTab === 'monitoring' ? 'active' : ''}`}
            onClick={() => setSubTab('monitoring')}
          >
            <Activity size={15} color={subTab === 'monitoring' ? '#34d399' : '#64748b'} />
            Monitoring ({acceptedReadings.length} Accepted)
          </button>
        </div>

        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
          <span className="badge badge-neutral mono">Security: <strong>{systemState.security_status}</strong></span>
          <span className="badge badge-neutral mono">Controller: <strong>{systemState.controller_status}</strong></span>
          <span className={`badge ${systemState.pump_status === 'ON' ? 'badge-pass' : 'badge-neutral'} mono`}>
            Pump: <strong>{systemState.pump_status}</strong>
          </span>
          {systemState.security_status === 'ALERT' && (
            <button type="button" className="btn btn-sm" onClick={onAcknowledgeSecurity} disabled={busy}>
              <ShieldCheck size={13} color="#34d399" />
              Acknowledge Alert
            </button>
          )}
        </div>
      </div>

      {/* ==================== THREATS TAB (Master-Detail Console) ==================== */}
      {subTab === 'threats' && (
        <div className="view-animate" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          {/* Visual Attack Distribution Telemetry Strip */}
          <div className="threat-dist-strip">
            {threatBreakdown.map((item) => (
              <div key={item.label} className="threat-dist-cell">
                <div className="threat-dist-head">
                  <span>{item.label}</span>
                  <strong className="mono">{item.count}</strong>
                </div>
                <div className="threat-dist-track">
                  <div
                    className="threat-dist-fill"
                    style={{
                      width: `${Math.max(item.count > 0 ? 12 : 0, Math.round((item.count / maxThreatCount) * 100))}%`,
                      background: item.color,
                    }}
                  />
                </div>
              </div>
            ))}
          </div>

          {/* Master-Detail Split: Left Stream Selector + Right Pinned Threat Inspector */}
          <div className="threats-master-detail">
            {/* Left Master Stream */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', minWidth: 0 }}>
              <div className="card-panel">
                <div className="card-header" style={{ flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <ShieldAlert size={16} color="#f43f5e" />
                    <h3 className="card-title">
                      {threatViewMode === 'probes'
                        ? 'Attacker Interception Detections'
                        : 'Gateway Security Audit Trail'}
                    </h3>
                  </div>

                  <div style={{ display: 'inline-flex', gap: '4px', background: 'rgba(7, 11, 18, 0.9)', padding: '3px', borderRadius: '8px', border: '1px solid var(--border-subtle)' }}>
                    <button
                      type="button"
                      className={`btn btn-sm ${threatViewMode === 'probes' ? 'btn-primary' : ''}`}
                      style={{ border: 'none' }}
                      onClick={() => setThreatViewMode('probes')}
                    >
                      Interception Probes ({threatRows.length})
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm ${threatViewMode === 'audit' ? 'btn-primary' : ''}`}
                      style={{ border: 'none' }}
                      onClick={() => setThreatViewMode('audit')}
                    >
                      Gateway Logs ({attackLogs.length})
                    </button>
                  </div>
                </div>

                {threatViewMode === 'probes' ? (
                  threatRows.length === 0 ? (
                    <div className="empty-state">
                      No interception runs recorded yet. Send a reading on Simulation to generate probe detections.
                    </div>
                  ) : (
                    <div className="table-wrap" style={{ maxHeight: '420px' }}>
                      <table>
                        <thead>
                          <tr>
                            <th>Time</th>
                            <th>Attack Category</th>
                            <th>Actor</th>
                            <th>Detection</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {threatRows.map((row) => {
                            const { rowKey, probe } = row;
                            const isSelected = activeProbeRow?.rowKey === rowKey;
                            return (
                              <tr
                                key={rowKey}
                                className={`clickable-row ${isSelected ? 'selected-row' : ''}`}
                                onClick={() => {
                                  setSelectedProbeKey(rowKey);
                                  if (probe.log_id) {
                                    const match =
                                      recentMessages.find((m) => m.id === probe.log_id) ||
                                      attackLogs.find((m) => m.id === probe.log_id);
                                    if (match) onSelectMessage(match);
                                  }
                                }}
                              >
                                <td className="mono nowrap-cell">{formatTime(probe.timestamp)}</td>
                                <td style={{ fontWeight: 600, color: '#f1f5f9' }}>{probe.title}</td>
                                <td className="mono nowrap-cell" style={{ fontSize: '0.73rem', color: '#fda4af' }}>
                                  {probe.device_involved.split(' ')[0]}
                                </td>
                                <td style={{ fontSize: '0.74rem', color: '#cbd5e1' }}>
                                  {summarizeDetectionResult(probe)}
                                </td>
                                <td className="nowrap-cell">
                                  <span className={`interception-status-tag ${probe.prevented_or_blocked ? 'tag-prevented' : 'tag-compromised'}`}>
                                    {probe.status_label}
                                  </span>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )
                ) : (
                  <AttackMonitoringTable
                    recentMessages={recentMessages}
                    attackLogs={attackLogs}
                    selectedLogId={selectedMessage?.id}
                    onSelectMessage={(m) => onSelectMessage(m)}
                  />
                )}
              </div>
            </div>

            {/* Right Pinned Threat Context Pane */}
            <aside className="card-panel threat-context-pane" aria-label="Selected Threat Detail">
              <div className="card-header" style={{ borderBottom: '1px solid var(--border-subtle)', paddingBottom: '10px' }}>
                <h3 className="card-title">
                  <Eye size={16} color="#38bdf8" />
                  {threatViewMode === 'probes' && activeProbeRow
                    ? 'Selected Probe Telemetry'
                    : 'Selected Gateway Event'}
                </h3>
                {((threatViewMode === 'probes' && activeProbeRow?.probe?.log_id) || selectedMessage?.id) && (
                  <button
                    type="button"
                    className="btn-link mono"
                    onClick={() =>
                      handleOpenInPackets(
                        threatViewMode === 'probes' && activeProbeRow?.probe?.log_id
                          ? activeProbeRow.probe.log_id
                          : selectedMessage?.id,
                      )
                    }
                  >
                    Open in Packets <ArrowRight size={12} />
                  </button>
                )}
              </div>

              {threatViewMode === 'probes' && activeProbeRow ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: '0.9rem', color: '#f8fafc' }}>{activeProbeRow.probe.title}</strong>
                    <span className={`interception-status-tag ${activeProbeRow.probe.prevented_or_blocked ? 'tag-prevented' : 'tag-compromised'}`}>
                      {activeProbeRow.probe.status_label}
                    </span>
                  </div>

                  <div className="inspect-pane" style={{ fontSize: '0.76rem', color: '#cbd5e1' }}>
                    <div><strong>Device Involved:</strong> <code className="mono">{activeProbeRow.probe.device_involved}</code></div>
                    <div style={{ marginTop: '4px' }}><strong>Target Sensor:</strong> <code className="mono">{activeProbeRow.probe.target_device_id}</code></div>
                    <div style={{ marginTop: '4px' }}><strong>Timestamp:</strong> <code className="mono">{formatTime(activeProbeRow.probe.timestamp)}</code></div>
                  </div>

                  <p style={{ margin: 0, fontSize: '0.78rem', lineHeight: 1.48, color: '#cbd5e1' }}>
                    {activeProbeRow.probe.attempted_action}
                  </p>

                  {activeProbeRow.probe.category === 'integrity_modification' && (
                    <div className="tamper-compare-box">
                      <div className="tamper-val-pill original">
                        <span className="tamper-val-label">Original Reading</span>
                        <strong className="mono">{activeProbeRow.probe.original_value}%</strong>
                      </div>
                      <span className="tamper-arrow">→</span>
                      <div className="tamper-val-pill attacker">
                        <span className="tamper-val-label">Attacker Attempted</span>
                        <strong className="mono">{activeProbeRow.probe.attempted_value}%</strong>
                      </div>
                    </div>
                  )}

                  {activeProbeRow.probe.verification_result && (
                    <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                      <span className={`check-pill ${activeProbeRow.probe.verification_result.authentication?.status === 'PASS' ? 'pass' : 'fail'}`}>
                        Auth: {activeProbeRow.probe.verification_result.authentication?.status}
                      </span>
                      <span className={`check-pill ${activeProbeRow.probe.verification_result.encryption?.status === 'PASS' ? 'pass' : 'fail'}`}>
                        Enc: {activeProbeRow.probe.verification_result.encryption?.status}
                      </span>
                      <span className={`check-pill ${activeProbeRow.probe.verification_result.integrity?.status === 'PASS' ? 'pass' : 'fail'}`}>
                        Int: {activeProbeRow.probe.verification_result.integrity?.status}
                      </span>
                      <span className={`check-pill ${activeProbeRow.probe.verification_result.replay_check?.status === 'PASS' ? 'pass' : 'fail'}`}>
                        Replay: {activeProbeRow.probe.verification_result.replay_check?.status}
                      </span>
                    </div>
                  )}

                  {activeProbeRow.probe.wire_preview && (
                    <div className="cipher-sniff-box">
                      <div style={{ fontSize: '0.67rem', color: '#fcd34d', fontWeight: 700, marginBottom: '4px' }}>
                        WIRE PAYLOAD PREVIEW (KEY HIDDEN)
                      </div>
                      <code className="cipher-hex-preview mono">0x{activeProbeRow.probe.wire_preview}</code>
                    </div>
                  )}

                  <div className="interception-detail-note">{activeProbeRow.probe.detail}</div>
                </div>
              ) : selectedMessage ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong className="mono">Log #{selectedMessage.id} · {selectedMessage.device_id}</strong>
                    <span className={`badge ${selectedMessage.overall_decision === 'ACCEPTED' ? 'badge-accepted' : 'badge-rejected'}`}>
                      {selectedMessage.overall_decision}
                    </span>
                  </div>
                  <div className="inspect-pane" style={{ fontSize: '0.76rem', color: '#cbd5e1' }}>
                    <div>Original: <strong className="mono">{selectedMessage.original_reading_sim != null ? `${selectedMessage.original_reading_sim}%` : 'External'}</strong></div>
                    <div style={{ marginTop: '3px' }}>Recovered: <strong className="mono">{selectedMessage.recovered_reading != null ? `${selectedMessage.recovered_reading}%` : 'Blocked'}</strong></div>
                    <div style={{ marginTop: '3px' }}>Sequence: <strong className="mono">#{selectedMessage.sequence_number}</strong></div>
                  </div>
                  <div className="interception-detail-note">
                    {selectedMessage.rejection_reason || 'All security checks passed and reading updated controller state.'}
                  </div>
                </div>
              ) : (
                <div className="empty-state">Select a row from the left list to inspect telemetry details.</div>
              )}
            </aside>
          </div>
        </div>
      )}

      {/* ==================== PACKETS TAB (Forensic Timeline + Wire Diff) ==================== */}
      {subTab === 'packets' && (
        <div className="view-animate" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <div className="card-panel">
            <div className="card-header" style={{ flexWrap: 'wrap' }}>
              <h3 className="card-title">
                <FileCode2 size={16} color="#38bdf8" />
                Forensic Packet Progression &amp; Verification Evidence
              </h3>
              {interceptionHistory.length > 0 && (
                <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                  {interceptionHistory.slice(0, 6).map((run, idx) => (
                    <button
                      key={run.run_id}
                      type="button"
                      className={`btn btn-sm ${selectedRunIndex === idx ? 'btn-primary' : ''}`}
                      onClick={() => setSelectedRunIndex(idx)}
                    >
                      Run #{run.run_id} ({run.original_reading}%)
                    </button>
                  ))}
                </div>
              )}
            </div>

            {!activeRun ? (
              <div className="empty-state">
                Send a reading on Simulation to inspect original packet, wire ciphertext, modification diff, and gateway verification proof.
              </div>
            ) : (
              (() => {
                const encProbe = activeRun.probes?.find((p) => p.category === 'encryption_interception');
                const intProbe = activeRun.probes?.find((p) => p.category === 'integrity_modification');
                const origVer = activeRun.original_verification;
                const origPkt = activeRun.original_packet;

                return (
                  <div className="forensic-timeline-grid">
                    <div className="inspect-pane">
                      <div className="inspect-pane-title">1. Original Packet ({activeRun.original_reading}%)</div>
                      {origPkt ? (
                        <div className="forensic-kv-list mono">
                          <div><span>Device:</span> {origPkt.device_id}</div>
                          <div><span>Msg ID:</span> {origPkt.message_id}</div>
                          <div><span>Seq:</span> #{origPkt.sequence_number}</div>
                          <div><span>Cipher:</span> {origPkt.protection_info?.protected_payload?.slice(0, 28)}...</div>
                        </div>
                      ) : (
                        <span style={{ color: '#94a3b8', fontSize: '0.75rem' }}>Dropped (sensor disconnected)</span>
                      )}
                    </div>

                    <div className="inspect-pane">
                      <div className="inspect-pane-title" style={{ color: '#fcd34d' }}>2. Intercepted Wire Sniff</div>
                      {encProbe ? (
                        <div className="forensic-kv-list">
                          <div><span>Plaintext Leak:</span> <strong style={{ color: encProbe.plaintext_accessible ? '#fb7185' : '#34d399' }}>{encProbe.plaintext_accessible ? 'EXPOSED' : 'NONE (HIDDEN)'}</strong></div>
                          <div><span>Keys Exposed:</span> <strong style={{ color: '#34d399' }}>NEVER</strong></div>
                          <div className="mono" style={{ color: '#94a3b8', fontSize: '0.7rem', wordBreak: 'break-all' }}>
                            0x{encProbe.wire_preview?.slice(0, 44)}...
                          </div>
                        </div>
                      ) : (
                        <span style={{ color: '#94a3b8', fontSize: '0.75rem' }}>N/A</span>
                      )}
                    </div>

                    <div className="inspect-pane">
                      <div className="inspect-pane-title" style={{ color: '#fda4af' }}>3. Modified Payload Attempt</div>
                      {intProbe ? (
                        <div className="forensic-kv-list">
                          <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', marginBottom: '4px' }}>
                            <span className="badge badge-pass mono">Orig: {intProbe.original_value}%</span>
                            <span className="badge badge-danger mono">Mod: {intProbe.attempted_value}%</span>
                          </div>
                          <div className="mono" style={{ color: '#fda4af', fontSize: '0.7rem', wordBreak: 'break-all' }}>
                            {intProbe.modified_packet_snapshot?.protection_info?.protected_payload?.slice(0, 44)}...
                          </div>
                        </div>
                      ) : (
                        <span style={{ color: '#94a3b8', fontSize: '0.75rem' }}>N/A</span>
                      )}
                    </div>

                    <div className="inspect-pane">
                      <div className="inspect-pane-title" style={{ color: '#34d399' }}>4. Gateway Verification Proof</div>
                      {origVer ? (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', fontSize: '0.74rem' }}>
                          <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                            <span className={`check-pill ${origVer.authentication?.status === 'PASS' ? 'pass' : 'fail'}`}>A:{origVer.authentication?.status}</span>
                            <span className={`check-pill ${origVer.encryption?.status === 'PASS' ? 'pass' : 'fail'}`}>E:{origVer.encryption?.status}</span>
                            <span className={`check-pill ${origVer.integrity?.status === 'PASS' ? 'pass' : 'fail'}`}>I:{origVer.integrity?.status}</span>
                            <span className={`check-pill ${origVer.replay_check?.status === 'PASS' ? 'pass' : 'fail'}`}>R:{origVer.replay_check?.status}</span>
                          </div>
                          <div>
                            Verdict:{' '}
                            <strong style={{ color: origVer.overall_decision === 'ACCEPTED' ? '#34d399' : '#fb7185' }}>
                              {origVer.overall_decision}
                            </strong>{' '}
                            ({activeRun.summary?.blocked_probes ?? 0}/{activeRun.summary?.total_probes ?? 0} blocked)
                          </div>
                        </div>
                      ) : (
                        <span style={{ color: '#94a3b8', fontSize: '0.75rem' }}>{activeRun.summary?.headline}</span>
                      )}
                    </div>
                  </div>
                );
              })()
            )}
          </div>

          <MessageInspector message={selectedMessage} latestSimMeta={null} compactHeader={false} />
        </div>
      )}

      {/* ==================== MONITORING TAB (SCADA Plant + Health Matrix + Fleet) ==================== */}
      {subTab === 'monitoring' && (
        <div className="view-animate" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          {/* Hero 2-Col Split: Industrial Mimic + Verified Water Trend */}
          <div className="checks-chart-grid">
            <WaterFacilityMimic systemState={systemState} devices={devices} />
            <LiveDashboardChart acceptedReadings={acceptedReadings} />
          </div>

          {/* Middle Split: Accepted Readings Ledger + Controller Decisions */}
          <div className="checks-chart-grid">
            <div className="card-panel">
              <div className="card-header">
                <h3 className="card-title">
                  <CheckCircle2 size={16} color="#34d399" />
                  Trusted Accepted Readings Ledger (Gateway Verified Only)
                </h3>
                <span className="badge badge-success mono">{acceptedReadings.length} Verified Entries</span>
              </div>
              <div className="table-wrap" style={{ maxHeight: '236px' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Device</th>
                      <th>Seq</th>
                      <th>Level</th>
                      <th>Message ID</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...acceptedReadings].reverse().map((r) => (
                      <tr key={r.id}>
                        <td className="mono nowrap-cell">{formatTime(r.recorded_at)}</td>
                        <td className="mono nowrap-cell">{r.device_id}</td>
                        <td className="mono nowrap-cell">#{r.sequence_number}</td>
                        <td className="nowrap-cell">
                          <span className="badge badge-pass mono">{Number(r.water_level).toFixed(1)}%</span>
                        </td>
                        <td className="mono nowrap-cell" style={{ color: 'var(--text-secondary)' }}>{r.message_id}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card-panel">
              <div className="card-header">
                <h3 className="card-title">
                  <Activity size={16} color="#34d399" />
                  Controller &amp; Pump Decisions
                </h3>
                <span className={`badge ${systemState.pump_status === 'ON' ? 'badge-pass' : 'badge-neutral'} mono`}>
                  Pump: {systemState.pump_status}
                </span>
              </div>
              <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)', marginBottom: '10px', display: 'flex', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
                <span>
                  Controller: <strong>{systemState.controller_status}</strong> · Low &le; {systemState.low_threshold}% · High &ge; {systemState.high_threshold}%
                </span>
                <span className="badge badge-success" style={{ fontSize: '0.66rem' }}>
                  Accepted Data Only
                </span>
              </div>
              <div className="table-wrap" style={{ maxHeight: '205px' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Pump</th>
                      <th>Level</th>
                      <th>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {motorHistory.map((m) => (
                      <tr key={m.id}>
                        <td className="mono nowrap-cell">{formatTime(m.changed_at)}</td>
                        <td className="nowrap-cell">
                          <span className={`badge ${m.motor_state === 'ON' ? 'badge-pass' : 'badge-neutral'}`}>
                            {m.motor_state}
                          </span>
                        </td>
                        <td className="mono nowrap-cell">{m.water_level !== null ? `${Number(m.water_level).toFixed(1)}%` : '--'}</td>
                        <td style={{ color: 'var(--text-secondary)' }}>{m.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Bottom Split: Service Health Matrix + Sensor Fleet */}
          <div className="checks-chart-grid">
            {/* Service Health & Fail-Safe Matrix */}
            <div className="card-panel">
              <div className="card-header" style={{ marginBottom: healthExpanded ? '12px' : 0 }}>
                <h3 className="card-title">
                  <ServerCrash size={16} color="#f59e0b" />
                  Service Health &amp; Fail-Safe Simulation
                </h3>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setHealthExpanded((prev) => !prev)}
                  aria-expanded={healthExpanded}
                >
                  {healthExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                  {healthExpanded ? 'Collapse' : 'Expand'}
                </button>
              </div>

              {healthExpanded && (
                <div className="view-animate" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  <div className="health-matrix-row">
                    <div>
                      <strong>Security Gateway</strong>
                      <small>{systemState.gateway_online ? 'Accepting incoming verification requests' : 'Gateway unreachable (Fail-Closed)'}</small>
                    </div>
                    <button
                      type="button"
                      className={`btn btn-sm ${systemState.gateway_online ? 'btn-primary' : 'btn-danger'}`}
                      onClick={() => onToggleFault({ gateway_online: !systemState.gateway_online })}
                      disabled={busy}
                    >
                      {systemState.gateway_online ? 'Gateway: ONLINE (Simulate Offline)' : 'Gateway: OFFLINE (Restore)'}
                    </button>
                  </div>

                  <div className="health-matrix-row">
                    <div>
                      <strong>Verification Service</strong>
                      <small>{systemState.verification_service_healthy ? 'Auth, cipher & integrity modules operational' : 'Service degraded (Fail-Closed blocking)'}</small>
                    </div>
                    <button
                      type="button"
                      className={`btn btn-sm ${systemState.verification_service_healthy ? 'btn-primary' : 'btn-danger'}`}
                      onClick={() => onToggleFault({ verification_service_healthy: !systemState.verification_service_healthy })}
                      disabled={busy}
                    >
                      <AlertTriangle size={13} />
                      {systemState.verification_service_healthy
                        ? 'Verification Service: HEALTHY (Simulate Degraded)'
                        : 'Verification Service: DEGRADED (Restore)'}
                    </button>
                  </div>

                  <div className="health-matrix-row">
                    <div>
                      <strong>PLC Controller Service</strong>
                      <small>{systemState.controller_online ? 'Evaluating trusted readings into pump actions' : 'Controller offline; actuator paused'}</small>
                    </div>
                    <button
                      type="button"
                      className={`btn btn-sm ${systemState.controller_online ? 'btn-primary' : 'btn-danger'}`}
                      onClick={() => onToggleFault({ controller_online: !systemState.controller_online })}
                      disabled={busy}
                    >
                      {systemState.controller_online ? 'Controller: ONLINE (Simulate Offline)' : 'Controller: OFFLINE (Restore)'}
                    </button>
                  </div>

                  <div className="health-matrix-row">
                    <div>
                      <strong>Stale Reading Timeout ({Math.round(systemState.stale_timeout_seconds)}s)</strong>
                      <small>Policy: <code className="mono">{systemState.safe_mode_policy}</code></small>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={onSimulateStale}
                      disabled={busy}
                    >
                      <Clock size={13} />
                      Simulate Stale Reading (Safe Mode)
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Extended Security Tests & Sensor Fleet */}
            <div className="card-panel">
              <div className="card-header" style={{ marginBottom: fleetExpanded ? '12px' : 0, gap: '8px' }}>
                <h3 className="card-title" style={{ whiteSpace: 'nowrap' }}>
                  <Zap size={16} color="#38bdf8" />
                  Sensor Fleet &amp; Link Tests ({selectedDeviceId})
                </h3>
                <div style={{ display: 'flex', gap: '6px', alignItems: 'center', flexShrink: 0 }}>
                  <button type="button" className="btn btn-sm" onClick={onOpenRegister} disabled={busy}>
                    <PlusCircle size={14} color="#38bdf8" />
                    Register Sensor
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setFleetExpanded((prev) => !prev)}
                    aria-expanded={fleetExpanded}
                  >
                    {fleetExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                    {fleetExpanded ? 'Collapse' : 'Expand'}
                  </button>
                </div>
              </div>

              {fleetExpanded && (
                <div className="view-animate">
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginBottom: '12px' }}>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={onRunConnectionCycle}
                      disabled={busy}
                    >
                      <WifiOff size={14} />
                      Run Connection Interruption Cycle
                    </button>
                    <span className="badge badge-neutral mono">
                      TX #{systemState.channel_tx_counter} · OK {stats.accepted_messages} · Rej {stats.rejected_messages}
                    </span>
                  </div>

                  {connectionCycle && (
                    <div
                      style={{
                        marginBottom: '12px',
                        padding: '10px 12px',
                        borderRadius: '9px',
                        background: 'rgba(14, 165, 233, 0.08)',
                        border: '1px solid rgba(56, 189, 248, 0.28)',
                        fontSize: '0.76rem',
                      }}
                    >
                      <strong style={{ color: '#38bdf8' }}>
                        Connection Interruption &amp; Recovery ({connectionCycle.device_id}):
                      </strong>
                      <div style={{ display: 'grid', gap: '5px', marginTop: '6px' }}>
                        {connectionCycle.steps.map((s) => (
                          <div key={s.step} style={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
                            <span>
                              <strong className="mono">Step {s.step}:</strong> {s.detail}
                            </span>
                            <span
                              className={`badge ${
                                s.status === 'ACCEPTED' || s.status === 'ONLINE' ? 'badge-pass' : 'badge-fail'
                              }`}
                            >
                              {s.status}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div style={{ display: 'grid', gap: '10px' }}>
                    {devices.map((d) => {
                      const online = d.status === 'ONLINE';
                      const totalDev = Math.max(1, d.accepted_messages + d.rejected_messages);
                      const okPct = Math.round((d.accepted_messages / totalDev) * 100);
                      return (
                        <div
                          key={d.device_id}
                          style={{
                            padding: '10px 12px',
                            borderRadius: '10px',
                            background: 'rgba(7, 11, 18, 0.84)',
                            border: `1px solid ${online ? 'rgba(148, 163, 184, 0.16)' : 'rgba(244, 63, 94, 0.42)'}`,
                          }}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                            <span className="mono" style={{ fontWeight: 700, fontSize: '0.83rem' }}>
                              <Radio size={13} style={{ marginRight: '6px', verticalAlign: 'middle', color: online ? '#38bdf8' : '#f43f5e' }} />
                              {d.device_id}
                            </span>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => onToggleConnection(d.device_id, online ? 'DISCONNECTED' : 'ONLINE')}
                              disabled={busy}
                            >
                              {online ? 'Disconnect' : 'Reconnect'}
                            </button>
                          </div>
                          <div style={{ fontSize: '0.73rem', color: 'var(--text-secondary)', marginBottom: '6px' }}>
                            {d.device_name} · Cred: <code className="mono" style={{ color: '#cbd5e1' }}>{d.cred_ref}</code>
                          </div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', fontSize: '0.72rem' }}>
                            <span className={`badge ${online ? 'badge-pass' : 'badge-fail'}`}>{d.status}</span>
                            <span className="mono" style={{ color: 'var(--text-secondary)' }}>Seq #{d.last_accepted_seq}</span>
                            <div style={{ flex: 1, height: '5px', borderRadius: '99px', background: 'rgba(244, 63, 94, 0.3)', overflow: 'hidden' }}>
                              <div style={{ width: `${okPct}%`, height: '100%', background: '#10b981' }} />
                            </div>
                            <span className="mono" style={{ color: '#34d399' }}>OK {d.accepted_messages}</span>
                            <span className="mono" style={{ color: '#fb7185' }}>Rej {d.rejected_messages}</span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
