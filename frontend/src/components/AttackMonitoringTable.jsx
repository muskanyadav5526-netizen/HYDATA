import React, { useState } from 'react';
import { AlertTriangle, ListFilter } from 'lucide-react';

const SCENARIO_LABELS = {
  normal: 'Normal Valid',
  fake_device: 'Fake Device',
  spoofed_device: 'Spoofed Device',
  unprotected: 'Unprotected Plaintext',
  modified_reading: 'Modified Reading',
  replay: 'Replay Attack',
  combined: 'Combined Attack',
  connection_interruption: 'Connection Interruption',
  manual: 'Direct Gateway Ingest',
};

function formatTime(iso) {
  if (!iso) return '--';
  return new Date(iso).toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function AttackMonitoringTable({
  recentMessages,
  attackLogs,
  selectedLogId,
  onSelectMessage,
}) {
  const [tab, setTab] = useState('attacks');
  const rows = tab === 'attacks' ? attackLogs : recentMessages;

  return (
    <section className="panel" aria-label="Attack Monitoring and Message Activity">
      <div className="panel-header" style={{ flexWrap: 'wrap' }}>
        <div>
          <h2 className="panel-title">
            <AlertTriangle size={17} color="#f59e0b" />
            Gateway Audit Trail
          </h2>
          <p className="panel-subtitle">
            Select a record to inspect full packet details in the threat inspector
          </p>
        </div>

        <div style={{ display: 'flex', gap: '6px' }}>
          <button
            type="button"
            className={`btn btn-sm ${tab === 'attacks' ? 'btn-danger' : ''}`}
            onClick={() => setTab('attacks')}
          >
            <ListFilter size={13} />
            Rejected / Attacks ({attackLogs.length})
          </button>
          <button
            type="button"
            className={`btn btn-sm ${tab === 'all' ? 'btn-primary' : ''}`}
            onClick={() => setTab('all')}
          >
            All Activity ({recentMessages.length})
          </button>
        </div>
      </div>

      <div className="table-wrap" style={{ maxHeight: '420px' }}>
        <table className="audit-compact-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Scenario</th>
              <th>Device</th>
              <th>Seq</th>
              <th>Checks (A/E/I/R)</th>
              <th>Decision</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '22px' }}>
                  No matching messages recorded yet.
                </td>
              </tr>
            ) : (
              rows.map((m) => (
                <tr
                  key={m.id}
                  className={`clickable-row ${selectedLogId === m.id ? 'selected-row' : ''}`}
                  onClick={() => onSelectMessage(m)}
                >
                  <td className="mono nowrap-cell">{formatTime(m.created_at)}</td>
                  <td className="nowrap-cell">{SCENARIO_LABELS[m.scenario_type] || m.scenario_type}</td>
                  <td className="mono nowrap-cell">{m.device_id}</td>
                  <td className="mono nowrap-cell">#{m.sequence_number}</td>
                  <td className="nowrap-cell">
                    <div style={{ display: 'inline-flex', gap: '3px' }}>
                      {[m.auth_status, m.encryption_status, m.integrity_status, m.replay_status].map((st, idx) => (
                        <span
                          key={idx}
                          className={`micro-check-dot ${st === 'PASS' ? 'pass' : 'fail'}`}
                          title={['Auth', 'Encryption', 'Integrity', 'Replay'][idx] + ': ' + st}
                        >
                          {['A', 'E', 'I', 'R'][idx]}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="nowrap-cell">
                    <span className={`badge ${m.overall_decision === 'ACCEPTED' ? 'badge-accepted' : 'badge-rejected'}`}>
                      {m.overall_decision}
                    </span>
                  </td>
                  <td className="audit-detail-cell" title={m.rejection_reason || ''}>
                    {m.rejection_reason || `Accepted ${m.recovered_reading?.toFixed(1)}% -> Controller evaluated.`}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
