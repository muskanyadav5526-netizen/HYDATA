import React, { useState } from 'react';
import { Check, Copy, Eye, LockKeyhole } from 'lucide-react';

export function MessageInspector({ message, latestSimMeta, compactHeader = false }) {
  const [copiedField, setCopiedField] = useState(null);
  if (!message) {
    return null;
  }

  const rawPacket = message.raw_packet || {};
  const protectionInfo = rawPacket.protection_info || {};
  const isSameAsLatest = latestSimMeta && latestSimMeta.log_id === message.id;
  const origVal = message.original_reading_sim;
  const recVal = message.recovered_reading;
  const wasTampered =
    origVal !== null && origVal !== undefined && recVal !== null && recVal !== undefined && Math.abs(origVal - recVal) > 0.01;

  const wirePayload = protectionInfo.protected_payload || message.protected_payload_preview || '';
  const sanitizedJson = JSON.stringify(rawPacket, null, 2);

  const handleCopy = (label, text) => {
    if (!navigator?.clipboard) return;
    navigator.clipboard.writeText(text).then(() => {
      setCopiedField(label);
      setTimeout(() => setCopiedField(null), 1400);
    }).catch(() => {});
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            <Eye size={17} color="#38bdf8" />
            Message &amp; Wire Packet Inspector
          </h2>
          <p className="panel-subtitle">
            Cryptographic frame payload &amp; sanitized gateway envelope (secrets never exposed)
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          {message.event_source && (
            <span className="badge badge-neutral">
              {message.event_source === 'SIMULATED_ATTACK_ENGINE'
                ? 'Simulated Engine Event'
                : message.event_source === 'EXTERNAL_API'
                ? 'External Packet'
                : 'Simulated Normal Sensor'}
            </span>
          )}
          {wasTampered && (
            <span className="badge badge-fail mono">
              Tampered: {Number(origVal).toFixed(1)}% &rarr; {Number(recVal).toFixed(1)}%
            </span>
          )}
          <span className="badge badge-neutral mono">Log #{message.id}</span>
        </div>
      </div>

      {!compactHeader && (
        <div className="inspector-stat-strip">
          <div className="inspector-stat-cell">
            <span>ORIGINAL READING</span>
            <strong className="mono">
              {origVal !== null && origVal !== undefined ? `${Number(origVal).toFixed(1)}%` : 'External'}
            </strong>
          </div>
          <div className="inspector-stat-cell">
            <span>GATEWAY RECOVERED</span>
            <strong
              className="mono"
              style={{
                color:
                  message.overall_decision === 'ACCEPTED'
                    ? '#34d399'
                    : recVal !== null && recVal !== undefined
                    ? '#fbbf24'
                    : '#fb7185',
              }}
            >
              {recVal !== null && recVal !== undefined ? `${Number(recVal).toFixed(1)}%` : 'Blocked'}
            </strong>
          </div>
          <div className="inspector-stat-cell">
            <span>PROTECTION MODE</span>
            <strong className="mono" style={{ fontSize: '0.72rem', overflowWrap: 'anywhere' }}>{protectionInfo.mode || 'unknown'}</strong>
          </div>
          <div className="inspector-stat-cell">
            <span>FINAL DECISION</span>
            <div>
              <span className={`badge ${message.overall_decision === 'ACCEPTED' ? 'badge-accepted' : 'badge-rejected'}`}>
                {message.overall_decision}
              </span>
            </div>
          </div>
        </div>
      )}

      <div className="inspector-grid">
        <div>
          <div className="field-label" style={{ alignItems: 'center' }}>
            <span>Intercepted Protected Payload ({protectionInfo.encoding || 'hex'})</span>
            <button
              type="button"
              className="btn-link mono"
              onClick={() => handleCopy('hex', wirePayload)}
            >
              {copiedField === 'hex' ? <Check size={12} color="#34d399" /> : <Copy size={12} />}
              {copiedField === 'hex' ? 'Copied' : 'Copy Payload'}
            </button>
          </div>
          <div className="packet-box mono">{wirePayload}</div>
          <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '6px' }}>
            {protectionInfo.mode === 'plaintext'
              ? 'WARNING: Unprotected plaintext transmitted on wire; rejected by gateway.'
              : 'Opaque ciphertext prevents passive recovery of original reading on wire.'}
          </div>
        </div>

        <div>
          <div className="field-label" style={{ alignItems: 'center' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
              <LockKeyhole size={12} color="#34d399" />
              Sanitized Packet Envelope (Secrets Hidden)
            </span>
            <button
              type="button"
              className="btn-link mono"
              onClick={() => handleCopy('json', sanitizedJson)}
            >
              {copiedField === 'json' ? <Check size={12} color="#34d399" /> : <Copy size={12} />}
              {copiedField === 'json' ? 'Copied' : 'Copy JSON'}
            </button>
          </div>
          <pre className="packet-box mono" style={{ margin: 0 }}>
            {sanitizedJson}
          </pre>
        </div>
      </div>

      {isSameAsLatest && latestSimMeta?.notes && (
        <div
          style={{
            marginTop: '10px',
            padding: '8px 11px',
            borderRadius: '8px',
            background: 'rgba(56, 189, 248, 0.08)',
            border: '1px solid rgba(56, 189, 248, 0.25)',
            fontSize: '0.78rem',
            color: '#bae6fd',
          }}
        >
          <strong>Simulation Trace:</strong> {latestSimMeta.notes}
        </div>
      )}
    </div>
  );
}
