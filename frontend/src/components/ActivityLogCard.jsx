import React, { useState } from 'react';
import { ArrowRight, ShieldAlert } from 'lucide-react';

function formatLogTime(iso) {
  if (!iso) return '--:--:--';
  return new Date(iso).toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function classifyActivityRow(msg) {
  if (msg.overall_decision === 'ACCEPTED') {
    const isSnifferBlocked = msg.attack_rule_id === 'PROBE_B_SNIFFER_BLOCKED';
    if (isSnifferBlocked) {
      return {
        category: 'blocked',
        badge: 'PREVENTED + ACCEPTED',
        title: `Sniffer blocked on ${msg.device_id}; valid ${Math.round(Number(msg.recovered_reading ?? 0))}% accepted.`,
        outcome: 'Keyless decryption failed; confidentiality preserved.',
        dotClass: 'warn',
      };
    }
    return {
      category: 'accepted',
      badge: 'ACCEPTED',
      title: `Valid reading received from ${msg.device_id} (${Math.round(Number(msg.recovered_reading ?? 0))}%).`,
      outcome: 'Accepted & processed.',
      dotClass: 'pass',
    };
  }

  if (!msg.transport_delivered) {
    return {
      category: 'rejected',
      badge: 'DROPPED',
      title: 'Transmission dropped: Connection interrupted.',
      outcome: 'Device offline before gateway.',
      dotClass: 'fail',
    };
  }

  const failedNames = [];
  const reasons = [];
  if (msg.auth_status === 'FAIL') {
    failedNames.push('Authentication');
    reasons.push(`unregistered/fake '${msg.device_id}'`);
  }
  if (msg.encryption_status === 'FAIL') {
    failedNames.push('Encryption');
    reasons.push('plaintext exposure');
  }
  if (msg.integrity_status === 'FAIL') {
    failedNames.push('Integrity');
    const orig = msg.original_reading_sim;
    const rec = msg.recovered_reading;
    if (orig != null && rec != null && Math.abs(orig - rec) > 0.01) {
      reasons.push(`tampered (${Math.round(orig)}% → ${Math.round(rec)}%)`);
    } else {
      reasons.push('payload modified');
    }
  }
  if (msg.replay_status === 'FAIL') {
    failedNames.push('Replay');
    reasons.push(`stale seq #${msg.sequence_number}`);
  }

  const isAttackBlocked = msg.event_source === 'SIMULATED_ATTACK_ENGINE';
  return {
    category: isAttackBlocked ? 'blocked' : 'rejected',
    badge: isAttackBlocked ? 'ATTACK BLOCKED' : 'REJECTED',
    title: `${isAttackBlocked ? 'Attack blocked' : 'Message rejected'}: ${failedNames.join(' & ') || 'Security check'} failed.`,
    outcome: reasons.join(', ') || msg.rejection_reason || 'Blocked by gateway.',
    dotClass: 'fail',
  };
}

export function ActivityLogCard({ messages, onViewAll, onInspectMessage }) {
  const [filter, setFilter] = useState('all');

  const filtered = messages.filter((m) => {
    if (filter === 'all') return true;
    const rowMeta = classifyActivityRow(m);
    if (filter === 'accepted') return m.overall_decision === 'ACCEPTED';
    if (filter === 'rejected') return m.overall_decision === 'REJECTED';
    if (filter === 'blocked') return rowMeta.category === 'blocked' || m.event_source === 'SIMULATED_ATTACK_ENGINE';
    return true;
  });

  const recent = filtered.slice(0, 8);

  return (
    <section className="card-panel" aria-label="Activity Log">
      <div className="card-header" style={{ marginBottom: '10px', flexWrap: 'wrap' }}>
        <h3 className="card-title">
          <ShieldAlert size={17} color="#a78bfa" />
          Activity Log
        </h3>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <div style={{ display: 'inline-flex', gap: '4px', background: 'rgba(10, 8, 26, 0.92)', padding: '3px', borderRadius: '8px', border: '1px solid var(--border-subtle)' }}>
            {[
              { id: 'all', label: 'All' },
              { id: 'accepted', label: 'Accepted' },
              { id: 'rejected', label: 'Rejected' },
              { id: 'blocked', label: 'Attacks' },
            ].map((mode) => (
              <button
                key={mode.id}
                type="button"
                onClick={() => setFilter(mode.id)}
                style={{
                  padding: '3px 9px',
                  borderRadius: '6px',
                  border: 'none',
                  fontSize: '0.72rem',
                  fontWeight: 600,
                  cursor: 'pointer',
                  background: filter === mode.id ? 'rgba(124, 58, 237, 0.48)' : 'transparent',
                  color: filter === mode.id ? '#ffffff' : 'var(--text-secondary)',
                }}
              >
                {mode.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={onViewAll}
            style={{
              background: 'transparent',
              border: 'none',
              color: '#a78bfa',
              fontSize: '0.8rem',
              fontWeight: 600,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '5px',
            }}
          >
            View All <ArrowRight size={14} />
          </button>
        </div>
      </div>

      <div className="activity-list">
        {recent.length === 0 ? (
          <div style={{ color: 'var(--text-muted)', fontSize: '0.8rem', padding: '10px 4px' }}>
            No matching activity recorded yet.
          </div>
        ) : (
          recent.map((m) => {
            const info = classifyActivityRow(m);
            return (
              <div
                key={m.id}
                className="activity-row"
                role="button"
                tabIndex={0}
                onClick={() => onInspectMessage(m)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onInspectMessage(m);
                  }
                }}
                title="Click to inspect wire packet and verification proof"
              >
                <span className={`activity-dot ${info.dotClass}`} />
                <span className="activity-time mono">{formatLogTime(m.created_at)}</span>
                <span
                  className={`badge ${
                    info.dotClass === 'pass'
                      ? 'badge-pass'
                      : info.dotClass === 'warn'
                      ? 'badge-amber'
                      : 'badge-fail'
                  } mono`}
                  style={{ fontSize: '0.6rem', padding: '2px 6px' }}
                >
                  {info.badge}
                </span>
                <span className="activity-event">{info.title}</span>
                <span style={{ color: 'var(--text-muted)' }}>&rarr;</span>
                <span className="activity-reason">{info.outcome}</span>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
