import React from 'react';
import {
  CheckCircle2,
  FileCheck2,
  History,
  KeyRound,
  Lock,
  ShieldCheck,
  XCircle,
} from 'lucide-react';

function PillarCard({ title, icon: Icon, status, detail }) {
  const isPass = status === 'PASS';
  return (
    <div className={`pillar-card ${isPass ? 'pass' : 'fail'}`}>
      <div className="pillar-head">
        <span style={{ display: 'flex', alignItems: 'center', gap: '7px' }}>
          <Icon size={16} color={isPass ? '#34d399' : '#fb7185'} />
          {title}
        </span>
        <span className={`badge ${isPass ? 'badge-pass' : 'badge-fail'}`}>
          {isPass ? <CheckCircle2 size={12} /> : <XCircle size={12} />}
          {status}
        </span>
      </div>
      <p className="pillar-detail">{detail}</p>
    </div>
  );
}

export function SecurityVerificationPanel({ message, connectionCycle }) {
  if (!message && !connectionCycle) {
    return (
      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <ShieldCheck size={18} color="#34d399" />
              Security Gateway Verification
            </h2>
            <p className="panel-subtitle">
              Send or select a message to inspect Authentication, Encryption, Integrity, and Replay checks
            </p>
          </div>
        </div>
      </div>
    );
  }

  const isAccepted = message?.overall_decision === 'ACCEPTED';

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            <ShieldCheck size={18} color="#34d399" />
            Security Gateway Verification Pipeline
          </h2>
          <p className="panel-subtitle">
            Ordered checks on <span className="mono">{message?.message_id}</span> from{' '}
            <span className="mono">{message?.device_id}</span> (seq #{message?.sequence_number})
          </p>
        </div>
        {message && (
          <span className={`badge ${isAccepted ? 'badge-accepted' : 'badge-rejected'}`}>
            {isAccepted ? 'ACCEPTED' : 'REJECTED'}
          </span>
        )}
      </div>

      {connectionCycle && (
        <div
          style={{
            marginBottom: '14px',
            padding: '12px',
            borderRadius: '10px',
            background: 'rgba(56, 189, 248, 0.08)',
            border: '1px solid rgba(56, 189, 248, 0.35)',
          }}
        >
          <div
            style={{
              fontSize: '0.8rem',
              fontWeight: 700,
              color: '#38bdf8',
              marginBottom: '8px',
            }}
          >
            Connection Interruption & Recovery Trace ({connectionCycle.device_id})
          </div>
          <div style={{ display: 'grid', gap: '6px' }}>
            {connectionCycle.steps.map((s) => (
              <div
                key={s.step}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '10px',
                  fontSize: '0.78rem',
                  padding: '6px 9px',
                  borderRadius: '7px',
                  background: 'var(--bg-input)',
                }}
              >
                <span>
                  <strong className="mono">Step {s.step}:</strong> {s.detail}
                </span>
                <span
                  className={`badge ${
                    s.status === 'ACCEPTED' || s.status === 'ONLINE'
                      ? 'badge-pass'
                      : 'badge-fail'
                  }`}
                >
                  {s.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {message && (
        <>
          <div className="pillars-grid">
            <PillarCard
              title="1. Authentication"
              icon={KeyRound}
              status={message.auth_status}
              detail={message.auth_detail}
            />
            <PillarCard
              title="2. Encryption"
              icon={Lock}
              status={message.encryption_status}
              detail={message.encryption_detail}
            />
            <PillarCard
              title="3. Integrity"
              icon={FileCheck2}
              status={message.integrity_status}
              detail={message.integrity_detail}
            />
          </div>

          <div
            className={`replay-card ${message.replay_status === 'PASS' ? 'pass' : 'fail'}`}
          >
            <div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '7px',
                  fontWeight: 650,
                  fontSize: '0.86rem',
                  marginBottom: '3px',
                }}
              >
                <History
                  size={16}
                  color={message.replay_status === 'PASS' ? '#34d399' : '#fb7185'}
                />
                4. Replay & Freshness Protection
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                {message.replay_detail}
              </div>
            </div>
            <span
              className={`badge ${message.replay_status === 'PASS' ? 'badge-pass' : 'badge-fail'}`}
            >
              {message.replay_status}
            </span>
          </div>

          <div className={`verdict-banner ${isAccepted ? 'accepted' : 'rejected'}`}>
            <div>
              <strong>
                Gateway Verdict: {message.overall_decision}
              </strong>
              <div style={{ fontSize: '0.79rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
                {isAccepted
                  ? `All mandatory checks passed. Recovered reading (${message.recovered_reading?.toFixed(1)}%) dispatched to Tank Controller.`
                  : message.rejection_reason}
              </div>
            </div>
            <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              {message.scenario_type}
            </span>
          </div>
        </>
      )}
    </div>
  );
}
