import React from 'react';

export function getRiskMeta(riskLevel) {
  switch (riskLevel) {
    case 'HEALTHY':
      return {
        label: 'HEALTHY',
        color: '#34d399',
        bg: 'rgba(16, 185, 129, 0.14)',
        border: 'rgba(16, 185, 129, 0.42)',
        dot: '#10b981',
      };
    case 'ATTENTION':
      return {
        label: 'ATTENTION',
        color: '#fbbf24',
        bg: 'rgba(245, 158, 11, 0.15)',
        border: 'rgba(245, 158, 11, 0.44)',
        dot: '#f59e0b',
      };
    case 'HIGH_RISK':
      return {
        label: 'HIGH RISK',
        color: '#fda4af',
        bg: 'rgba(244, 63, 94, 0.16)',
        border: 'rgba(244, 63, 94, 0.48)',
        dot: '#f43f5e',
      };
    default:
      return {
        label: 'Insufficient Data',
        color: '#cbd5e1',
        bg: 'rgba(148, 163, 184, 0.12)',
        border: 'rgba(148, 163, 184, 0.34)',
        dot: '#64748b',
      };
  }
}

export function RiskBadge({ riskLevel }) {
  const m = getRiskMeta(riskLevel);
  return (
    <span
      className="admin-pill mono"
      style={{ color: m.color, background: m.bg, borderColor: m.border }}
    >
      <span className="admin-pill-dot" style={{ background: m.dot }} />
      {m.label}
    </span>
  );
}

export function OperationalBadge({ status }) {
  const isOnline = status === 'ONLINE';
  const isRevoked = status === 'REVOKED';
  return (
    <span
      className={`badge mono ${isOnline ? 'badge-pass' : isRevoked ? 'badge-fail' : 'badge-amber'}`}
      style={{ fontSize: '0.67rem' }}
    >
      {status || 'UNKNOWN'}
    </span>
  );
}

export function formatShortTimestamp(iso) {
  if (!iso) return 'Never';
  try {
    return new Date(iso).toLocaleString('en-GB', {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch {
    return iso;
  }
}
