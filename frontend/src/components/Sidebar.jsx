import React from 'react';
import { BarChart3, Home, Info, PlaySquare, Settings, ShieldCheck } from 'lucide-react';

function getStatusMeta(securityStatus, backendOffline) {
  if (backendOffline || securityStatus === 'OFFLINE') {
    return { label: 'Gateway Offline', color: '#cbd5e1', dot: '#94a3b8', pulse: false, cls: 'offline' };
  }
  if (securityStatus === 'DEGRADED') {
    return { label: 'Security Degraded', color: '#fecdd3', dot: '#f43f5e', pulse: true, cls: 'degraded' };
  }
  if (securityStatus === 'ALERT') {
    return { label: 'Security Alert', color: '#fde68a', dot: '#f59e0b', pulse: true, cls: 'alert' };
  }
  return { label: 'System Online', color: '#d1fae5', dot: '#10b981', pulse: true, cls: 'online' };
}

function formatClockLabel(iso) {
  if (!iso) return 'Live Sync';
  try {
    const d = new Date(iso);
    const dateStr = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
    const timeStr = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
    return `${dateStr} · ${timeStr}`;
  } catch {
    return 'Live Sync';
  }
}

export function Sidebar({
  activeTab,
  onChangeTab,
  isExperimental = true,
  securityStatus = 'ACTIVE',
  backendOffline = false,
  updatedAt = null,
  onOpenSettings,
}) {
  const navItems = [
    { id: 'home', label: 'Home', icon: Home },
    { id: 'simulation', label: 'Simulation', icon: PlaySquare },
    { id: 'dashboard', label: 'Dashboard', icon: BarChart3 },
    { id: 'about', label: 'About', icon: Info },
    { id: 'admin', label: 'Admin', icon: ShieldCheck },
  ];

  const status = getStatusMeta(securityStatus, backendOffline);

  return (
    <aside className={`cmd-topbar ${activeTab === 'home' ? 'cmd-topbar-landing' : ''}`} aria-label="Primary Navigation">
      <div className="cmd-topbar-bg" aria-hidden="true" />
      <div className="cmd-topbar-inner">
        {/* Left Brand Lockup */}
        <div className="cmd-brand">
          <div className="cmd-brand-emblem" aria-hidden="true">
            <svg viewBox="0 0 40 42" width="34" height="36" fill="none">
              <defs>
                <linearGradient id="navShieldStroke" x1="4" y1="2" x2="36" y2="40" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#818cf8" />
                </linearGradient>
              </defs>
              <path
                d="M20 2L36 8.5V20.5C36 30.2 29.2 37.4 20 40.5C10.8 37.4 4 30.2 4 20.5V8.5L20 2Z"
                fill="rgba(13, 18, 36, 0.9)"
                stroke="url(#navShieldStroke)"
                strokeWidth="2"
              />
              <path
                d="M20 11C17 15.5 14 19 14 23C14 26.3 16.7 29 20 29C23.3 29 26 26.3 26 23C26 19 23 15.5 20 11Z"
                fill="rgba(56, 189, 248, 0.22)"
                stroke="#38bdf8"
                strokeWidth="1.6"
              />
            </svg>
          </div>
          <div className="cmd-brand-copy">
            <h1 className="cmd-brand-name">HYDATA</h1>
            <p className="cmd-brand-sub">WATER SCADA SECURITY OPERATIONS</p>
          </div>
        </div>

        {/* Center Main Navigation Switcher (Simulation centered cleanly) */}
        <nav className="cmd-nav" aria-label="Workspace Tabs">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`cmd-nav-btn ${isActive ? 'active' : ''}`}
                onClick={() => onChangeTab(item.id)}
              >
                <Icon size={15} strokeWidth={2.2} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Right Operations Status & Settings */}
        <div className="cmd-status-group">
          <div
            className={`online-pill status-${status.cls}`}
            style={{ color: status.color }}
            title={
              isExperimental
                ? 'Gateway running HYDATA-PROTO/1.0-EXP (Experimental Prototype)'
                : 'Gateway running HYDATA-PROTO/1.0-STD-OPT (HMAC-SHA256 + CTR)'
            }
          >
            <span
              className={`online-dot ${status.pulse ? 'live-beacon' : ''}`}
              style={{ background: status.dot }}
            />
            <span>{status.label}</span>
          </div>

          <span className="cmd-timestamp mono" title={isExperimental ? 'Mode: HYDATA-PROTO/1.0-EXP' : 'Mode: HYDATA-PROTO/1.0-STD-OPT'}>
            {formatClockLabel(updatedAt)}
          </span>

          {onOpenSettings && (
            <button
              type="button"
              className="icon-btn"
              onClick={onOpenSettings}
              aria-label="Open Simulation Settings"
              title="Settings: Thresholds, Fail-Safe Policy, Protocol Mode & Devices"
            >
              <Settings size={17} />
            </button>
          )}
        </div>
      </div>
    </aside>
  );
}
