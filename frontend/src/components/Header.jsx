import React from 'react';
import { Radio } from 'lucide-react';

const TAB_TITLES = {
  simulation: {
    eyebrow: 'SECTOR A // MUNICIPAL WATER SECURITY OPERATIONS',
    title: 'IoT Security Simulation',
    sub: 'Test. Detect. Protect.',
  },
  dashboard: {
    eyebrow: 'OPERATIONS CONSOLE // THREATS, PACKETS & PLANT TELEMETRY',
    title: 'Live Security Dashboard',
    sub: 'Telemetry, Fault Injection & Packet Inspection.',
  },
  about: {
    eyebrow: 'SYSTEM BLUEPRINT // DESIGN CHOICES & SECURITY HONESTY',
    title: 'About HYDATA',
    sub: 'Lightweight Protocol Architecture & Fail-Safe Policy.',
  },
};

export function Header({ activeTab, systemState }) {
  const meta = TAB_TITLES[activeTab] || TAB_TITLES.simulation;

  return (
    <header className="ops-banner">
      <div className="ops-banner-bg" aria-hidden="true" />
      <div className="ops-banner-content">
        <div className="header-brand-block">
          <span className="header-eyebrow mono">{meta.eyebrow}</span>
          <h2 className="header-title">{meta.title}</h2>
          <p className="header-sub">{meta.sub}</p>
        </div>

        <div className="ops-banner-meta mono">
          <span className="ops-meta-pill">
            <Radio size={12} color="#38bdf8" />
            GRID: SMART-TANK-A
          </span>
          {systemState && (
            <span className="ops-meta-pill">
              CHANNEL TX #{systemState.channel_tx_counter ?? 0}
            </span>
          )}
        </div>
      </div>
    </header>
  );
}
