import React from 'react';
import {
  ArrowRight,
  BarChart3,
  ChevronDown,
  ChevronRight,
  Droplet,
  Lock,
  Play,
  Radio,
  RefreshCw,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { WaterBasinCanvas } from './WaterBasinCanvas';

const SECURITY_PILLARS = [
  {
    id: 'authentication',
    title: 'Authentication',
    subtitle: 'Verify trusted devices',
    icon: UserCheck,
  },
  {
    id: 'encryption',
    title: 'Encryption',
    subtitle: 'Keep data confidential',
    icon: Lock,
  },
  {
    id: 'integrity',
    title: 'Integrity',
    subtitle: 'Prevent tampering',
    icon: ShieldCheck,
  },
  {
    id: 'replay',
    title: 'Replay Protection',
    subtitle: 'Block duplicate attacks',
    icon: RefreshCw,
  },
];

const ARCHITECTURE_STEPS = [
  {
    id: 'tank',
    title: 'Water Tank',
    subtitle: '(Sensor)',
    image: '/assets/landing-card-tank.jpg',
    icon: Droplet,
    iconColor: '#38bdf8',
  },
  {
    id: 'transmission',
    title: 'Transmission',
    subtitle: '(Channel)',
    image: '/assets/landing-card-tower.jpg',
    icon: Radio,
    iconColor: '#818cf8',
  },
  {
    id: 'gateway',
    title: 'Security',
    subtitle: 'Gateway',
    isGatewayCard: true,
    icon: ShieldCheck,
    iconColor: '#38bdf8',
  },
  {
    id: 'controller',
    title: 'Controller',
    subtitle: '(Pump)',
    image: '/assets/landing-card-pump.jpg',
    icon: RefreshCw,
    iconColor: '#60a5fa',
  },
];

export function HomeLandingView({ onNavigate }) {
  const scrollToWorkflow = () => {
    const el = document.getElementById('how-hydata-works');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  return (
    <div className="landing-root view-animate">
      {/* ================= HERO SECTION WITH ANIMATED BASIN WATER ================= */}
      <section className="landing-hero" aria-label="HYDATA Smart City Water Security Hero">
        <WaterBasinCanvas src="/assets/landing-hero-facility.jpg" />
        <div className="landing-hero-scrim" aria-hidden="true" />

        <div className="landing-hero-inner">
          <div className="landing-hero-copy">
            <div className="landing-eyebrow-pill">
              <span className="landing-drop-dot">
                <Droplet size={13} color="#38bdf8" />
              </span>
              <span>Smart City Water Security</span>
            </div>

            <h1 className="landing-hero-title">
              Securing Every Drop.
              <br />
              <span className="landing-hero-accent">Protecting Every Connection.</span>
            </h1>

            <p className="landing-hero-desc">
              HYDATA — An intelligent IoT security platform for safe and reliable smart city water infrastructure.
            </p>

            <div className="landing-hero-actions">
              <button
                type="button"
                className="landing-cta-primary"
                onClick={() => onNavigate('simulation')}
              >
                <span className="cta-play-badge" aria-hidden="true">
                  <Play size={11} fill="currentColor" />
                </span>
                <span>Launch Simulation</span>
                <ChevronRight size={16} />
              </button>

              <button
                type="button"
                className="landing-cta-secondary"
                onClick={() => onNavigate('dashboard')}
              >
                <BarChart3 size={16} color="#93c5fd" />
                <span>View Live Dashboard</span>
                <ChevronRight size={16} />
              </button>
            </div>
          </div>

          {/* Horizontal Security Features Strip */}
          <div className="landing-features-strip" role="list" aria-label="Core Security Mechanisms">
            {SECURITY_PILLARS.map((pillar) => {
              const Icon = pillar.icon;
              return (
                <div key={pillar.id} className="landing-feature-item" role="listitem">
                  <div className="landing-feature-icon">
                    <Icon size={20} strokeWidth={1.8} />
                  </div>
                  <div className="landing-feature-copy">
                    <div className="landing-feature-title">{pillar.title}</div>
                    <div className="landing-feature-sub">{pillar.subtitle}</div>
                  </div>
                </div>
              );
            })}
          </div>

          <button
            type="button"
            className="landing-scroll-cue"
            onClick={scrollToWorkflow}
          >
            <span>Scroll to explore</span>
            <ChevronDown size={15} />
          </button>
        </div>
      </section>

      {/* ================= HOW HYDATA WORKS INFRASTRUCTURE SHOWCASE ================= */}
      <section id="how-hydata-works" className="landing-how-section" aria-label="How HYDATA Works">
        <div className="landing-how-ambient" aria-hidden="true" />
        <div className="landing-how-inner">
          <div className="landing-how-copy">
            <div className="landing-how-kicker">HOW HYDATA WORKS</div>
            <h2 className="landing-how-title">
              A Secure Water Network
              <br />
              for a Smarter City
            </h2>
            <p className="landing-how-desc">
              From sensors to controllers, HYDATA ensures that every reading is authentic,
              every decision is trusted, and every drop is safe.
            </p>
          </div>

          <div className="landing-pipeline-row" role="list" aria-label="HYDATA Water Network Sequence">
            {ARCHITECTURE_STEPS.map((step, index) => {
              const FooterIcon = step.icon;
              return (
                <React.Fragment key={step.id}>
                  <div className="landing-node-card" role="listitem">
                    <div className={`landing-node-thumb ${step.isGatewayCard ? 'gateway-emblem' : ''}`}>
                      {step.isGatewayCard ? (
                        <div className="landing-gateway-shield" aria-hidden="true">
                          <svg viewBox="0 0 88 88" width="74" height="74" fill="none">
                            <defs>
                              <linearGradient id="landingGatewayGrad" x1="12" y1="8" x2="76" y2="80" gradientUnits="userSpaceOnUse">
                                <stop offset="0%" stopColor="#38bdf8" />
                                <stop offset="55%" stopColor="#6366f1" />
                                <stop offset="100%" stopColor="#8b5cf6" />
                              </linearGradient>
                            </defs>
                            <path
                              d="M44 8L74 20.5V43C74 61.5 61.2 75 44 81C26.8 75 14 61.5 14 43V20.5L44 8Z"
                              fill="rgba(59, 130, 246, 0.22)"
                              stroke="url(#landingGatewayGrad)"
                              strokeWidth="3"
                            />
                            <path
                              d="M44 17L65 26V42.5C65 56.5 56 66.8 44 71.5C32 66.8 23 56.5 23 42.5V26L44 17Z"
                              fill="rgba(99, 102, 241, 0.14)"
                              stroke="rgba(167, 139, 250, 0.55)"
                              strokeWidth="1.2"
                            />
                            <rect x="34" y="40" width="20" height="16" rx="3.5" fill="#e0f2fe" />
                            <path d="M38.5 40V35C38.5 31.8 40.9 29.5 44 29.5C47.1 29.5 49.5 31.8 49.5 35V40" stroke="#e0f2fe" strokeWidth="3" />
                            <circle cx="44" cy="47.5" r="2.2" fill="#1e1b4b" />
                          </svg>
                        </div>
                      ) : (
                        <img src={step.image} alt={`${step.title} ${step.subtitle}`} loading="lazy" />
                      )}
                    </div>

                    <div className="landing-node-meta">
                      <FooterIcon size={18} color={step.iconColor} />
                      <div className="landing-node-text">
                        <strong>{step.title}</strong>
                        <span>{step.subtitle}</span>
                      </div>
                    </div>
                  </div>

                  {index < ARCHITECTURE_STEPS.length - 1 && (
                    <div className="landing-node-connector" aria-hidden="true">
                      <ArrowRight size={18} className="landing-connector-arrow" />
                    </div>
                  )}
                </React.Fragment>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
