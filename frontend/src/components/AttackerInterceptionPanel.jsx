import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Eye,
  FileWarning,
  Lock,
  Radio,
  Repeat,
  ShieldAlert,
  ShieldCheck,
  UserX,
} from 'lucide-react';

const ATTACK_CATALOG = [
  {
    key: 'authentication_attack',
    category: 'authentication_impersonation',
    stepNum: 'Attack 1',
    title: 'Authentication — Device Impersonation',
    icon: UserX,
    actorDefault: 'ROGUE-01',
    defaultOp: 'Rogue identity impersonates registered sensor using forged credentials before reaching Security Gateway.',
  },
  {
    key: 'encryption_attack',
    category: 'encryption_interception',
    stepNum: 'Attack 2',
    title: 'Encryption — Ciphertext Interception',
    icon: Lock,
    actorDefault: 'SNIFFER-TAP',
    defaultOp: 'Passive wire sniffer captures encrypted payload and attempts decryption without the device key.',
  },
  {
    key: 'integrity_attack',
    category: 'integrity_modification',
    stepNum: 'Attack 3',
    title: 'Integrity — Payload Modification',
    icon: FileWarning,
    actorDefault: 'MITM-INJECTOR',
    defaultOp: 'Intercepts protected packet and alters water-level reading in transit before Gateway verification.',
  },
  {
    key: 'replay_attack',
    category: 'replay_attack',
    stepNum: 'Attack 4',
    title: 'Replay — Stale Packet Resend',
    icon: Repeat,
    actorDefault: 'REPLAY-CACHE',
    defaultOp: 'Captures previously accepted message ID and sequence number, then resends stale telemetry.',
  },
];

export function AttackerInterceptionPanel({
  preset = 'automatic_attack_sequence',
  customAttackType = 'integrity_attack',
  simStage = 'idle',
  currentAttackKind = null,
  activeAttackData = null,
  sessionStartData = null,
  sessionProbes = [],
  interception = null,
  selectedDeviceId,
  configuredWaterLevel,
  onOpenPacketModal,
}) {
  const [expandedTraces, setExpandedTraces] = useState({});

  const numericConfigured =
    configuredWaterLevel === '' || configuredWaterLevel === undefined
      ? 38
      : Math.max(0, Math.min(100, Number(configuredWaterLevel) || 0));

  const probesList = sessionProbes.length > 0 ? sessionProbes : interception?.probes || [];
  const probesByCategory = {};
  probesList.forEach((p) => {
    probesByCategory[p.category] = p;
  });

  const isIntercepting = simStage === 'attacker_interception';
  const isGatewayChecking = simStage === 'gateway_verification';
  const blockedCount = probesList.filter((p) => p.prevented_or_blocked).length;
  const latestLogId = probesList.find((p) => p.log_id)?.log_id || interception?.original_log_id;

  const toggleTrace = (key) => {
    setExpandedTraces((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <section
      className={`card-panel interception-panel ${isIntercepting ? 'interception-scanning' : ''}`}
      aria-label="Attacker Interception"
    >
      <div className="card-header" style={{ marginBottom: '10px', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <h3 className="card-title" style={{ color: '#fda4af' }}>
            <ShieldAlert size={17} color="#f43f5e" />
            ATTACKER INTERCEPTION STAGE
          </h3>
          <span
            className={`badge ${isIntercepting ? 'badge-fail' : probesList.length > 0 ? 'badge-violet' : 'badge-neutral'} mono`}
          >
            {isIntercepting
              ? 'LIVE INTERCEPTION IN PROGRESS'
              : preset === 'normal_transmission'
              ? 'NORMAL MODE (BYPASSED)'
              : probesList.length > 0
              ? `${blockedCount}/${probesList.length} BLOCKED / PREVENTED`
              : 'READY FOR SIMULATION'}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <span className="badge badge-neutral mono">
            Sensor: {selectedDeviceId} ({numericConfigured}%)
          </span>
          {onOpenPacketModal && latestLogId && (
            <button
              type="button"
              className="btn-secondary btn-sm"
              onClick={() => onOpenPacketModal(latestLogId)}
            >
              <Eye size={13} color="#38bdf8" />
              Packet Details
            </button>
          )}
        </div>
      </div>

      <div className="interception-summary-bar">
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Radio size={15} color={isIntercepting ? '#fb7185' : '#a78bfa'} />
          <span>
            {preset === 'normal_transmission'
              ? 'Normal Transmission preset runs without attacker interference so baseline protected flow can be verified.'
              : preset === 'custom_attack'
              ? `Custom Attack executes only the chosen attack scenario sequentially through Sensor → Transmission → Attacker → Gateway.`
              : `Automatic Attack Sequence executes Attacks 1–4 sequentially in transit before the immutable ${numericConfigured}% reading reaches the Gateway.`}
          </span>
        </div>
      </div>

      <div className="interception-grid">
        {ATTACK_CATALOG.map((item) => {
          const Icon = item.icon;
          const probe = probesByCategory[item.category];
          const isExecutingThis =
            (isIntercepting || isGatewayChecking) && currentAttackKind === item.key;

          const isRelevantInPreset =
            preset === 'automatic_attack_sequence' ||
            (preset === 'custom_attack' && customAttackType === item.key);

          const livePrep =
            isExecutingThis && activeAttackData?.kind === item.key ? activeAttackData : null;

          const isIntegrity = item.key === 'integrity_attack';
          const isEncryption = item.key === 'encryption_attack';
          const isTraceOpen = !!expandedTraces[item.key];

          let statusLabel = !isRelevantInPreset ? 'NOT SELECTED' : 'QUEUED';
          let statusTone = 'neutral';
          let checkLabel = 'Rule';
          let checkStatus = 'QUEUED';

          if (livePrep && !probe) {
            statusLabel = isIntercepting ? 'INTERCEPTING...' : 'GATEWAY VERIFYING...';
            statusTone = 'active';
            checkLabel = isIntegrity ? 'Integrity' : isEncryption ? 'Encryption' : item.key === 'replay_attack' ? 'Replay' : 'Authentication';
            checkStatus = 'PENDING';
          } else if (probe) {
            statusTone = probe.prevented_or_blocked ? 'prevented' : 'compromised';
            statusLabel = isEncryption
              ? probe.prevented_or_blocked
                ? 'ATTACK PREVENTED'
                : 'PLAINTEXT EXPOSED'
              : probe.status_label || 'PACKET REJECTED';

            if (item.key === 'authentication_attack') {
              checkLabel = 'Authentication';
              checkStatus = probe.verification_result?.authentication?.status || 'FAIL';
            } else if (item.key === 'encryption_attack') {
              checkLabel = 'Confidentiality';
              checkStatus = probe.plaintext_accessible ? 'FAIL' : 'PASS';
            } else if (item.key === 'integrity_attack') {
              checkLabel = 'Integrity';
              checkStatus = probe.verification_result?.integrity?.status || 'FAIL';
            } else {
              checkLabel = 'Replay Check';
              checkStatus = probe.verification_result?.replay_check?.status || 'FAIL';
            }
          }

          const displayOrigVal =
            probe?.original_value ?? livePrep?.original_reading ?? numericConfigured;
          const displayTargetVal =
            probe?.attempted_value ??
            livePrep?.attempted_value ??
            (Math.abs(numericConfigured - 90) >= 1 ? 90 : 15);
          const wireSnippet =
            probe?.wire_preview ||
            livePrep?.wire_preview ||
            (isEncryption ? sessionStartData?.wire_preview : null);
          const actorName = probe?.device_involved || livePrep?.attacker_actor || item.actorDefault;
          const operationText =
            probe?.attempted_action || livePrep?.attempted_operation || item.defaultOp;

          return (
            <div
              key={item.key}
              className={`interception-card ${isExecutingThis ? 'interception-card-executing' : ''} ${
                !isRelevantInPreset && !probe ? 'interception-card-dim' : ''
              }`}
            >
              <div className="interception-card-top">
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', minWidth: 0 }}>
                  <span className={`interception-icon-box ${isExecutingThis ? 'active' : ''}`}>
                    <Icon size={15} color={isExecutingThis ? '#ffffff' : '#fb7185'} />
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div className="interception-card-title">
                      <span className="mono" style={{ color: '#a78bfa', fontSize: '0.68rem', marginRight: '6px' }}>
                        {item.stepNum}
                      </span>
                      {item.title}
                    </div>
                    <div className="interception-card-sub mono">
                      Actor: {actorName}
                      {probe?.original_packet_snapshot?.message_id && (
                        <> · Pkt: {probe.original_packet_snapshot.message_id} (seq #{probe.original_packet_snapshot.sequence_number})</>
                      )}
                    </div>
                  </div>
                </div>

                <span
                  className={`interception-status-tag ${
                    statusTone === 'active'
                      ? 'tag-executing'
                      : statusTone === 'prevented'
                      ? 'tag-prevented'
                      : statusTone === 'compromised'
                      ? 'tag-compromised'
                      : 'tag-queued'
                  }`}
                >
                  {statusLabel}
                </span>
              </div>

              <p className="interception-attempt-text">{operationText}</p>

              {/* Integrity: Original vs Modified value side-by-side */}
              {isIntegrity && (
                <div className="tamper-compare-box">
                  <div className="tamper-val-pill original">
                    <span className="tamper-val-label">Original Reading</span>
                    <strong className="mono">{Number(displayOrigVal).toFixed(1)}%</strong>
                  </div>
                  <span className="tamper-arrow" aria-hidden="true">→</span>
                  <div className="tamper-val-pill attacker">
                    <span className="tamper-val-label">Modified Value</span>
                    <strong className="mono" style={{ color: '#fb7185' }}>
                      {Number(displayTargetVal).toFixed(1)}%
                    </strong>
                  </div>
                </div>
              )}

              {/* Encryption: Wire Ciphertext Sniff Window (keys never exposed) */}
              {isEncryption && wireSnippet && (
                <div className="cipher-sniff-box">
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '4px' }}>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', color: '#fcd34d', fontSize: '0.67rem', fontWeight: 700 }}>
                      <Lock size={11} />
                      INTERCEPTED CIPHERTEXT (KEY HIDDEN)
                    </span>
                    <span className="badge badge-success" style={{ padding: '2px 7px', fontSize: '0.61rem' }}>
                      {probe?.plaintext_accessible ? 'EXPOSED' : 'UNREADABLE WITHOUT SECRET'}
                    </span>
                  </div>
                  <code className="cipher-hex-preview mono">0x{wireSnippet}</code>
                </div>
              )}

              <div className="interception-card-footer">
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                  <span
                    className={`check-pill ${
                      checkStatus === 'PASS'
                        ? 'pass'
                        : checkStatus === 'FAIL'
                        ? 'fail'
                        : 'pending'
                    }`}
                    style={{ fontSize: '0.66rem', padding: '2px 8px' }}
                  >
                    {checkLabel}: {checkStatus}
                  </span>
                  {probe?.gateway_decision && (
                    <span
                      className={`badge ${
                        probe.gateway_decision === 'ACCEPTED' || probe.gateway_decision === 'CIPHERTEXT_CONFIDENTIAL'
                          ? 'badge-success'
                          : 'badge-danger'
                      }`}
                      style={{ fontSize: '0.64rem', padding: '2px 7px' }}
                    >
                      {probe.gateway_decision === 'CIPHERTEXT_CONFIDENTIAL'
                        ? 'CONFIDENTIAL'
                        : probe.gateway_decision}
                    </span>
                  )}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  {probe?.detail && (
                    <button
                      type="button"
                      className="drawer-toggle-btn"
                      onClick={() => toggleTrace(item.key)}
                      aria-expanded={isTraceOpen}
                    >
                      {isTraceOpen ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                      {isTraceOpen ? 'Hide Trace' : 'Trace'}
                    </button>
                  )}

                  {onOpenPacketModal && probe?.log_id && (
                    <button
                      type="button"
                      className="btn-link"
                      onClick={() => onOpenPacketModal(probe.log_id)}
                    >
                      Packet Details →
                    </button>
                  )}
                </div>
              </div>

              {isTraceOpen && probe?.detail && (
                <div className="interception-detail-note view-animate">{probe.detail}</div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
