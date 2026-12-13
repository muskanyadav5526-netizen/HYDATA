import React from 'react';
import { Check, Fingerprint, Loader2, Lock, Repeat, ShieldCheck, X } from 'lucide-react';

function buildExplanation(message, simStage) {
  if (simStage === 'sensor_generated' || simStage === 'transmitting') {
    return 'Sensor packet generated and entering channel. Security Gateway will evaluate after attacker interception stage.';
  }
  if (simStage === 'attacker_interception') {
    return 'Packet at Attacker Interception point. Security Gateway has not verified or decided on this packet yet.';
  }
  if (simStage === 'gateway_verification') {
    return 'Gateway is independently validating device authentication, encryption ciphertext, integrity tag, and packet freshness...';
  }
  if (!message) {
    return 'Click RUN SIMULATION to observe staged sensor transmission, attacker interception, and gateway checks.';
  }
  if (message.overall_decision === 'ACCEPTED') {
    return 'All 4 security checks passed. Data is trusted and forwarded to controller.';
  }

  const reasons = [];
  if (message.auth_status === 'FAIL') {
    reasons.push(`unregistered/fake device '${message.device_id}'`);
  }
  if (message.encryption_status === 'FAIL') {
    reasons.push('missing encryption / plaintext violation');
  }
  if (message.integrity_status === 'FAIL') {
    const orig = message.original_reading_sim;
    const rec = message.recovered_reading;
    if (orig !== null && orig !== undefined && rec !== null && rec !== undefined && Math.abs(orig - rec) > 0.01) {
      reasons.push(`tampered payload (${Math.round(orig)}% → ${Math.round(rec)}%)`);
    } else {
      reasons.push('integrity tag mismatch');
    }
  }
  if (message.replay_status === 'FAIL') {
    reasons.push(`stale/duplicate sequence #${message.sequence_number}`);
  }

  const failedLabels = [];
  if (message.auth_status === 'FAIL') failedLabels.push('Authentication');
  if (message.encryption_status === 'FAIL') failedLabels.push('Encryption');
  if (message.integrity_status === 'FAIL') failedLabels.push('Integrity');
  if (message.replay_status === 'FAIL') failedLabels.push('Replay');

  return failedLabels.length > 0
    ? `Failed ${failedLabels.join(' & ')}: ${reasons.join('; ')}.`
    : message.rejection_reason || 'Security check failed.';
}

function getVisualState(checkKey, simStage, gatewayCheckSubPhase, actualStatus) {
  if (simStage === 'sensor_generated' || simStage === 'transmitting' || simStage === 'attacker_interception') {
    return 'pending';
  }
  if (simStage === 'gateway_verification') {
    if (!actualStatus) return 'checking';
    if (gatewayCheckSubPhase === 0) return checkKey === 'auth' ? 'checking' : 'pending';
    if (gatewayCheckSubPhase === 1) {
      if (checkKey === 'auth') return actualStatus === 'FAIL' ? 'fail' : 'pass';
      return checkKey === 'enc' ? 'checking' : 'pending';
    }
    if (gatewayCheckSubPhase === 2) {
      if (checkKey === 'auth' || checkKey === 'enc') return actualStatus === 'FAIL' ? 'fail' : 'pass';
      return checkKey === 'int' ? 'checking' : 'pending';
    }
    return actualStatus === 'FAIL' ? 'fail' : 'pass';
  }
  if (!actualStatus) return 'pending';
  return actualStatus === 'FAIL' ? 'fail' : 'pass';
}

export function SecurityChecksResult({ message, simStage = 'idle', gatewayCheckSubPhase = 3 }) {
  const waitingPreGateway =
    simStage === 'sensor_generated' ||
    simStage === 'transmitting' ||
    simStage === 'attacker_interception';

  const checkingNow = simStage === 'gateway_verification' && !message;
  const isAccepted = !waitingPreGateway && !checkingNow && message?.overall_decision === 'ACCEPTED';
  const isRejected = !waitingPreGateway && !checkingNow && message?.overall_decision === 'REJECTED';

  const checks = [
    {
      key: 'auth',
      label: 'Authentication',
      icon: Fingerprint,
      actualStatus: waitingPreGateway ? null : message?.auth_status || 'PASS',
    },
    {
      key: 'enc',
      label: 'Encryption',
      icon: Lock,
      actualStatus: waitingPreGateway ? null : message?.encryption_status || 'PASS',
    },
    {
      key: 'int',
      label: 'Integrity',
      icon: ShieldCheck,
      actualStatus: waitingPreGateway ? null : message?.integrity_status || 'PASS',
    },
    {
      key: 'replay',
      label: 'Replay',
      icon: Repeat,
      actualStatus: waitingPreGateway ? null : message?.replay_status || 'PASS',
    },
  ];

  const cardClass = isRejected
    ? 'card-panel checks-card-rejected'
    : 'card-panel checks-card-accepted';

  return (
    <div className={cardClass} style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
      <div>
        <div className="card-header" style={{ marginBottom: '12px' }}>
          <h3 className="card-title">
            <ShieldCheck size={17} color={isRejected ? '#fb7185' : waitingPreGateway ? '#a78bfa' : '#34d399'} />
            Security Checks Result
          </h3>
          {waitingPreGateway ? (
            <span className="badge badge-violet mono">AWAITING ATTACK STAGE</span>
          ) : checkingNow ? (
            <span className="badge badge-violet mono">VERIFYING...</span>
          ) : (
            <span className={`badge ${isRejected ? 'badge-fail' : 'badge-pass'} mono`}>
              {isRejected ? 'READING REJECTED' : isAccepted ? 'READING ACCEPTED' : 'READY'}
            </span>
          )}
        </div>

        <div className="checks-list-4">
          {checks.map((c) => {
            const Icon = c.icon;
            const visualState = getVisualState(c.key, simStage, gatewayCheckSubPhase, c.actualStatus);

            return (
              <div
                key={c.key}
                className={`check-row ${visualState === 'checking' ? 'checking' : ''}`}
              >
                <span className="check-name">
                  <span className="check-icon-circle">
                    <Icon size={14} />
                  </span>
                  {c.label}
                </span>

                {visualState === 'checking' ? (
                  <span className="status-pill checking">
                    Checking
                    <Loader2 size={12} />
                  </span>
                ) : visualState === 'pending' ? (
                  <span className="status-pill pending">Queued</span>
                ) : visualState === 'pass' ? (
                  <span className="status-pill pass">
                    <Check size={12} strokeWidth={3} />
                    PASS
                  </span>
                ) : (
                  <span className="status-pill fail">
                    <X size={12} strokeWidth={3} />
                    FAIL
                  </span>
                )}
              </div>
            );
          })}
        </div>
      </div>

      <div className="checks-footer-note">{buildExplanation(message, simStage)}</div>
    </div>
  );
}
