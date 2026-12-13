import React from 'react';
import { Network } from 'lucide-react';

const PIPELINE_STAGES = [
  { id: 'sensor_generated', num: '01', label: 'Sensor Generated' },
  { id: 'transmitting', num: '02', label: 'Transmitting' },
  { id: 'attacker_interception', num: '03', label: 'Attacker Interception' },
  { id: 'gateway_verification', num: '04', label: 'Security Gateway' },
  { id: 'controller_response', num: '05', label: 'Controller' },
  { id: 'completed', num: '06', label: 'Final Decision' },
];

export function SimulationFlow({
  selectedDeviceId,
  waterLevel,
  simStage = 'idle',
  preset = 'automatic_attack_sequence',
  activeAttackData = null,
  sessionStartData = null,
  latestMessage,
  sessionProbes = [],
  latestInterception,
  controllerStatus,
  pumpStatus,
  systemState,
  activeStepIndex = 0,
  totalSteps = 0,
  currentAttackTitle = '',
}) {
  const configuredLevel = Math.max(0, Math.min(100, Number(waterLevel) || 0));
  const acceptedLevel =
    systemState?.current_water_level !== null && systemState?.current_water_level !== undefined
      ? Math.max(0, Math.min(100, Number(systemState.current_water_level)))
      : configuredLevel;
  const lowT = Number(systemState?.low_threshold ?? 25);
  const highT = Number(systemState?.high_threshold ?? 76);

  // Tank glass cutaway inside conduit-panorama.jpg (1344x375): x=112..302, y=216..330
  const winX = 112;
  const winY = 216;
  const winW = 190;
  const winH = 114;
  const fillH = Math.max(8, Math.round((acceptedLevel / 100) * winH));
  const fillTopY = winY + winH - fillH;
  const pendingLineY = winY + winH - Math.round((configuredLevel / 100) * winH);
  const lowLineY = winY + winH - Math.round((Math.max(0, Math.min(100, lowT)) / 100) * winH);
  const highLineY = winY + winH - Math.round((Math.max(0, Math.min(100, highT)) / 100) * winH);
  const pipeY = 284;

  const isRunning = simStage !== 'idle' && simStage !== 'completed';
  const isSensorPhase = simStage === 'sensor_generated';
  const isTransmitting = simStage === 'transmitting';
  const isIntercepting = simStage === 'attacker_interception';
  const isChecking = simStage === 'gateway_verification';
  const isControllerStep = simStage === 'controller_response';

  const pumpOn = pumpStatus === 'ON';
  const activeProbes = sessionProbes.length > 0 ? sessionProbes : latestInterception?.probes || [];
  const probeCount = activeProbes.length;
  const blockedCount = activeProbes.filter((p) => p.prevented_or_blocked).length;

  const attackerActiveNow =
    isIntercepting && (activeAttackData?.attacker_active ?? preset !== 'normal_transmission');

  const isTamperNow =
    (isIntercepting || isChecking) &&
    activeAttackData?.kind === 'integrity_attack' &&
    activeAttackData?.attempted_value !== null &&
    activeAttackData?.attempted_value !== undefined;

  // Before gateway finishes Stage 4 for the active transmission, NEVER prematurely display ACCEPTED
  const waitingForDecision = isSensorPhase || isTransmitting || (isIntercepting && attackerActiveNow) || isIntercepting;
  const showCheckingGateway = isChecking && !latestMessage;
  const isAccepted = !waitingForDecision && !showCheckingGateway && latestMessage?.overall_decision === 'ACCEPTED';
  const isRejected = !waitingForDecision && !showCheckingGateway && latestMessage?.overall_decision === 'REJECTED';

  const anyGatewayFail =
    !waitingForDecision &&
    (latestMessage?.auth_status === 'FAIL' ||
      latestMessage?.encryption_status === 'FAIL' ||
      latestMessage?.integrity_status === 'FAIL' ||
      latestMessage?.replay_status === 'FAIL');

  const ctrlColor =
    controllerStatus === 'BLOCKED' || controllerStatus === 'SAFE MODE'
      ? '#f59e0b'
      : controllerStatus === 'OFFLINE'
      ? '#94a3b8'
      : isControllerStep
      ? '#a78bfa'
      : '#34d399';

  let decisionMain = 'STANDBY';
  let decisionAccent = '#8b5cf6';
  let decisionTextColor = '#ddd6fe';

  if (isSensorPhase) {
    decisionMain = 'SAMPLING';
    decisionAccent = '#38bdf8';
    decisionTextColor = '#bae6fd';
  } else if (isTransmitting) {
    decisionMain = 'IN TRANSIT';
    decisionAccent = '#38bdf8';
    decisionTextColor = '#bae6fd';
  } else if (isIntercepting) {
    decisionMain = attackerActiveNow ? 'INTERCEPTED' : 'CLEARING';
    decisionAccent = attackerActiveNow ? '#f43f5e' : '#38bdf8';
    decisionTextColor = attackerActiveNow ? '#fecdd3' : '#bae6fd';
  } else if (showCheckingGateway) {
    decisionMain = 'VERIFYING';
    decisionAccent = '#a78bfa';
    decisionTextColor = '#ddd6fe';
  } else if (isRejected) {
    decisionMain = 'REJECTED';
    decisionAccent = '#f43f5e';
    decisionTextColor = '#fecdd3';
  } else if (isAccepted || latestMessage?.overall_decision === 'ACCEPTED') {
    decisionMain = 'ACCEPTED';
    decisionAccent = '#22c55e';
    decisionTextColor = '#d1fae5';
  }

  let attackerSubLabel = '(Tap Standby)';
  if (isIntercepting) {
    if (!attackerActiveNow) {
      attackerSubLabel = '(Channel Clear)';
    } else if (activeAttackData?.kind === 'authentication_attack') {
      attackerSubLabel = '(ROGUE-01 Forging)';
    } else if (activeAttackData?.kind === 'encryption_attack') {
      attackerSubLabel = '(Sniffing Cipher)';
    } else if (activeAttackData?.kind === 'integrity_attack') {
      attackerSubLabel = `(${Number(activeAttackData.original_reading).toFixed(0)}% -> ${Number(activeAttackData.attempted_value).toFixed(0)}%)`;
    } else if (activeAttackData?.kind === 'replay_attack') {
      attackerSubLabel = '(Replaying Frame)';
    } else {
      attackerSubLabel = '(Attacking Wire)';
    }
  } else if (preset === 'normal_transmission' && !isRunning) {
    attackerSubLabel = '(No Interference)';
  } else if (probeCount > 0) {
    attackerSubLabel = `(${blockedCount}/${probeCount} Blocked)`;
  }

  const stageRank = PIPELINE_STAGES.findIndex((s) => s.id === simStage);

  return (
    <section className="card-panel conduit-hero-card" aria-label="Municipal Water SCADA and Security Conduit">
      <div className="conduit-hero-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <h3 className="card-title" style={{ fontSize: '0.96rem', margin: 0 }}>
            <Network size={16} color="#a78bfa" />
            Municipal Water SCADA &amp; Security Conduit
          </h3>
          <span
            className="badge badge-violet"
            style={{ fontSize: '0.7rem', borderRadius: '999px' }}
          >
            {isRunning && currentAttackTitle
              ? `Step ${activeStepIndex + 1}/${Math.max(1, totalSteps)}: ${currentAttackTitle}`
              : 'Real-Time Staged Security Pipeline'}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <span className="badge badge-neutral mono" style={{ fontSize: '0.72rem' }}>
            Sensor: {selectedDeviceId}
          </span>
          {sessionStartData?.message_id && (
            <span className="badge badge-neutral mono" style={{ fontSize: '0.7rem' }}>
              {sessionStartData.message_id}
            </span>
          )}
          {probeCount > 0 && (
            <span className="badge badge-danger mono" style={{ fontSize: '0.72rem' }}>
              {blockedCount}/{probeCount} Blocked
            </span>
          )}
        </div>
      </div>

      {/* Panoramic 3D SCADA Infrastructure + Pixel-Aligned Dynamic Telemetry */}
      <div className="conduit-panorama-wrap">
        <svg
          viewBox="0 16 1344 334"
          width="100%"
          className="conduit-panorama-svg"
          role="img"
          aria-label={`Live reservoir tank at ${acceptedLevel.toFixed(1)}%, stage ${simStage}, PLC controller ${controllerStatus}, and decision ${decisionMain}`}
        >
          <defs>
            <clipPath id="glassTankClip">
              <rect x={winX} y={winY} width={winW} height={winH} rx="12" />
            </clipPath>
            <linearGradient id="liveWaterBody" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.82" />
              <stop offset="45%" stopColor="#0284c7" stopOpacity="0.88" />
              <stop offset="100%" stopColor="#0369a1" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="glassCardFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#161436" stopOpacity="0.92" />
              <stop offset="100%" stopColor="#0a0b1e" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="crimsonCardFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#3b0c1f" stopOpacity="0.94" />
              <stop offset="100%" stopColor="#1c0610" stopOpacity="0.96" />
            </linearGradient>
            <linearGradient id="pipeEnergyBeam" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#8b5cf6" stopOpacity="0.62" />
              <stop offset="28%" stopColor="#38bdf8" stopOpacity="0.92" />
              <stop
                offset="50%"
                stopColor={attackerActiveNow ? '#f43f5e' : preset === 'normal_transmission' ? '#38bdf8' : '#e11d48'}
                stopOpacity={attackerActiveNow || isRejected ? '0.98' : '0.68'}
              />
              <stop offset="72%" stopColor="#8b5cf6" stopOpacity="0.9" />
              <stop offset="100%" stopColor={decisionAccent} stopOpacity="0.96" />
            </linearGradient>
            <linearGradient id="decisionGreenGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#064e3b" stopOpacity="0.92" />
              <stop offset="100%" stopColor="#022c22" stopOpacity="0.96" />
            </linearGradient>
            <linearGradient id="decisionRedGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#7f1d1d" stopOpacity="0.92" />
              <stop offset="100%" stopColor="#450a0a" stopOpacity="0.96" />
            </linearGradient>
            <linearGradient id="decisionPurpleGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#31105f" stopOpacity="0.94" />
              <stop offset="100%" stopColor="#170a36" stopOpacity="0.96" />
            </linearGradient>
            <radialGradient id="attackerAura" cx="50%" cy="55%" r="50%">
              <stop offset="0%" stopColor="#e11d48" stopOpacity={attackerActiveNow ? '0.68' : '0.35'} />
              <stop offset="65%" stopColor="#be123c" stopOpacity="0.12" />
              <stop offset="100%" stopColor="#be123c" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="gatewayShieldGlow" cx="50%" cy="50%" r="55%">
              <stop offset="0%" stopColor="#8b5cf6" stopOpacity={isChecking ? '0.72' : anyGatewayFail ? '0.2' : '0.45'} />
              <stop offset="100%" stopColor="#3b82f6" stopOpacity="0" />
            </radialGradient>
            <filter id="cyanSoftGlow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="3.2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <filter id="redSoftGlow" x="-35%" y="-35%" width="170%" height="170%">
              <feGaussianBlur stdDeviation="4" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <filter id="decisionSoftGlow" x="-25%" y="-35%" width="150%" height="170%">
              <feGaussianBlur stdDeviation="5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <image
            href="/assets/conduit-panorama.jpg"
            x="0"
            y="0"
            width="1344"
            height="375"
            preserveAspectRatio="xMidYMid slice"
          />

          <rect x="0" y="16" width="1344" height="334" fill="rgba(5, 7, 22, 0.16)" pointerEvents="none" />

          {/* 1. WATER TANK GLASS CUTAWAY & LIVE WATER LEVEL */}
          <g clipPath="url(#glassTankClip)">
            <rect x={winX} y={winY} width={winW} height={winH} fill="rgba(4, 16, 38, 0.74)" />
            <rect
              x={winX}
              y={fillTopY}
              width={winW}
              height={fillH}
              fill="url(#liveWaterBody)"
              style={{ transition: 'y 480ms ease, height 480ms ease' }}
            />
            <line
              x1={winX}
              y1={fillTopY}
              x2={winX + winW}
              y2={fillTopY}
              stroke="#bae6fd"
              strokeWidth="2.4"
              filter="url(#cyanSoftGlow)"
              style={{ transition: 'all 480ms ease' }}
            />
            <line
              x1="207"
              y1={winY}
              x2="207"
              y2={Math.min(winY + winH - 10, fillTopY + 14)}
              stroke="#7dd3fc"
              strokeWidth="1.6"
              strokeOpacity="0.78"
            />
            <circle cx="207" cy={fillTopY} r="3.4" fill="#e0f2fe" filter="url(#cyanSoftGlow)" />

            <line
              x1={winX + 6}
              y1={highLineY}
              x2={winX + winW - 6}
              y2={highLineY}
              stroke="#fbbf24"
              strokeWidth="1"
              strokeDasharray="4 4"
              strokeOpacity="0.46"
            />
            <line
              x1={winX + 6}
              y1={lowLineY}
              x2={winX + winW - 6}
              y2={lowLineY}
              stroke="#fb7185"
              strokeWidth="1"
              strokeDasharray="4 4"
              strokeOpacity="0.46"
            />

            {Math.abs(configuredLevel - acceptedLevel) >= 1 && (
              <line
                x1={winX + 4}
                y1={pendingLineY}
                x2={winX + winW - 4}
                y2={pendingLineY}
                stroke="#c4b5fd"
                strokeWidth="1.4"
                strokeDasharray="3 3"
                strokeOpacity="0.88"
              />
            )}

            <rect
              x={winX + 1}
              y={winY + 1}
              width={winW - 2}
              height={winH - 2}
              rx="11"
              fill="none"
              stroke={isSensorPhase ? '#a78bfa' : 'rgba(147, 197, 253, 0.34)'}
              strokeWidth={isSensorPhase ? '2.2' : '1.4'}
            />
          </g>

          {/* Centered Water Percentage Pill */}
          <g>
            <rect
              x="162"
              y="256"
              width="90"
              height="32"
              rx="8"
              fill="rgba(7, 15, 36, 0.88)"
              stroke={isSensorPhase ? '#a78bfa' : 'rgba(125, 211, 252, 0.52)'}
              strokeWidth="1.4"
            />
            <text
              x="207"
              y="277"
              textAnchor="middle"
              fill="#f8fafc"
              fontSize="15.5"
              fontFamily="monospace"
              fontWeight="800"
            >
              {acceptedLevel.toFixed(1)}%
            </text>
          </g>

          {/* Tank Sensor Probe Stem + Top Pill */}
          <g>
            <line
              x1="207"
              y1="67"
              x2="207"
              y2="216"
              stroke={isSensorPhase ? '#a78bfa' : '#38bdf8'}
              strokeWidth="1.8"
              strokeOpacity="0.88"
              filter="url(#cyanSoftGlow)"
            />
            <circle cx="207" cy="172" r="3.8" fill="#bae6fd" filter="url(#cyanSoftGlow)" />
            <rect
              x="126"
              y="26"
              width="162"
              height="41"
              rx="9"
              fill="url(#glassCardFill)"
              stroke={isSensorPhase ? '#a78bfa' : 'rgba(139, 92, 246, 0.45)'}
              strokeWidth={isSensorPhase ? '2' : '1.1'}
            />
            <circle cx="143" cy="42" r="4.8" fill={isSensorPhase ? '#a78bfa' : '#38bdf8'} filter="url(#cyanSoftGlow)" />
            <text x="214" y="42" textAnchor="middle" fill="#e2e8f0" fontSize="11.5" fontWeight="700">
              Tank Sensor
            </text>
            <text x="207" y="58" textAnchor="middle" fill="#7dd3fc" fontSize="10.2" fontFamily="monospace" fontWeight="600">
              ({selectedDeviceId})
            </text>
          </g>

          {/* 2. CONTINUOUS GLOWING PIPE CORE & >> CHEVRONS */}
          <g>
            <line
              x1="342"
              y1={pipeY}
              x2="1146"
              y2={pipeY}
              stroke="url(#pipeEnergyBeam)"
              strokeWidth="12"
              strokeOpacity="0.34"
              filter="url(#cyanSoftGlow)"
            />
            <line
              x1="342"
              y1={pipeY}
              x2="1146"
              y2={pipeY}
              stroke="url(#pipeEnergyBeam)"
              strokeWidth="4.2"
              strokeOpacity="0.92"
            />
            <line
              x1="344"
              y1={pipeY}
              x2="1144"
              y2={pipeY}
              fill="none"
              stroke="#e0f2fe"
              strokeWidth="2.4"
              strokeDasharray="10 18"
              strokeOpacity={isRunning ? '0.98' : '0.68'}
              className="scada-pipe-flowing"
            />

            {[398, 466, 646, 892, 1118].map((cx) => (
              <g key={cx} filter="url(#cyanSoftGlow)">
                <path
                  d={`M${cx - 8} ${pipeY - 6} L${cx - 2} ${pipeY} L${cx - 8} ${pipeY + 6}`}
                  fill="none"
                  stroke="#e0f2fe"
                  strokeWidth="2.4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <path
                  d={`M${cx - 1} ${pipeY - 6} L${cx + 5} ${pipeY} L${cx - 1} ${pipeY + 6}`}
                  fill="none"
                  stroke="#7dd3fc"
                  strokeWidth="2.4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </g>
            ))}

            {/* Animated Traveling Packet Indicator during active stages */}
            {isTransmitting && (
              <g filter="url(#cyanSoftGlow)">
                <circle cx="435" cy={pipeY} r="9" fill="#8b5cf6" stroke="#e0f2fe" strokeWidth="2">
                  <animate attributeName="cx" values="352;530" dur="0.85s" repeatCount="indefinite" />
                </circle>
              </g>
            )}
            {isChecking && (
              <g filter="url(#cyanSoftGlow)">
                <circle cx="705" cy={pipeY} r="8" fill="#38bdf8" stroke="#ffffff" strokeWidth="2">
                  <animate attributeName="cx" values="595;755" dur="0.8s" repeatCount="indefinite" />
                </circle>
              </g>
            )}
            {isControllerStep && (
              <g filter="url(#cyanSoftGlow)">
                <circle cx="940" cy={pipeY} r="8" fill="#10b981" stroke="#ffffff" strokeWidth="2">
                  <animate attributeName="cx" values="845;1015" dur="0.6s" repeatCount="indefinite" />
                </circle>
              </g>
            )}
          </g>

          {/* 3. TRANSMISSION (CHANNEL) NODE */}
          <g>
            <line
              x1="403"
              y1="104"
              x2="403"
              y2={pipeY - 12}
              stroke={isTransmitting ? '#a78bfa' : '#38bdf8'}
              strokeWidth="1.6"
              strokeOpacity="0.82"
              strokeDasharray={isTransmitting ? 'none' : '4 3'}
            />
            <circle cx="403" cy={pipeY - 14} r="4" fill="#7dd3fc" filter="url(#cyanSoftGlow)" />
            <rect
              x="342"
              y="58"
              width="122"
              height="46"
              rx="8"
              fill="url(#glassCardFill)"
              stroke={isTransmitting ? '#a78bfa' : 'rgba(139, 92, 246, 0.45)'}
              strokeWidth={isTransmitting ? '2.2' : '1.2'}
            />
            <circle cx="357" cy="83" r="3.6" fill={isTransmitting ? '#a78bfa' : '#38bdf8'} filter="url(#cyanSoftGlow)" />
            <text x="407" y="76" textAnchor="middle" fill="#f1f5f9" fontSize="11.5" fontWeight="700">
              Transmission
            </text>
            <text x="407" y="93" textAnchor="middle" fill="#a5b4fc" fontSize="10.2" fontWeight="500">
              {isTransmitting ? 'Sending Frame' : '(Channel)'}
            </text>
          </g>

          {/* 4. ATTACKER TAP — CRIMSON HOODED SILHOUETTE + INTERCEPTION OVERLAY */}
          <g opacity={preset === 'normal_transmission' && !isRunning ? 0.55 : 1}>
            <circle cx="565" cy="236" r="78" fill="url(#attackerAura)" />

            <rect
              x="485"
              y="44"
              width="160"
              height="50"
              rx="8"
              fill="url(#crimsonCardFill)"
              stroke={attackerActiveNow ? '#fb7185' : preset === 'normal_transmission' ? '#475569' : 'rgba(244, 63, 94, 0.72)'}
              strokeWidth={attackerActiveNow ? '2.5' : '1.4'}
              filter={attackerActiveNow ? 'url(#redSoftGlow)' : undefined}
            />
            <text x="565" y="64" textAnchor="middle" fill="#ffe4e6" fontSize="12" fontWeight="700">
              Attacker Tap
            </text>
            <text x="565" y="82" textAnchor="middle" fill={attackerActiveNow ? '#fecdd3' : '#fda4af'} fontSize="10.2" fontFamily="monospace" fontWeight="700">
              {attackerSubLabel}
            </text>

            {/* Live Integrity Modification Comparison Pill above Attacker Figure */}
            {isTamperNow && (
              <g filter="url(#redSoftGlow)">
                <rect x="492" y="102" width="146" height="26" rx="6" fill="#4c0519" stroke="#fb7185" strokeWidth="1.4" />
                <text x="565" y="119" textAnchor="middle" fill="#fef2f2" fontSize="10.8" fontFamily="monospace" fontWeight="800">
                  TAMPER: {Number(activeAttackData.original_reading).toFixed(0)}% → {Number(activeAttackData.attempted_value).toFixed(0)}%
                </text>
              </g>
            )}

            {/* Hooded Attacker + Glowing Laptop */}
            <path
              d="M524 252 C524 222 538 210 565 210 C592 210 606 222 606 252 Z"
              fill="#450a1b"
              stroke={attackerActiveNow ? '#fb7185' : '#e11d48'}
              strokeWidth={attackerActiveNow ? '2' : '1.4'}
            />
            <path
              d="M545 202 C545 170 554 158 565 158 C576 158 585 170 585 202 C585 212 576 218 565 218 C554 218 545 212 545 202 Z"
              fill="#2a0612"
              stroke="#f43f5e"
              strokeWidth="1.5"
            />
            <ellipse cx="565" cy="191" rx="11" ry="13" fill="#090307" />
            <path d="M558 190 H562 M568 190 H572" stroke="#fb7185" strokeWidth="1.4" strokeLinecap="round" />

            <rect x="543" y="222" width="44" height="27" rx="3" fill="#1c0811" stroke="#fb7185" strokeWidth="1.4" />
            <rect x="546" y="225" width="38" height="21" rx="1.5" fill="rgba(244, 63, 94, 0.2)" />
            <circle cx="565" cy="235" r="3" fill="#fda4af" opacity="0.88" />
            <path d="M537 250 L593 250 L597 254 L533 254 Z" fill="#881337" stroke="#fb7185" strokeWidth="0.9" />

            {/* Concentric Crimson Reticle on Pipe */}
            <circle
              cx="565"
              cy={pipeY}
              r={attackerActiveNow ? '38' : '34'}
              fill="none"
              stroke="#f43f5e"
              strokeWidth="1.3"
              strokeOpacity={attackerActiveNow ? '0.85' : '0.42'}
              strokeDasharray="4 4"
            />
            <circle
              cx="565"
              cy={pipeY}
              r="24"
              fill="rgba(190, 18, 60, 0.26)"
              stroke="#fb7185"
              strokeWidth="1.5"
              strokeOpacity="0.82"
            />
            <circle
              cx="565"
              cy={pipeY}
              r="14.5"
              fill={preset === 'normal_transmission' && !attackerActiveNow ? '#334155' : '#be123c'}
              stroke={preset === 'normal_transmission' && !attackerActiveNow ? '#64748b' : '#fda4af'}
              strokeWidth="2"
              filter={attackerActiveNow ? 'url(#redSoftGlow)' : undefined}
            />
            <path
              d={`M559 ${pipeY - 6} L571 ${pipeY + 6} M571 ${pipeY - 6} L559 ${pipeY + 6}`}
              stroke="#ffffff"
              strokeWidth="2.6"
              strokeLinecap="round"
            />
          </g>

          {/* 5. SECURITY GATEWAY */}
          <g>
            <line x1="773" y1="88" x2="773" y2="108" stroke="#a78bfa" strokeWidth="1.5" strokeOpacity="0.72" />
            <rect
              x="712"
              y="44"
              width="122"
              height="44"
              rx="8"
              fill="url(#glassCardFill)"
              stroke={isChecking ? '#a78bfa' : anyGatewayFail ? '#f43f5e' : 'rgba(139, 92, 246, 0.5)'}
              strokeWidth={isChecking ? '2.2' : '1.3'}
            />
            <text x="773" y="63" textAnchor="middle" fill="#f8fafc" fontSize="12" fontWeight="700">
              Security
            </text>
            <text x="773" y="79" textAnchor="middle" fill="#cbd5e1" fontSize="11.5" fontWeight="700">
              Gateway
            </text>

            <circle cx="773" cy="151" r="34" fill="url(#gatewayShieldGlow)" />

            <g transform="translate(773, 150)" filter="url(#cyanSoftGlow)">
              <path
                d="M0 -22 L18.5 -14 V1.5 C18.5 13 10.5 20.5 0 24.5 C-10.5 20.5 -18.5 13 -18.5 1.5 V-14 Z"
                fill={anyGatewayFail ? 'rgba(225, 29, 72, 0.25)' : isChecking ? 'rgba(139, 92, 246, 0.42)' : 'rgba(99, 102, 241, 0.34)'}
                stroke={anyGatewayFail ? '#fb7185' : isChecking ? '#c4b5fd' : '#818cf8'}
                strokeWidth="2.3"
              />
              <path
                d="M0 -16.5 L13 -10 V1 C13 9.5 7.5 15 0 18.5 C-7.5 15 -13 9.5 -13 1 V-10 Z"
                fill="none"
                stroke={anyGatewayFail ? '#fda4af' : '#c4b5fd'}
                strokeWidth="1"
                strokeOpacity="0.7"
              />
              <rect x="-6" y="-2" width="12" height="9.5" rx="2" fill={anyGatewayFail ? '#fecdd3' : '#ede9fe'} />
              <path d="M-3.8 -2 V-5.8 A3.8 3.8 0 0 1 3.8 -5.8 V-2" fill="none" stroke={anyGatewayFail ? '#fecdd3' : '#ede9fe'} strokeWidth="1.9" />
              <circle cx="0" cy="2.6" r="1.3" fill="#0f172a" />
            </g>

            {/* Micro A·E·I·R LED Strip */}
            <rect x="728" y="179" width="90" height="14" rx="4" fill="rgba(5, 11, 26, 0.9)" stroke="rgba(139, 92, 246, 0.28)" strokeWidth="0.9" />
            <g fontSize="7.4" fontFamily="monospace" fontWeight="700">
              <circle
                cx="737"
                cy="186"
                r="2.6"
                fill={waitingForDecision || showCheckingGateway ? '#8b5cf6' : latestMessage?.auth_status === 'FAIL' ? '#f43f5e' : '#10b981'}
              />
              <text x="742" y="188.5" fill="#cbd5e1">A</text>

              <circle
                cx="757"
                cy="186"
                r="2.6"
                fill={waitingForDecision || showCheckingGateway ? '#8b5cf6' : latestMessage?.encryption_status === 'FAIL' ? '#f43f5e' : '#10b981'}
              />
              <text x="762" y="188.5" fill="#cbd5e1">E</text>

              <circle
                cx="777"
                cy="186"
                r="2.6"
                fill={waitingForDecision || showCheckingGateway ? '#8b5cf6' : latestMessage?.integrity_status === 'FAIL' ? '#f43f5e' : '#10b981'}
              />
              <text x="782" y="188.5" fill="#cbd5e1">I</text>

              <circle
                cx="797"
                cy="186"
                r="2.6"
                fill={waitingForDecision || showCheckingGateway ? '#8b5cf6' : latestMessage?.replay_status === 'FAIL' ? '#f43f5e' : '#10b981'}
              />
              <text x="802" y="188.5" fill="#cbd5e1">R</text>
            </g>
          </g>

          {/* 6. PLC CONTROLLER CABINET */}
          <g>
            <line x1="1018" y1="82" x2="1018" y2="98" stroke="#a78bfa" strokeWidth="1.5" strokeOpacity="0.72" />
            <rect
              x="954"
              y="46"
              width="128"
              height="36"
              rx="8"
              fill="url(#glassCardFill)"
              stroke={isControllerStep ? '#a78bfa' : 'rgba(139, 92, 246, 0.5)'}
              strokeWidth={isControllerStep ? '2.2' : '1.3'}
            />
            <text x="1018" y="69" textAnchor="middle" fill="#f8fafc" fontSize="12" fontWeight="700">
              PLC Controller
            </text>

            <rect
              x="974"
              y="119"
              width="70"
              height="43"
              rx="4"
              fill="rgba(5, 16, 40, 0.9)"
              stroke={ctrlColor}
              strokeWidth="1.1"
              strokeOpacity="0.75"
            />
            <text x="1009" y="134" textAnchor="middle" fill={ctrlColor} fontSize="9" fontFamily="monospace" fontWeight="800">
              {isControllerStep ? 'EVALUATE' : controllerStatus || 'READY'}
            </text>
            <text x="1009" y="147" textAnchor="middle" fill={pumpOn ? '#34d399' : '#94a3b8'} fontSize="8.2" fontFamily="monospace" fontWeight="700">
              PUMP: {pumpStatus || 'OFF'}
            </text>
            <path d="M979 156 H992 L997 152 L1002 157 L1009 154 H1039" fill="none" stroke="#38bdf8" strokeWidth="1.1" strokeOpacity="0.68" />

            <circle cx="1062" cy="138" r="7.5" fill="#061024" stroke={pumpOn ? '#10b981' : '#475569'} strokeWidth="1.2" />
            <g className={pumpOn ? 'scada-impeller-spin' : ''} style={{ transformOrigin: '1062px 138px' }}>
              <line x1="1062" y1="132" x2="1062" y2="144" stroke={pumpOn ? '#34d399' : '#64748b'} strokeWidth="1.4" />
              <line x1="1056" y1="138" x2="1068" y2="138" stroke={pumpOn ? '#34d399' : '#64748b'} strokeWidth="1.4" />
            </g>
          </g>

          {/* 7. DECISION TERMINAL CAPSULE */}
          <g filter="url(#decisionSoftGlow)">
            <rect
              x="1146"
              y={pipeY - 31}
              width="180"
              height="62"
              rx="31"
              fill={
                waitingForDecision || showCheckingGateway || decisionMain === 'STANDBY'
                  ? 'url(#decisionPurpleGrad)'
                  : isRejected
                  ? 'url(#decisionRedGrad)'
                  : 'url(#decisionGreenGrad)'
              }
              stroke={decisionAccent}
              strokeWidth="2.2"
            />
            <circle
              cx="1177"
              cy={pipeY}
              r="22"
              fill={
                waitingForDecision || showCheckingGateway || decisionMain === 'STANDBY'
                  ? '#4c1d95'
                  : isRejected
                  ? '#991b1b'
                  : '#065f46'
              }
              stroke={decisionAccent}
              strokeWidth="2.4"
            />
            {waitingForDecision || showCheckingGateway || decisionMain === 'STANDBY' ? (
              <text x="1177" y={pipeY + 6} textAnchor="middle" fill="#ede9fe" fontSize="16" fontWeight="800">
                ...
              </text>
            ) : isRejected ? (
              <path
                d={`M1169 ${pipeY - 8} L1185 ${pipeY + 8} M1185 ${pipeY - 8} L1169 ${pipeY + 8}`}
                stroke="#ffffff"
                strokeWidth="3.2"
                strokeLinecap="round"
              />
            ) : (
              <path
                d={`M1168 ${pipeY + 1} L1174.5 ${pipeY + 7.5} L1187 ${pipeY - 6.5}`}
                fill="none"
                stroke="#6ee7b7"
                strokeWidth="3.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}

            <text x="1210" y={pipeY - 8} fill={decisionTextColor} fontSize="12.2" fontWeight="600">
              Decision:
            </text>
            <text
              x="1210"
              y={pipeY + 14}
              fill={
                waitingForDecision || showCheckingGateway || decisionMain === 'STANDBY'
                  ? '#c4b5fd'
                  : isRejected
                  ? '#fda4af'
                  : '#6ee7b7'
              }
              fontSize="14.5"
              fontFamily="monospace"
              fontWeight="800"
            >
              {decisionMain}
            </text>
          </g>
        </svg>
      </div>

      {/* 6-Stage Real-Time Progression Indicator */}
      <div className="pipeline-stage-strip" aria-label="Simulation Stage Progress">
        {PIPELINE_STAGES.map((st, idx) => {
          const isCurrent = simStage === st.id;
          const isDone =
            simStage === 'completed' || (stageRank > idx && simStage !== 'idle');
          let toneCls = '';
          if (isCurrent) {
            toneCls = st.id === 'attacker_interception' && attackerActiveNow ? 'stage-attack' : 'stage-active';
          } else if (isDone) {
            toneCls = 'stage-done';
          }

          return (
            <div key={st.id} className={`pipeline-stage-pill ${toneCls}`}>
              <span className="stage-num mono">{st.num}</span>
              <span>{st.label}</span>
            </div>
          );
        })}
      </div>
    </section>
  );
}
