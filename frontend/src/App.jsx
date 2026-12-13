import React, { useCallback, useEffect, useRef, useState } from 'react';
import { CheckCircle2, ChevronRight, Layers, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { api } from './api/client';
import { AboutView } from './components/AboutView';
import { ActivityLogCard } from './components/ActivityLogCard';
import { AttackerInterceptionPanel } from './components/AttackerInterceptionPanel';
import { ConfigureSimulation } from './components/ConfigureSimulation';
import { DashboardView } from './components/DashboardView';
import { DeviceRegistryModal } from './components/DeviceRegistryModal';
import { EventInspectionPanel } from './components/EventInspectionPanel';
import { Header } from './components/Header';
import { HomeLandingView } from './components/HomeLandingView';
import { LiveDashboardChart } from './components/LiveDashboardChart';
import { MessageInspector } from './components/MessageInspector';
import { SecurityChecksResult } from './components/SecurityChecksResult';
import { SettingsModal } from './components/SettingsModal';
import { Sidebar } from './components/Sidebar';
import { SimulationFlow } from './components/SimulationFlow';
import { SummaryCards } from './components/SummaryCards';
import { AdminControlCentre } from './components/admin/AdminControlCentre';

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const STAGE_PROGRESS_COPY = {
  idle: '',
  sensor_generated: 'Stage 1/6 · Generating sensor reading',
  transmitting: 'Stage 2/6 · Transmitting wire frame',
  attacker_interception: 'Stage 3/6 · Attacker interception stage',
  gateway_verification: 'Stage 4/6 · Gateway verification',
  controller_response: 'Stage 5/6 · Controller evaluation',
  completed: 'Stage 6/6 · Simulation complete',
};

function getInitialTab() {
  try {
    const path = window.location.pathname.toLowerCase();
    const hash = window.location.hash.toLowerCase();
    if (path.startsWith('/admin') || hash.startsWith('#/admin')) {
      return 'admin';
    }
  } catch {
    // ignore
  }
  return 'home';
}

export function App() {
  const [activeTab, setActiveTabState] = useState(getInitialTab);
  const [dashboard, setDashboard] = useState(null);

  const setActiveTab = useCallback((nextTab) => {
    setActiveTabState(nextTab);
    try {
      const targetUrl = nextTab === 'admin' ? '/admin' : '/';
      if (window.location.pathname !== targetUrl) {
        window.history.replaceState(null, '', targetUrl);
      }
    } catch {
      // ignore history errors
    }
  }, []);
  const [backendOffline, setBackendOffline] = useState(false);

  // Single Simulation Configuration State (Automatic Attack Sequence is DEFAULT PRESET)
  const [selectedDeviceId, setSelectedDeviceId] = useState('TANK-SENSOR-01');
  const [waterLevel, setWaterLevel] = useState('38');
  const [preset, setPreset] = useState('automatic_attack_sequence');
  const [customAttackType, setCustomAttackType] = useState('integrity_attack');

  // Active Staged Simulation State Machine
  const [simStage, setSimStage] = useState('idle');
  const [gatewayCheckSubPhase, setGatewayCheckSubPhase] = useState(3);
  const [sessionStartData, setSessionStartData] = useState(null);
  const [activeStepIndex, setActiveStepIndex] = useState(0);
  const [totalSteps, setTotalSteps] = useState(0);
  const [currentAttackKind, setCurrentAttackKind] = useState(null);
  const [currentAttackTitle, setCurrentAttackTitle] = useState('');
  const [activeAttackData, setActiveAttackData] = useState(null);
  const [sessionProbes, setSessionProbes] = useState([]);
  const [sessionEvents, setSessionEvents] = useState([]);
  const [sessionSummary, setSessionSummary] = useState(null);

  const [simMessage, setSimMessage] = useState(null);
  const [dashboardSelectedMessage, setDashboardSelectedMessage] = useState(null);
  const [pendingMessage, setPendingMessage] = useState(null);
  const [pendingInterception, setPendingInterception] = useState(null);
  const [inspectedModalMessage, setInspectedModalMessage] = useState(null);
  const [connectionCycle, setConnectionCycle] = useState(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [registerOpen, setRegisterOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const runTokenRef = useRef(0);

  const scrollToSection = (id) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const loadDashboard = useCallback(async (preferredLogId = null) => {
    try {
      const data = await api.getDashboard();
      setDashboard(data);
      setBackendOffline(false);
      setError('');

      if (data.devices.length > 0 && !data.devices.some((d) => d.device_id === selectedDeviceId)) {
        setSelectedDeviceId(data.devices[0].device_id);
      }

      if (preferredLogId) {
        const match = data.recent_messages.find((m) => m.id === preferredLogId);
        if (match) {
          setSimMessage(match);
          setDashboardSelectedMessage((prev) => prev || match);
          return;
        }
      }

      setSimMessage((prev) => {
        if (prev) {
          const updated = data.recent_messages.find((m) => m.id === prev.id);
          if (updated) return updated;
        }
        return data.recent_messages[0] || null;
      });
      setDashboardSelectedMessage((prev) => {
        if (prev) {
          const updated = data.recent_messages.find((m) => m.id === prev.id);
          if (updated) return updated;
        }
        return data.recent_messages[0] || null;
      });
    } catch (err) {
      setBackendOffline(true);
      setError(err.message || 'HYDATA backend API unavailable (OFFLINE).');
    }
  }, [selectedDeviceId]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    if (activeTab !== 'simulation') {
      window.scrollTo({ top: 0, behavior: 'auto' });
    }
  }, [activeTab]);

  useEffect(() => {
    const id = setInterval(() => {
      if (!busy) {
        loadDashboard();
      }
    }, 5000);
    return () => clearInterval(id);
  }, [busy, loadDashboard]);

  useEffect(() => {
    return () => {
      runTokenRef.current += 1;
    };
  }, []);

  const handleInspectByLogId = async (msgObj, explicitLogId = null) => {
    const logId = explicitLogId || msgObj?.id;
    if (!logId) {
      if (msgObj) setInspectedModalMessage(msgObj);
      return;
    }
    try {
      const resp = await api.getMessageById(logId);
      if (resp?.message) {
        setDashboardSelectedMessage(resp.message);
        setInspectedModalMessage(resp.message);
      }
    } catch (err) {
      setError(err.message);
    }
  };

  // Unified Staged Simulation Execution: Sensor -> Transmission -> Attacker -> Gateway -> Controller -> Decision
  const handleRunSimulation = async () => {
    if (busy) return;
    const token = ++runTokenRef.current;
    const isAlive = () => runTokenRef.current === token;

    setBusy(true);
    setError('');
    setConnectionCycle(null);
    setPendingMessage(null);
    setPendingInterception(null);
    setSessionStartData(null);
    setSessionProbes([]);
    setSessionEvents([]);
    setSessionSummary(null);
    setActiveAttackData(null);
    setCurrentAttackKind(null);
    setCurrentAttackTitle('');

    const readingNum = waterLevel === '' ? 38 : Math.max(0, Math.min(100, Number(waterLevel)));

    try {
      // Stage 1: Sensor Generated (~520ms) — packet prepared on backend WITHOUT calling gateway
      setSimStage('sensor_generated');
      const [started] = await Promise.all([
        api.startSimulationSession({
          device_id: selectedDeviceId,
          water_level: readingNum,
          preset,
          custom_attack_type: preset === 'custom_attack' ? customAttackType : undefined,
        }),
        wait(520),
      ]);
      if (!isAlive()) return;

      setSessionStartData(started);
      setTotalSteps(started.steps.length);

      // Stage 2: Transmitting (~850ms) — wire frame animates toward attacker interception
      setSimStage('transmitting');
      await wait(850);
      if (!isAlive()) return;

      let lastPreferredLogId = null;

      for (let i = 0; i < started.steps.length; i += 1) {
        if (!isAlive()) return;
        const stepDesc = started.steps[i];
        setActiveStepIndex(i);
        setCurrentAttackKind(stepDesc.kind);
        setCurrentAttackTitle(stepDesc.title);

        const isAttackStep =
          stepDesc.kind === 'authentication_attack' ||
          stepDesc.kind === 'encryption_attack' ||
          stepDesc.kind === 'integrity_attack' ||
          stepDesc.kind === 'replay_attack';

        if (isAttackStep) {
          // Stage 3: Attacker Interception (~1300ms) BEFORE gateway verification runs
          setPendingMessage(null);
          const [prepResp] = await Promise.all([
            api.executeSimulationStep(started.session_id, {
              step_index: stepDesc.index,
              phase: 'prepare_attack',
            }),
            wait(180),
          ]);
          if (!isAlive()) return;

          setActiveAttackData(prepResp);
          setSimStage('attacker_interception');
          await wait(1250);
          if (!isAlive()) return;
        } else if (started.preset === 'normal_transmission') {
          // Show clear pass-through past passive attacker tap in Normal mode
          setActiveAttackData({
            kind: 'legitimate',
            attacker_active: false,
            original_reading: readingNum,
          });
          setSimStage('attacker_interception');
          await wait(550);
          if (!isAlive()) return;
        }

        // Stage 4: Security Gateway Verification (~850ms sequential checks)
        setSimStage('gateway_verification');
        setGatewayCheckSubPhase(0);
        const verResp = await api.executeSimulationStep(started.session_id, {
          step_index: stepDesc.index,
          phase: 'verify_gateway',
        });
        if (!isAlive()) return;

        if (verResp.log_id) {
          lastPreferredLogId = verResp.log_id;
          const logDetail = await api.getMessageById(verResp.log_id);
          if (!isAlive()) return;
          if (logDetail?.message) {
            setPendingMessage(logDetail.message);
            setSimMessage(logDetail.message);
          }
        } else if (verResp.probe_result) {
          setPendingMessage({
            id: null,
            device_id: started.device_id,
            original_reading_sim: verResp.original_reading,
            recovered_reading: null,
            auth_status: 'PASS',
            encryption_status: verResp.probe_result.plaintext_accessible ? 'FAIL' : 'PASS',
            integrity_status: 'PASS',
            replay_status: 'PASS',
            overall_decision: verResp.probe_result.prevented_or_blocked ? 'ACCEPTED' : 'REJECTED',
            rejection_reason: verResp.probe_result.detail,
          });
        }

        await wait(220);
        if (!isAlive()) return;
        setGatewayCheckSubPhase(1);
        await wait(220);
        if (!isAlive()) return;
        setGatewayCheckSubPhase(2);
        await wait(220);
        if (!isAlive()) return;
        setGatewayCheckSubPhase(3);
        await wait(240);
        if (!isAlive()) return;

        if (verResp.probe_result) {
          setSessionProbes((prev) => {
            const filtered = prev.filter((p) => p.category !== verResp.probe_result.category);
            return [...filtered, verResp.probe_result];
          });
        }
        setSessionEvents((prev) => [...prev, verResp]);

        // Refresh dashboard after real verification executes so live tank/charts/KPIs sync cleanly
        await loadDashboard(lastPreferredLogId);
        if (!isAlive()) return;

        if (verResp.completed) {
          // Stage 5: Controller Evaluation (~580ms)
          setSimStage('controller_response');
          await wait(580);
          if (!isAlive()) return;

          setSessionSummary(verResp.session_summary || null);
          if (verResp.interception_run) {
            setPendingInterception(verResp.interception_run);
          }
        } else {
          // Brief pause before next sequential step in Automatic Attack Sequence
          await wait(220);
        }
      }

      if (!isAlive()) return;
      setSimStage('completed');
      setCurrentAttackKind(null);
      setCurrentAttackTitle('');
      setActiveAttackData(null);
      setPendingMessage(null);
    } catch (err) {
      if (isAlive()) {
        setSimStage('idle');
        setPendingMessage(null);
        setActiveAttackData(null);
        setCurrentAttackKind(null);
        setError(err.message);
        await loadDashboard();
      }
    } finally {
      if (isAlive()) {
        setBusy(false);
      }
    }
  };

  const handleAcknowledgeSecurity = async () => {
    setBusy(true);
    setError('');
    try {
      const data = await api.acknowledgeSecurity();
      setDashboard(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleClearControllerBlock = async () => {
    setBusy(true);
    setError('');
    try {
      const data = await api.clearControllerBlock();
      setDashboard(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleToggleFault = async (faultPayload) => {
    setBusy(true);
    setError('');
    try {
      const data = await api.setSystemFaults(faultPayload);
      setDashboard(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateStale = async () => {
    setBusy(true);
    setError('');
    try {
      const data = await api.simulateStale();
      setDashboard(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRunConnectionCycle = async () => {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      const cycle = await api.runConnectionCycle(
        selectedDeviceId,
        waterLevel === '' ? null : Number(waterLevel)
      );
      setConnectionCycle(cycle);
      const lastStep = cycle.steps[cycle.steps.length - 1];
      await loadDashboard(lastStep?.log_id || null);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleToggleConnection = async (deviceId, nextStatus) => {
    setBusy(true);
    setError('');
    try {
      await api.toggleDeviceConnection(deviceId, nextStatus);
      await loadDashboard();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveConfig = async (cfg) => {
    setBusy(true);
    setError('');
    try {
      const data = await api.updateConfig(cfg);
      setDashboard(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRegisterDevice = async (payload) => {
    setBusy(true);
    setError('');
    try {
      const res = await api.registerDevice(payload);
      await loadDashboard();
      setSelectedDeviceId(res.device.device_id);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleResetDemo = async () => {
    runTokenRef.current += 1;
    setBusy(true);
    setError('');
    setConnectionCycle(null);
    setInspectedModalMessage(null);
    setPendingMessage(null);
    setPendingInterception(null);
    setSessionProbes([]);
    setSessionEvents([]);
    setSessionSummary(null);
    setSessionStartData(null);
    setActiveAttackData(null);
    setCurrentAttackKind(null);
    setSimStage('idle');
    try {
      await api.resetSystem();
      setWaterLevel('38');
      setPreset('automatic_attack_sequence');
      await loadDashboard();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  if (!dashboard && activeTab !== 'home' && activeTab !== 'admin') {
    return (
      <div className="hydata-shell">
        <Sidebar
          activeTab={activeTab}
          onChangeTab={setActiveTab}
          backendOffline={backendOffline}
          onOpenSettings={() => setSettingsOpen(true)}
        />
        <main className="hydata-workspace">
          <div className="card-panel" style={{ textAlign: 'center', padding: '48px 20px' }}>
            <h2 style={{ marginTop: 0 }}>Connecting to HYDATA Security Gateway...</h2>
            {error && <p style={{ color: '#fb7185' }}>{error}</p>}
          </div>
        </main>
      </div>
    );
  }

  const {
    system_state: systemState = {},
    protocol_info: protocolInfo = { is_experimental: true },
    devices = [],
    accepted_readings: acceptedReadings = [],
    recent_messages: recentMessages = [],
  } = dashboard || {};

  const latestAccepted = acceptedReadings[acceptedReadings.length - 1] || null;
  const displayedInterception = pendingInterception || dashboard?.latest_interception || null;
  const displayedMessage = pendingMessage || simMessage;

  // Map simStage onto old SummaryCards flowPhase when processing controller
  const legacyFlowPhase =
    simStage === 'controller_response'
      ? 'processing_controller'
      : simStage === 'idle' || simStage === 'completed'
      ? 'done'
      : simStage;

  const simProgressText =
    simStage !== 'idle'
      ? currentAttackTitle
        ? `${STAGE_PROGRESS_COPY[simStage]} — ${currentAttackTitle}`
        : STAGE_PROGRESS_COPY[simStage]
      : '';

  const isInterceptActive = simStage === 'attacker_interception';
  const isEventHighlight = simStage === 'gateway_verification' || simStage === 'controller_response' || simStage === 'completed';

  return (
    <div className="hydata-shell">
      <Sidebar
        activeTab={activeTab}
        onChangeTab={setActiveTab}
        isExperimental={Boolean(protocolInfo?.is_experimental)}
        securityStatus={systemState?.security_status || 'ACTIVE'}
        backendOffline={backendOffline}
        updatedAt={systemState?.updated_at || null}
        onOpenSettings={() => setSettingsOpen(true)}
      />

      <main className={`hydata-workspace ${activeTab === 'home' ? 'landing-workspace' : ''}`}>
        {activeTab !== 'simulation' && activeTab !== 'home' && activeTab !== 'admin' && (
          <Header activeTab={activeTab} systemState={systemState} />
        )}

        {error && activeTab !== 'home' && activeTab !== 'admin' && (
          <div className="error-banner" role="alert">
            <span>{error}</span>
            <button type="button" className="btn btn-sm" onClick={() => setError('')}>
              Dismiss
            </button>
          </div>
        )}

        {activeTab === 'home' && (
          <HomeLandingView onNavigate={(dest) => setActiveTab(dest)} />
        )}

        {activeTab === 'simulation' && dashboard && (
          <div className="view-animate sim-page-flow">
            {/* Compact Jump Navigation showing all 3 Simulation sections (scrollable single view) */}
            <nav className="sim-stepper-bar" aria-label="Simulation Sections Overview">
              <button
                type="button"
                className={`sim-step-pill ${!isInterceptActive && !isEventHighlight ? 'active' : ''}`}
                onClick={() => scrollToSection('sim-section-01')}
              >
                <span className="sim-step-num mono">01</span>
                <span>Operations</span>
              </button>

              <ChevronRight size={15} className="sim-step-sep" aria-hidden="true" />

              <button
                type="button"
                className={`sim-step-pill ${isInterceptActive ? 'active' : ''}`}
                onClick={() => scrollToSection('sim-section-02')}
              >
                <span className="sim-step-num mono">02</span>
                <span>Attacker Interception</span>
                {(sessionProbes.length > 0 || displayedInterception?.probes?.length > 0) && (
                  <span className="sim-step-count mono">
                    {(sessionProbes.length > 0 ? sessionProbes : displayedInterception.probes).filter((p) => p.prevented_or_blocked).length}/
                    {(sessionProbes.length > 0 ? sessionProbes : displayedInterception.probes).length}
                  </span>
                )}
              </button>

              <ChevronRight size={15} className="sim-step-sep" aria-hidden="true" />

              <button
                type="button"
                className={`sim-step-pill ${isEventHighlight ? 'active' : ''}`}
                onClick={() => scrollToSection('sim-section-03')}
              >
                <span className="sim-step-num mono">03</span>
                <span>Event Inspection &amp; Activity Logs</span>
                <span className="sim-step-count mono">{recentMessages.length}</span>
              </button>
            </nav>

            {/* ================= SECTION 01 — OPERATIONS ================= */}
            <section id="sim-section-01" className="sim-section-block" aria-label="Section 01 Operations">
              <div className="sim-section-banner">
                <div className="sim-section-kicker">
                  <span className="sim-section-tag mono">SECTION 01</span>
                  <h2 className="sim-section-title">OPERATIONS</h2>
                </div>
                <span className="sim-section-sub">
                  Real-time telemetry, preset control, SCADA conduit visualization &amp; gateway output
                </span>
              </div>

              <div className="sim-ops-stack">
                <SummaryCards
                  systemState={systemState}
                  latestAccepted={latestAccepted}
                  flowPhase={legacyFlowPhase}
                  backendOffline={backendOffline}
                  onAcknowledgeSecurity={handleAcknowledgeSecurity}
                  onClearControllerBlock={handleClearControllerBlock}
                  busy={busy}
                />

                <ConfigureSimulation
                  devices={devices}
                  selectedDeviceId={selectedDeviceId}
                  onSelectDeviceId={setSelectedDeviceId}
                  waterLevel={waterLevel}
                  onChangeWaterLevel={setWaterLevel}
                  preset={preset}
                  onChangePreset={setPreset}
                  customAttackType={customAttackType}
                  onChangeCustomAttackType={setCustomAttackType}
                  lowThreshold={systemState.low_threshold}
                  highThreshold={systemState.high_threshold}
                  onRunSimulation={handleRunSimulation}
                  simProgressText={simProgressText}
                  simStage={simStage}
                  busy={busy}
                />

                <SimulationFlow
                  selectedDeviceId={selectedDeviceId}
                  waterLevel={waterLevel}
                  simStage={simStage}
                  preset={preset}
                  activeAttackData={activeAttackData}
                  sessionStartData={sessionStartData}
                  latestMessage={displayedMessage}
                  sessionProbes={sessionProbes}
                  latestInterception={displayedInterception}
                  controllerStatus={systemState.controller_status}
                  pumpStatus={systemState.pump_status}
                  systemState={systemState}
                  activeStepIndex={activeStepIndex}
                  totalSteps={totalSteps}
                  currentAttackTitle={currentAttackTitle}
                />

                <div className="sim-ops-bottom-split">
                  <SecurityChecksResult
                    message={displayedMessage}
                    simStage={simStage}
                    gatewayCheckSubPhase={gatewayCheckSubPhase}
                  />
                  <LiveDashboardChart acceptedReadings={acceptedReadings} />
                </div>
              </div>
            </section>

            {/* ================= SECTION 02 — ATTACKER INTERCEPTION ================= */}
            <section id="sim-section-02" className="sim-section-block" aria-label="Section 02 Attacker Interception">
              <div className="sim-section-banner">
                <div className="sim-section-kicker">
                  <span className="sim-section-tag mono">SECTION 02</span>
                  <h2 className="sim-section-title">ATTACKER INTERCEPTION</h2>
                </div>
                <span className="sim-section-sub">
                  Sequential attacker participation between Sensor Transmission and Security Gateway verification
                </span>
              </div>

              <div className="interception-subview-grid">
                <div style={{ minWidth: 0 }}>
                  <AttackerInterceptionPanel
                    preset={preset}
                    customAttackType={customAttackType}
                    simStage={simStage}
                    currentAttackKind={currentAttackKind}
                    activeAttackData={activeAttackData}
                    sessionStartData={sessionStartData}
                    sessionProbes={sessionProbes}
                    interception={displayedInterception}
                    selectedDeviceId={selectedDeviceId}
                    configuredWaterLevel={waterLevel}
                    onOpenPacketModal={(logId) => handleInspectByLogId(null, logId)}
                  />
                </div>

                {/* Right Side: Session Verdict &Packet Separation Summary */}
                <aside className="card-panel" aria-label="Session Interception Summary">
                  <div className="card-header" style={{ marginBottom: '12px' }}>
                    <h3 className="card-title">
                      {displayedMessage?.overall_decision === 'REJECTED' ? (
                        <ShieldAlert size={17} color="#fb7185" />
                      ) : (
                        <ShieldCheck size={17} color="#a78bfa" />
                      )}
                      Session Verdict &amp; Cause
                    </h3>
                    {simStage !== 'idle' && simStage !== 'completed' ? (
                      <span className="badge badge-violet mono">
                        {simStage === 'attacker_interception' ? 'ATTACK STAGE' : 'PROCESSING'}
                      </span>
                    ) : displayedMessage ? (
                      <span
                        className={`badge ${
                          displayedMessage.overall_decision === 'REJECTED' ? 'badge-fail' : 'badge-pass'
                        } mono`}
                      >
                        {displayedMessage.overall_decision}
                      </span>
                    ) : null}
                  </div>

                  {/* Distinct Session Summary Distinguishing Legitimate vs Attacker Packets */}
                  {sessionSummary && (
                    <div className="session-summary-box view-animate">
                      <div className="session-summary-head">
                        <Layers size={14} color="#a78bfa" />
                        <span>Session Separation Summary</span>
                      </div>
                      <p style={{ margin: '0 0 8px', fontSize: '0.76rem', color: '#e2e8f0', lineHeight: 1.45 }}>
                        {sessionSummary.headline}
                      </p>
                      <div className="session-summary-stats mono">
                        <div className="stat-chip ok">
                          <CheckCircle2 size={12} />
                          Legitimate: {Number(sessionSummary.legitimate_reading).toFixed(1)}% ({sessionSummary.legitimate_accepted ? 'ACCEPTED' : 'NOT ACCEPTED'})
                        </div>
                        <div className="stat-chip blocked">
                          <ShieldAlert size={12} />
                          Attacks Blocked: {sessionSummary.blocked_attacks}/{sessionSummary.total_attacks}
                        </div>
                      </div>
                    </div>
                  )}

                  {displayedMessage ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginTop: sessionSummary ? '10px' : 0 }}>
                      <div className="inspect-pane" style={{ fontSize: '0.78rem', color: '#cbd5e1' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '5px' }}>
                          <span style={{ color: 'var(--text-secondary)' }}>Active Packet Actor</span>
                          <strong className="mono">{displayedMessage.device_id}</strong>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '5px' }}>
                          <span style={{ color: 'var(--text-secondary)' }}>Legitimate Original</span>
                          <strong className="mono" style={{ color: '#38bdf8' }}>
                            {displayedMessage.original_reading_sim != null
                              ? `${Number(displayedMessage.original_reading_sim).toFixed(1)}%`
                              : '--'}
                          </strong>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '5px' }}>
                          <span style={{ color: 'var(--text-secondary)' }}>Gateway Received</span>
                          <strong
                            className="mono"
                            style={{
                              color: displayedMessage.overall_decision === 'REJECTED' ? '#fb7185' : '#34d399',
                            }}
                          >
                            {displayedMessage.recovered_reading != null
                              ? `${Number(displayedMessage.recovered_reading).toFixed(1)}%`
                              : 'Blocked / Unreadable'}
                          </strong>
                        </div>
                        <div style={{ display: 'flex', gap: '5px', flexWrap: 'wrap', marginTop: '7px' }}>
                          <span className={`check-pill ${displayedMessage.auth_status === 'PASS' ? 'pass' : 'fail'}`}>
                            Auth: {displayedMessage.auth_status}
                          </span>
                          <span className={`check-pill ${displayedMessage.encryption_status === 'PASS' ? 'pass' : 'fail'}`}>
                            Enc: {displayedMessage.encryption_status}
                          </span>
                          <span className={`check-pill ${displayedMessage.integrity_status === 'PASS' ? 'pass' : 'fail'}`}>
                            Int: {displayedMessage.integrity_status}
                          </span>
                          <span className={`check-pill ${displayedMessage.replay_status === 'PASS' ? 'pass' : 'fail'}`}>
                            Replay: {displayedMessage.replay_status}
                          </span>
                        </div>
                      </div>

                      <div
                        className="inspect-pane"
                        style={{
                          fontSize: '0.76rem',
                          borderColor:
                            displayedMessage.overall_decision === 'REJECTED'
                              ? 'rgba(244, 63, 94, 0.36)'
                              : 'rgba(16, 185, 129, 0.32)',
                        }}
                      >
                        <div
                          style={{
                            fontSize: '0.67rem',
                            fontWeight: 700,
                            color: displayedMessage.overall_decision === 'REJECTED' ? '#fda4af' : '#6ee7b7',
                            textTransform: 'uppercase',
                            marginBottom: '6px',
                          }}
                        >
                          {displayedMessage.overall_decision === 'REJECTED'
                            ? 'Gateway Rejection Cause'
                            : 'Gateway Acceptance Summary'}
                        </div>
                        <p style={{ margin: 0, color: '#e2e8f0', lineHeight: 1.5 }}>
                          {displayedMessage.rejection_reason ||
                            displayedMessage.event_summary ||
                            'All mandatory security checks passed and verified reading was processed.'}
                        </p>
                      </div>

                      {displayedMessage.id && (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => handleInspectByLogId(displayedMessage)}
                        >
                          Inspect Full Wire Packet
                        </button>
                      )}
                    </div>
                  ) : (
                    <div className="empty-state">
                      Run a simulation above to watch the attacker participate in transit and see Gateway verification outcomes.
                    </div>
                  )}
                </aside>
              </div>
            </section>

            {/* ================= SECTION 03 — EVENT INSPECTION & ACTIVITY LOGS ================= */}
            <section id="sim-section-03" className="sim-section-block" aria-label="Section 03 Event Inspection and Activity Logs">
              <div className="sim-section-banner">
                <div className="sim-section-kicker">
                  <span className="sim-section-tag mono">SECTION 03</span>
                  <h2 className="sim-section-title">EVENT INSPECTION &amp; ACTIVITY LOGS</h2>
                </div>
                <span className="sim-section-sub">
                  End-to-end 6-stage packet audit trail separating accepted telemetry, rejected packets &amp; blocked threats
                </span>
              </div>

              <div className="events-subview-grid">
                <EventInspectionPanel
                  message={displayedMessage}
                  sessionEvents={sessionEvents}
                  onOpenFullInspector={handleInspectByLogId}
                />
                <ActivityLogCard
                  messages={recentMessages}
                  onViewAll={() => setActiveTab('dashboard')}
                  onInspectMessage={(m) => {
                    setDashboardSelectedMessage(m);
                    setInspectedModalMessage(m);
                  }}
                />
              </div>
            </section>
          </div>
        )}

        {activeTab === 'dashboard' && dashboard && (
          <div className="view-animate">
            <DashboardView
              dashboard={dashboard}
              selectedDeviceId={selectedDeviceId}
              selectedMessage={dashboardSelectedMessage}
              onSelectMessage={(m) => setDashboardSelectedMessage(m)}
              onRunConnectionCycle={handleRunConnectionCycle}
              onToggleConnection={handleToggleConnection}
              onOpenRegister={() => setRegisterOpen(true)}
              onToggleFault={handleToggleFault}
              onSimulateStale={handleSimulateStale}
              onAcknowledgeSecurity={handleAcknowledgeSecurity}
              connectionCycle={connectionCycle}
              busy={busy}
            />
          </div>
        )}

        {activeTab === 'about' && dashboard && (
          <div className="view-animate">
            <AboutView protocolInfo={protocolInfo} />
          </div>
        )}

        {activeTab === 'admin' && (
          <AdminControlCentre onInspectEventById={(logId) => handleInspectByLogId(null, logId)} />
        )}
      </main>

      {dashboard && (
        <SettingsModal
          open={settingsOpen}
          onClose={() => setSettingsOpen(false)}
          systemState={systemState}
          protocolInfo={protocolInfo}
          onSaveConfig={handleSaveConfig}
          onOpenRegister={() => setRegisterOpen(true)}
          onResetDemo={handleResetDemo}
          busy={busy}
        />
      )}

      <DeviceRegistryModal
        open={registerOpen}
        onClose={() => setRegisterOpen(false)}
        onRegister={handleRegisterDevice}
        busy={busy}
      />

      {inspectedModalMessage && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Inspect Message Packet"
          onClick={() => setInspectedModalMessage(null)}
        >
          <div
            className="modal-card"
            style={{ maxWidth: '780px' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: '8px' }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setInspectedModalMessage(null)}
              >
                <X size={14} /> Close Inspector
              </button>
            </div>
            <MessageInspector message={inspectedModalMessage} latestSimMeta={null} />
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
