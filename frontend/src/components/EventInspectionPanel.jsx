import React, { useState } from 'react';
import { Activity, ChevronDown, ChevronUp, Eye } from 'lucide-react';

function getSourceBadge(eventSource) {
  if (eventSource === 'SIMULATED_ATTACK_ENGINE') {
    return { label: 'Simulated Attack Event', cls: 'badge-fail' };
  }
  if (eventSource === 'EXTERNAL_API') {
    return { label: 'External API Ingestion', cls: 'badge-neutral' };
  }
  return { label: 'Simulated Normal Sensor', cls: 'badge-pass' };
}

export function EventInspectionPanel({
  message,
  sessionEvents = [],
  onOpenFullInspector,
}) {
  const [expanded, setExpanded] = useState(true);
  const [expandedStepIdx, setExpandedStepIdx] = useState(null);

  const hasLiveEvents = sessionEvents && sessionEvents.length > 0;
  const activeStep = hasLiveEvents ? sessionEvents[sessionEvents.length - 1] : null;
  const trace = activeStep?.event_trace || null;

  const isAttackEvent =
    activeStep?.attacker_active ||
    message?.event_source === 'SIMULATED_ATTACK_ENGINE';

  const origVal = activeStep?.original_reading ?? message?.original_reading_sim;
  const recVal =
    activeStep?.verification?.recovered_reading ??
    activeStep?.attempted_value ??
    message?.recovered_reading;

  const wasModified =
    origVal !== null &&
    origVal !== undefined &&
    recVal !== null &&
    recVal !== undefined &&
    Math.abs(Number(origVal) - Number(recVal)) > 0.01;

  const badge = getSourceBadge(
    isAttackEvent ? 'SIMULATED_ATTACK_ENGINE' : message?.event_source || 'SIMULATED_NORMAL_SENSOR'
  );

  return (
    <section
      className={`card-panel event-inspect-panel ${isAttackEvent ? 'has-attack' : ''}`}
      aria-label="Event Inspection"
    >
      <div className="card-header" style={{ marginBottom: expanded ? '12px' : 0, flexWrap: 'wrap' }}>
        <h3 className="card-title">
          <Activity size={16} color={isAttackEvent ? '#f59e0b' : '#a78bfa'} />
          Event Inspection
        </h3>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <span className={`badge ${badge.cls}`}>{badge.label}</span>
          {(activeStep?.step_id || message?.attack_rule_id) && (
            <span className="badge badge-neutral mono">
              {activeStep?.step_id || message.attack_rule_id}
            </span>
          )}
          {(message || activeStep?.log_id) && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onOpenFullInspector(message, activeStep?.log_id)}
            >
              <Eye size={13} color="#38bdf8" />
              Inspect Wire Packet
            </button>
          )}
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setExpanded((prev) => !prev)}
            aria-expanded={expanded}
          >
            {expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
            {expanded ? 'Collapse' : 'Expand'}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="view-animate" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          {/* 6-Stage Breakdown of Currently Inspected Event */}
          <div className="event-inspect-grid-6">
            <div className="event-stage-box">
              <div className="event-stage-title">1. Sensor-Generated Event</div>
              <div className="event-stage-body">
                <div>
                  Device: <code className="mono">{trace?.sensor_event?.device_id || message?.device_id || '--'}</code>
                </div>
                <div>
                  Original:{' '}
                  <strong>{origVal !== null && origVal !== undefined ? `${Number(origVal).toFixed(1)}%` : 'N/A'}</strong>{' '}
                  {(trace?.sensor_event?.sequence_number ?? message?.sequence_number) != null && (
                    <span className="mono" style={{ color: 'var(--text-muted)' }}>
                      (seq #{trace?.sensor_event?.sequence_number ?? message?.sequence_number})
                    </span>
                  )}
                </div>
              </div>
            </div>

            <div className="event-stage-box">
              <div className="event-stage-title">2. Transmission Event</div>
              <div className="event-stage-body">
                <div style={{ fontSize: '0.73rem', color: 'var(--text-secondary)' }}>
                  {trace?.transmission_event?.detail || 'Protected packet entered communication conduit.'}
                </div>
                {(trace?.transmission_event?.wire_preview || message?.protected_payload_preview) && (
                  <code className="mono" style={{ fontSize: '0.67rem', color: '#7dd3fc', display: 'block', marginTop: '4px', wordBreak: 'break-all' }}>
                    {(trace?.transmission_event?.wire_preview || message?.protected_payload_preview).slice(0, 32)}...
                  </code>
                )}
              </div>
            </div>

            <div className="event-stage-box">
              <div className="event-stage-title">3. Attacker Interception</div>
              <div className="event-stage-body">
                <div style={{ fontWeight: 600, color: isAttackEvent ? '#fda4af' : '#a7f3d0', fontSize: '0.74rem' }}>
                  {trace?.interception_event?.attacker_actor || (isAttackEvent ? 'Interception Active' : 'No Interference')}
                </div>
                <div style={{ color: 'var(--text-secondary)', fontSize: '0.72rem', marginTop: '3px' }}>
                  {trace?.interception_event?.operation || message?.event_summary || 'Channel clean.'}
                </div>
                {wasModified && (
                  <div className="mono" style={{ color: '#fb7185', fontSize: '0.72rem', marginTop: '3px' }}>
                    Altered: {Number(origVal).toFixed(1)}% → {Number(recVal).toFixed(1)}%
                  </div>
                )}
              </div>
            </div>

            <div className="event-stage-box">
              <div className="event-stage-title">4. Gateway Verification</div>
              <div className="event-stage-body" style={{ fontSize: '0.73rem' }}>
                <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap', marginBottom: '4px' }}>
                  <span className={`check-pill ${(trace?.gateway_event?.auth_status || message?.auth_status) === 'FAIL' ? 'fail' : 'pass'}`} style={{ fontSize: '0.62rem', padding: '1px 6px' }}>
                    Auth: {trace?.gateway_event?.auth_status || message?.auth_status || '--'}
                  </span>
                  <span className={`check-pill ${(trace?.gateway_event?.encryption_status || message?.encryption_status) === 'FAIL' ? 'fail' : 'pass'}`} style={{ fontSize: '0.62rem', padding: '1px 6px' }}>
                    Enc: {trace?.gateway_event?.encryption_status || message?.encryption_status || '--'}
                  </span>
                  <span className={`check-pill ${(trace?.gateway_event?.integrity_status || message?.integrity_status) === 'FAIL' ? 'fail' : 'pass'}`} style={{ fontSize: '0.62rem', padding: '1px 6px' }}>
                    Int: {trace?.gateway_event?.integrity_status || message?.integrity_status || '--'}
                  </span>
                  <span className={`check-pill ${(trace?.gateway_event?.replay_status || message?.replay_status) === 'FAIL' ? 'fail' : 'pass'}`} style={{ fontSize: '0.62rem', padding: '1px 6px' }}>
                    Rpl: {trace?.gateway_event?.replay_status || message?.replay_status || '--'}
                  </span>
                </div>
              </div>
            </div>

            <div className="event-stage-box">
              <div className="event-stage-title">5. Controller Response</div>
              <div className="event-stage-body" style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
                <div>
                  State:{' '}
                  <strong className="mono" style={{ color: '#e2e8f0' }}>
                    {trace?.controller_event?.controller_status || 'READY'}
                  </strong>{' '}
                  (Pump: {trace?.controller_event?.pump_status || 'OFF'})
                </div>
                <div style={{ marginTop: '3px' }}>
                  {trace?.controller_event?.reason || 'Controller processes verified accepted readings only.'}
                </div>
              </div>
            </div>

            <div className="event-stage-box">
              <div className="event-stage-title">6. Final Decision</div>
              <div className="event-stage-body">
                <span
                  className={`badge ${
                    (trace?.final_decision?.decision || message?.overall_decision) === 'ACCEPTED' ||
                    trace?.final_decision?.decision === 'PREVENTED'
                      ? 'badge-pass'
                      : 'badge-fail'
                  }`}
                >
                  {trace?.final_decision?.decision || message?.overall_decision || 'PENDING'}
                </span>
                <div style={{ color: 'var(--text-secondary)', fontSize: '0.72rem', marginTop: '4px' }}>
                  {trace?.final_decision?.headline ||
                    message?.rejection_reason ||
                    'All checks passed cleanly.'}
                </div>
              </div>
            </div>
          </div>

          {/* Expandable Multi-Step Session Trail */}
          {sessionEvents.length > 0 && (
            <div className="session-trail-box">
              <div style={{ fontSize: '0.7rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: '#c4b5fd', marginBottom: '6px' }}>
                Current Session Timeline ({sessionEvents.length} {sessionEvents.length === 1 ? 'Event' : 'Events'})
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                {sessionEvents.map((ev, i) => {
                  const open = expandedStepIdx === i;
                  const evOk = ev.decision === 'ACCEPTED' || ev.decision === 'PREVENTED';
                  return (
                    <div key={`${ev.step_id}-${i}`} className="session-trail-row">
                      <button
                        type="button"
                        className="session-trail-trigger"
                        onClick={() => setExpandedStepIdx(open ? null : i)}
                        aria-expanded={open}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', minWidth: 0 }}>
                          <span className={`activity-dot ${evOk ? 'pass' : 'fail'}`} />
                          <span className="mono" style={{ fontSize: '0.72rem', color: '#a78bfa' }}>
                            #{ev.step_index + 1}
                          </span>
                          <span style={{ fontWeight: 600, color: '#f1f5f9', fontSize: '0.78rem', textAlign: 'left' }}>
                            {ev.title}
                          </span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <span className={`badge ${evOk ? 'badge-pass' : 'badge-fail'} mono`} style={{ fontSize: '0.64rem' }}>
                            {ev.decision}
                          </span>
                          {open ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                        </div>
                      </button>

                      {open && (
                        <div className="session-trail-detail view-animate">
                          <div>{ev.event_trace?.interception_event?.operation}</div>
                          <div style={{ color: evOk ? '#6ee7b7' : '#fda4af', marginTop: '3px' }}>
                            Gateway: {ev.event_trace?.gateway_event?.reason}
                          </div>
                          {ev.log_id && onOpenFullInspector && (
                            <button
                              type="button"
                              className="btn-link"
                              style={{ marginTop: '5px' }}
                              onClick={() => onOpenFullInspector(null, ev.log_id)}
                            >
                              Open Full Wire Packet Proof →
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
