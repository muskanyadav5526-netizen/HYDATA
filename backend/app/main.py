from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

from app.admin_auth import (
    admin_account_count,
    authenticate_admin,
    bootstrap_env_admin_if_configured,
    create_initial_admin,
    extract_bearer_token,
    issue_admin_session,
    require_admin_user,
    revoke_admin_token,
    validate_admin_token,
)
from app.admin_intelligence import (
    assign_simulated_demo_locations,
    compute_admin_overview,
    compute_geographical_zones,
    compute_sensor_intelligence,
    export_zone_report_csv,
    get_sensor_detail,
)
from app.attack_engine import IntelligentAttackEngine
from app.chatbot_engine import answer_admin_question
from app.config import (
    get_admin_bootstrap_credentials,
    get_app_env,
    get_cors_origins,
    is_demo_autofill_enabled,
    validate_startup_config,
)
from app.controller import classify_water_band, compute_security_status
from app.database import (
    backdate_latest_accepted_reading,
    clear_simulation_records,
    get_accepted_readings,
    get_conn,
    get_device_internal,
    get_devices_public,
    get_interception_runs,
    get_message_log_by_id,
    get_message_logs,
    get_message_stats,
    get_motor_history,
    get_system_state,
    register_device,
    set_controller_blocked,
    set_device_connection_status,
    set_fault_controls,
    set_security_incident,
    update_device_location,
    update_system_config,
)
from app.gateway import SecurityGateway
from app.interception import AttackerInterceptionEngine
from app.models import (
    AdminAuthStatusResponse,
    AdminChatbotRequest,
    AdminChatbotResponse,
    AdminDemoCredentialsResponse,
    AdminLoginRequest,
    AdminLoginResponse,
    AdminSetupRequest,
    ChannelTransmitRequest,
    ConnectionCycleResponse,
    ControllerConfigRequest,
    DeviceConnectionRequest,
    DeviceRegisterRequest,
    HydataPacket,
    InterceptionPipelineRequest,
    InterceptionPipelineResponse,
    SensorLocationUpdateRequest,
    SessionStartRequest,
    SessionStartResponse,
    SessionStepRequest,
    SessionStepResponse,
    SimulationRunRequest,
    SimulationRunResponse,
    StaleSimulationRequest,
    SystemFaultControlRequest,
)
from app.security import get_security_provider
from app.session_runner import SimulationSessionEngine
from app.simulator import HydataSimulator, initialize_database_with_seed


@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_startup_config()
    with get_conn() as conn:
        initialize_database_with_seed(conn, seed_demo_data=True)
        bootstrap_env_admin_if_configured(conn)
    yield


app = FastAPI(
    title="HYDATA Smart City IoT Security Gateway",
    description=(
        "Software-only Smart Water Tank & Pump Control Security Simulation "
        "(Hackathon Problem Statement 4: Protecting the City's Data)."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_gateway = SecurityGateway()
_simulator = HydataSimulator(gateway=_gateway)
_attack_engine = IntelligentAttackEngine(gateway=_gateway)
_interception_engine = AttackerInterceptionEngine(gateway=_gateway)
_session_engine = SimulationSessionEngine(gateway=_gateway)


def _build_dashboard_payload(conn) -> Dict[str, Any]:
    controller_status, controller_status_reason, reading_age_seconds = (
        _gateway.controller.sync_staleness_and_get_status(conn)
    )
    state = get_system_state(conn)
    provider = get_security_provider(state["security_mode"])
    security_status, security_status_reason = compute_security_status(state)

    devices = get_devices_public(conn)
    stats = get_message_stats(conn)
    accepted_readings = get_accepted_readings(conn, limit=120)
    motor_history = get_motor_history(conn, limit=30)
    recent_messages = get_message_logs(conn, decision=None, limit=60)
    rejected_messages = get_message_logs(conn, decision="REJECTED", limit=60)
    interception_history = get_interception_runs(conn, limit=30)

    band = classify_water_band(
        state["current_water_level"],
        float(state["low_threshold"]),
        float(state["high_threshold"]),
    )

    return {
        "system_state": {
            "current_water_level": state["current_water_level"],
            "operating_band": band,
            "motor_state": state["motor_state"],
            "pump_status": state["motor_state"],
            "last_controller_reason": state["last_controller_reason"],
            "low_threshold": state["low_threshold"],
            "high_threshold": state["high_threshold"],
            "security_mode": state["security_mode"],
            "security_status": security_status,
            "security_status_reason": security_status_reason,
            "security_incident_active": bool(state["security_incident_active"]),
            "controller_status": controller_status,
            "controller_status_reason": controller_status_reason,
            "controller_blocked_active": bool(state["controller_blocked_active"]),
            "gateway_online": bool(state["gateway_online"]),
            "verification_service_healthy": bool(state["verification_service_healthy"]),
            "controller_online": bool(state["controller_online"]),
            "stale_timeout_seconds": state["stale_timeout_seconds"],
            "safe_mode_policy": state["safe_mode_policy"],
            "safe_mode_active": bool(state["safe_mode_active"]),
            "channel_tx_counter": int(state.get("channel_tx_counter", 0)),
            "channel_profile": state.get("channel_profile", "AUTO_EVENT_ENGINE"),
            "reading_age_seconds": round(reading_age_seconds, 1) if reading_age_seconds is not None else None,
            "updated_at": state["updated_at"],
        },
        "protocol_info": {
            "mode_name": provider.mode_name,
            "protocol_version": provider.protocol_version,
            "protection_mode": provider.protection_mode,
            "auth_scheme": provider.auth_scheme,
            "integrity_scheme": provider.integrity_scheme,
            "is_experimental": provider.is_experimental,
            "guarantee_label": provider.guarantee_label,
        },
        "stats": stats,
        "devices": devices,
        "accepted_readings": accepted_readings,
        "motor_history": motor_history,
        "recent_messages": recent_messages,
        "attack_logs": rejected_messages,
        "latest_interception": interception_history[0] if interception_history else None,
        "interception_history": interception_history,
    }


@app.get("/")
def root() -> Dict[str, Any]:
    return {
        "project": "HYDATA",
        "service": "Smart City IoT Security Gateway Backend API",
        "message": (
            "HYDATA FastAPI backend is running. Open the interactive HYDATA dashboard UI "
            "at http://127.0.0.1:5173/ or explore interactive API docs at /docs."
        ),
        "frontend_url": "http://127.0.0.1:5173/",
        "api_docs": "/docs",
        "health_endpoint": "/api/health",
        "dashboard_endpoint": "/api/dashboard",
    }


@app.get("/api/health")
def health() -> Dict[str, Any]:
    with get_conn() as conn:
        ctrl_status, ctrl_reason, age_sec = _gateway.controller.sync_staleness_and_get_status(conn)
        state = get_system_state(conn)
        provider = get_security_provider(state["security_mode"])
        sec_status, sec_reason = compute_security_status(state)
    return {
        "status": "ok" if bool(state["gateway_online"]) else "offline",
        "project": "HYDATA",
        "security_status": sec_status,
        "security_status_reason": sec_reason,
        "controller_status": ctrl_status,
        "controller_status_reason": ctrl_reason,
        "pump_status": state["motor_state"],
        "reading_age_seconds": round(age_sec, 1) if age_sec is not None else None,
        "security_mode": provider.mode_name,
        "protocol_version": provider.protocol_version,
        "is_experimental": provider.is_experimental,
        "guarantee_label": provider.guarantee_label,
    }


@app.get("/api/dashboard")
def get_dashboard() -> Dict[str, Any]:
    with get_conn() as conn:
        return _build_dashboard_payload(conn)


@app.get("/api/devices")
def list_devices() -> Dict[str, Any]:
    with get_conn() as conn:
        return {"devices": get_devices_public(conn)}


@app.post("/api/devices/register")
def api_register_device(req: DeviceRegisterRequest) -> Dict[str, Any]:
    with get_conn() as conn:
        if get_device_internal(conn, req.device_id) is not None:
            raise HTTPException(status_code=409, detail=f"Device '{req.device_id}' already registered.")
        device = register_device(
            conn=conn,
            device_id=req.device_id,
            device_name=req.device_name,
            tank_id=req.tank_id,
        )
    return {
        "device": device,
        "message": (
            f"Device '{req.device_id}' registered with credential ref '{device['cred_ref']}'. "
            "Secret provisioned server-side only (never exposed to frontend or logs)."
        ),
    }


@app.post("/api/devices/{device_id}/connection")
def api_set_device_connection(device_id: str, req: DeviceConnectionRequest) -> Dict[str, Any]:
    with get_conn() as conn:
        updated = set_device_connection_status(conn, device_id, req.status)
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Device '{device_id}' not found.")
    return {"device": updated}


@app.post("/api/gateway/ingest")
def api_gateway_ingest(packet: HydataPacket) -> Dict[str, Any]:
    """Raw gateway ingestion endpoint verifying external packets on the backend."""
    with get_conn() as conn:
        log_id, verification, controller_decision = _gateway.process_packet(
            conn=conn,
            packet=packet,
            scenario_type="manual",
            event_source="EXTERNAL_API",
            attack_rule_id="EXTERNAL_INGEST",
            attack_event_type="External Packet Ingestion",
            event_summary=f"External API packet received directly from '{packet.device_id}' (seq #{packet.sequence_number}).",
            sensor_generated_packet=None,
        )
    return {
        "log_id": log_id,
        "verification": verification.model_dump(),
        "controller_decision": controller_decision.model_dump(),
    }


@app.post("/api/simulate/transmit", response_model=SimulationRunResponse)
def api_simulate_transmit(req: ChannelTransmitRequest) -> SimulationRunResponse:
    """Transmit sensor reading through the rule-based Communication Channel & IntelligentAttackEngine."""
    try:
        with get_conn() as conn:
            return _attack_engine.evaluate_and_transmit(
                conn,
                device_id=req.device_id,
                water_level=req.water_level,
                force_rule=req.force_rule,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/simulate/interception-pipeline", response_model=InterceptionPipelineResponse)
def api_simulate_interception_pipeline(req: InterceptionPipelineRequest) -> InterceptionPipelineResponse:
    """Transmit reading through Communication Channel -> Attacker Interception -> Security Gateway -> Controller."""
    try:
        with get_conn() as conn:
            return _interception_engine.execute_pipeline(
                conn,
                device_id=req.device_id,
                water_level=req.water_level,
                attempted_tamper_reading=req.attempted_tamper_reading,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/simulate/session/start", response_model=SessionStartResponse)
def api_simulate_session_start(req: SessionStartRequest) -> SessionStartResponse:
    """Prepare staged sensor simulation session before attacker interception or gateway verification runs."""
    try:
        with get_conn() as conn:
            return _session_engine.start_session(conn, req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/simulate/session/{session_id}/step", response_model=SessionStepResponse)
def api_simulate_session_step(session_id: str, req: SessionStepRequest) -> SessionStepResponse:
    """Execute one staged simulation phase (`prepare_attack`, `verify_gateway`, or `full`) on the backend."""
    try:
        with get_conn() as conn:
            return _session_engine.execute_step(
                conn,
                session_id=session_id,
                step_index=req.step_index,
                phase=req.phase,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/simulate/preset")
def api_simulate_preset(req: SessionStartRequest) -> Dict[str, Any]:
    """Run an entire simulation preset sequentially on the backend and return ordered results."""
    try:
        with get_conn() as conn:
            return _session_engine.run_preset_blocking(conn, req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/simulate/run", response_model=SimulationRunResponse)
def api_simulate_run(req: SimulationRunRequest) -> SimulationRunResponse:
    try:
        with get_conn() as conn:
            return _simulator.run_simulation(conn, req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/simulate/connection-cycle", response_model=ConnectionCycleResponse)
def api_simulate_connection_cycle(
    device_id: str = Query(default="TANK-SENSOR-01"),
    water_level: Optional[float] = Query(default=None, ge=0.0, le=100.0),
) -> ConnectionCycleResponse:
    try:
        with get_conn() as conn:
            return _simulator.run_connection_cycle(conn, device_id=device_id, water_level=water_level)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/security/acknowledge")
def api_acknowledge_security_incident() -> Dict[str, Any]:
    """Acknowledge/resolve active security alert and clear transient controller block if healthy."""
    with get_conn() as conn:
        set_security_incident(conn, False, None)
        set_controller_blocked(conn, False, None)
        return _build_dashboard_payload(conn)


@app.post("/api/controller/clear-block")
def api_clear_controller_block() -> Dict[str, Any]:
    """Return controller status from BLOCKED to READY if operational and not in SAFE MODE."""
    with get_conn() as conn:
        set_controller_blocked(conn, False, None)
        return _build_dashboard_payload(conn)


@app.post("/api/system/faults")
def api_set_system_faults(req: SystemFaultControlRequest) -> Dict[str, Any]:
    """Toggle simulated gateway/verification/controller availability for fail-safe testing."""
    with get_conn() as conn:
        set_fault_controls(
            conn,
            gateway_online=req.gateway_online,
            verification_service_healthy=req.verification_service_healthy,
            controller_online=req.controller_online,
        )
        return _build_dashboard_payload(conn)


@app.post("/api/system/simulate-stale")
def api_simulate_stale_reading(req: Optional[StaleSimulationRequest] = None) -> Dict[str, Any]:
    """Age the latest accepted reading past stale_timeout_seconds to trigger SAFE MODE."""
    with get_conn() as conn:
        state = get_system_state(conn)
        age = (
            float(req.age_seconds)
            if req is not None and req.age_seconds is not None
            else float(state["stale_timeout_seconds"]) + 15.0
        )
        updated_ts = backdate_latest_accepted_reading(conn, age)
        if updated_ts is None:
            raise HTTPException(status_code=400, detail="No accepted reading exists yet to age.")
        return _build_dashboard_payload(conn)


@app.get("/api/messages")
def api_list_messages(
    decision: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> Dict[str, Any]:
    with get_conn() as conn:
        return {"messages": get_message_logs(conn, decision=decision, limit=limit)}


@app.get("/api/messages/{log_id}")
def api_get_message(log_id: int) -> Dict[str, Any]:
    with get_conn() as conn:
        item = get_message_log_by_id(conn, log_id)
        if item is None:
            raise HTTPException(status_code=404, detail=f"Message log #{log_id} not found.")
    return {"message": item}


@app.put("/api/controller/config")
def api_update_controller_config(req: ControllerConfigRequest) -> Dict[str, Any]:
    if req.low_threshold >= req.high_threshold:
        raise HTTPException(
            status_code=400,
            detail="low_threshold must be strictly less than high_threshold.",
        )
    with get_conn() as conn:
        update_system_config(
            conn=conn,
            low_threshold=req.low_threshold,
            high_threshold=req.high_threshold,
            security_mode=req.security_mode,
            stale_timeout_seconds=req.stale_timeout_seconds,
            safe_mode_policy=req.safe_mode_policy,
            channel_profile=req.channel_profile,
        )
        return _build_dashboard_payload(conn)


@app.post("/api/system/reset")
def api_reset_system() -> Dict[str, Any]:
    with get_conn() as conn:
        clear_simulation_records(conn)
        initialize_database_with_seed(conn, seed_demo_data=True)
    return {"status": "reset", "message": "Simulation reset to clean baseline with 1 verified reading."}


# ==================== PROTECTED ADMIN CONTROL CENTRE ROUTES ====================


@app.get("/api/admin/auth/status", response_model=AdminAuthStatusResponse)
def api_admin_auth_status(authorization: Optional[str] = Header(default=None)) -> AdminAuthStatusResponse:
    with get_conn() as conn:
        configured = admin_account_count(conn) > 0
        raw_token = extract_bearer_token(authorization)
        session = validate_admin_token(conn, raw_token) if raw_token else None
    return AdminAuthStatusResponse(
        admin_configured=configured,
        authenticated=session is not None,
        demo_autofill_enabled=is_demo_autofill_enabled(),
        app_env=get_app_env(),
        username=session["username"] if session else None,
        role=session["role"] if session else None,
        expires_at=session["expires_at"] if session else None,
    )


@app.get("/api/admin/auth/demo-credentials", response_model=AdminDemoCredentialsResponse)
def api_admin_demo_credentials(response: Response) -> AdminDemoCredentialsResponse:
    """Return development-only demo autofill credentials strictly when enabled in local development."""
    response.headers["Cache-Control"] = "no-store"
    if not is_demo_autofill_enabled():
        raise HTTPException(
            status_code=404,
            detail="Demo credential autofill is disabled in this environment.",
        )
    email, password = get_admin_bootstrap_credentials()
    if not email or not password:
        raise HTTPException(
            status_code=404,
            detail="Demo administrator credentials are not configured.",
        )
    return AdminDemoCredentialsResponse(
        email=email,
        password=password,
        demo_only=True,
        warning="Local hackathon demonstration account only — disabled in production.",
    )


@app.post("/api/admin/auth/setup", response_model=AdminLoginResponse)
def api_admin_setup(req: AdminSetupRequest) -> AdminLoginResponse:
    """Create initial Super Admin once when no administrator exists in SQLite."""
    with get_conn() as conn:
        try:
            created = create_initial_admin(conn, req.username, req.password)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        session = issue_admin_session(conn, username=created["username"], role=created["role"])
    return AdminLoginResponse(**session)


@app.post("/api/admin/auth/login", response_model=AdminLoginResponse)
def api_admin_login(req: AdminLoginRequest) -> AdminLoginResponse:
    identifier = (req.email or req.username or "").strip()
    if not identifier:
        raise HTTPException(status_code=422, detail="Administrator email or username is required.")
    with get_conn() as conn:
        if admin_account_count(conn) == 0:
            raise HTTPException(
                status_code=403,
                detail="Initial Super Admin account has not been created yet. Complete initial setup first.",
            )
        session = authenticate_admin(conn, identifier, req.password)
    if session is None:
        raise HTTPException(status_code=401, detail="Invalid administrator email or password.")
    return AdminLoginResponse(**session)


@app.post("/api/admin/auth/logout")
def api_admin_logout(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    raw_token = extract_bearer_token(authorization)
    if raw_token:
        with get_conn() as conn:
            revoke_admin_token(conn, raw_token)
    return {"status": "logged_out"}


@app.get("/api/admin/overview")
def api_admin_overview(
    window: str = Query(default="all", pattern=r"^(all|1h|24h|7d)$"),
    _admin: Dict[str, Any] = Depends(require_admin_user),
) -> Dict[str, Any]:
    with get_conn() as conn:
        return compute_admin_overview(conn, window=window)


@app.get("/api/admin/sensors")
def api_admin_sensors(
    window: str = Query(default="all", pattern=r"^(all|1h|24h|7d)$"),
    _admin: Dict[str, Any] = Depends(require_admin_user),
) -> Dict[str, Any]:
    with get_conn() as conn:
        intel = compute_sensor_intelligence(conn, window=window)
    return {
        "window": intel["window"],
        "thresholds": intel["thresholds"],
        "sensors": intel["sensors"],
    }


@app.get("/api/admin/sensors/{device_id}")
def api_admin_sensor_detail(
    device_id: str,
    window: str = Query(default="all", pattern=r"^(all|1h|24h|7d)$"),
    _admin: Dict[str, Any] = Depends(require_admin_user),
) -> Dict[str, Any]:
    with get_conn() as conn:
        detail = get_sensor_detail(conn, device_id=device_id, window=window)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Registered sensor '{device_id}' not found.")
    return detail


@app.put("/api/admin/sensors/{device_id}/location")
def api_admin_update_sensor_location(
    device_id: str,
    req: SensorLocationUpdateRequest,
    _admin: Dict[str, Any] = Depends(require_admin_user),
) -> Dict[str, Any]:
    if (req.latitude is None) != (req.longitude is None):
        raise HTTPException(
            status_code=400,
            detail="Both latitude and longitude must be provided together when configuring coordinates.",
        )
    with get_conn() as conn:
        updated = update_device_location(
            conn,
            device_id=device_id,
            zone=req.zone.strip() if req.zone else None,
            latitude=req.latitude,
            longitude=req.longitude,
            is_simulated_location=req.is_simulated_location,
            location_note=req.location_note.strip() if req.location_note else None,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Registered sensor '{device_id}' not found.")
        detail = get_sensor_detail(conn, device_id=device_id)
    return {"sensor": detail["sensor"] if detail else updated}


@app.post("/api/admin/sensors/demo-locations")
def api_admin_assign_demo_locations(
    _admin: Dict[str, Any] = Depends(require_admin_user),
) -> Dict[str, Any]:
    """Assign clearly-labelled simulated demo coordinates ONLY to sensors currently missing coordinates."""
    with get_conn() as conn:
        return assign_simulated_demo_locations(conn)


@app.get("/api/admin/zones")
def api_admin_zones(
    window: str = Query(default="all", pattern=r"^(all|1h|24h|7d)$"),
    _admin: Dict[str, Any] = Depends(require_admin_user),
) -> Dict[str, Any]:
    with get_conn() as conn:
        return compute_geographical_zones(conn, window=window)


@app.get("/api/admin/zones/report")
def api_admin_zone_report(
    window: str = Query(default="all", pattern=r"^(all|1h|24h|7d)$"),
    _admin: Dict[str, Any] = Depends(require_admin_user),
) -> Response:
    with get_conn() as conn:
        csv_text = export_zone_report_csv(conn, window=window)
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="hydata-zone-report-{window}.csv"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/admin/chatbot/query", response_model=AdminChatbotResponse)
def api_admin_chatbot_query(
    req: AdminChatbotRequest,
    _admin: Dict[str, Any] = Depends(require_admin_user),
) -> AdminChatbotResponse:
    with get_conn() as conn:
        return answer_admin_question(conn, question=req.question, context=req.context)
