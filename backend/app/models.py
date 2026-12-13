from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


SecurityMode = Literal["experimental", "standard_optional"]
CheckStatus = Literal["PASS", "FAIL"]
OverallDecision = Literal["ACCEPTED", "REJECTED"]
DeviceStatus = Literal["ONLINE", "DISCONNECTED", "REVOKED"]
MotorState = Literal["ON", "OFF"]
SecurityStatusType = Literal["ACTIVE", "ALERT", "DEGRADED", "OFFLINE"]
ControllerStatusType = Literal["READY", "PROCESSING", "BLOCKED", "SAFE MODE", "OFFLINE"]
SafeModePolicy = Literal["FORCE_OFF", "HOLD_LAST", "FORCE_ON"]
ChannelProfile = Literal["AUTO_EVENT_ENGINE", "CLEAN_CHANNEL"]
EventSourceType = Literal["SIMULATED_ATTACK_ENGINE", "SIMULATED_NORMAL_SENSOR", "EXTERNAL_API"]
AuthConfigMode = Literal["registered", "unregistered", "spoofed"]
EncryptionConfigMode = Literal["protected", "unprotected"]
IntegrityConfigMode = Literal["original", "tampered"]
ScenarioType = Literal[
    "normal",
    "fake_device",
    "spoofed_device",
    "unprotected",
    "modified_reading",
    "replay",
    "combined",
    "connection_interruption",
    "auto_channel",
    "custom",
    "manual",
]


class ProtectionInfo(BaseModel):
    mode: str
    encoding: str = "hex"
    nonce: str
    protected_payload: str
    key_scope: Literal["device", "network_channel"] = "device"
    declared_encrypted: Optional[bool] = None


class AuthInfo(BaseModel):
    cred_ref: str
    scheme: str
    auth_tag: str


class IntegrityInfo(BaseModel):
    scheme: str
    scope: str = "canonical_payload_and_ciphertext"
    key_scope: Literal["device", "network_channel"] = "device"
    integrity_tag: str


class HydataPacket(BaseModel):
    protocol_version: str
    security_mode: str
    device_id: str
    message_id: str
    sequence_number: int
    sent_at_ms: int
    reading_type: str = "water_level_pct"
    protection_info: ProtectionInfo
    auth_info: AuthInfo
    integrity_info: IntegrityInfo


class SecurityCheckDetail(BaseModel):
    status: CheckStatus
    detail: str


class GatewayVerificationResult(BaseModel):
    message_id: str
    device_id: str
    sequence_number: int
    security_mode: str
    authentication: SecurityCheckDetail
    encryption: SecurityCheckDetail
    integrity: SecurityCheckDetail
    replay_check: SecurityCheckDetail
    overall_decision: OverallDecision
    failed_checks: List[str] = Field(default_factory=list)
    rejection_reason: Optional[str] = None
    recovered_reading: Optional[float] = None


class ControllerDecision(BaseModel):
    executed: bool
    controller_status: ControllerStatusType = "READY"
    previous_motor_state: MotorState
    new_motor_state: MotorState
    accepted_water_level: Optional[float] = None
    reason: str


class SimulationRunRequest(BaseModel):
    device_id: str = "TANK-SENSOR-01"
    water_level: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    modified_water_level: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    scenario: ScenarioType = "normal"
    auth_mode: Optional[AuthConfigMode] = None
    encryption_mode: Optional[EncryptionConfigMode] = None
    integrity_mode: Optional[IntegrityConfigMode] = None
    declared_encrypted_spoof: bool = True


class SimulationRunResponse(BaseModel):
    log_id: Optional[int] = None
    scenario: ScenarioType
    transport_delivered: bool
    event_source: EventSourceType = "SIMULATED_NORMAL_SENSOR"
    attack_rule_id: Optional[str] = None
    attack_event_type: Optional[str] = None
    event_summary: Optional[str] = None
    original_reading: Optional[float] = None
    tampered_reading_target: Optional[float] = None
    sensor_generated_packet: Optional[HydataPacket] = None
    wire_packet: Optional[HydataPacket] = None
    gateway_received_packet: Optional[HydataPacket] = None
    verification: Optional[GatewayVerificationResult] = None
    controller_decision: ControllerDecision
    notes: str


class ChannelTransmitRequest(BaseModel):
    device_id: str = "TANK-SENSOR-01"
    water_level: float = Field(..., ge=0.0, le=100.0)
    force_rule: Optional[
        Literal[
            "R1_IDENTITY_ANOMALY",
            "R2_MISSING_PROTECTION",
            "R3_TRANSIT_MODIFICATION",
            "R4_REPLAY",
            "R5_NORMAL",
        ]
    ] = None


class InterceptionPipelineRequest(BaseModel):
    device_id: str = "TANK-SENSOR-01"
    water_level: float = Field(..., ge=0.0, le=100.0)
    attempted_tamper_reading: Optional[float] = Field(default=None, ge=0.0, le=100.0)


class AttackerProbeResult(BaseModel):
    category: Literal[
        "authentication_impersonation",
        "encryption_interception",
        "integrity_modification",
        "replay_attack",
    ]
    code: Literal["AUTH", "ENC", "INT", "REPLAY"]
    title: str
    device_involved: str
    target_device_id: str
    attempted_action: str
    original_value: Optional[float] = None
    attempted_value: Optional[float] = None
    wire_preview: Optional[str] = None
    plaintext_accessible: Optional[bool] = None
    verification_result: Optional[GatewayVerificationResult] = None
    gateway_decision: str
    failed_checks: List[str] = Field(default_factory=list)
    prevented_or_blocked: bool = True
    status_label: str
    detail: str
    log_id: Optional[int] = None
    timestamp: str
    original_packet_snapshot: Optional[Dict[str, Any]] = None
    intercepted_packet_snapshot: Optional[Dict[str, Any]] = None
    modified_packet_snapshot: Optional[Dict[str, Any]] = None


class InterceptionPipelineResponse(BaseModel):
    run_id: Optional[int] = None
    device_id: str
    transport_delivered: bool = True
    original_reading: float
    attempted_tamper_reading: float
    original_log_id: Optional[int] = None
    original_packet: Optional[HydataPacket] = None
    original_verification: Optional[GatewayVerificationResult] = None
    controller_decision: ControllerDecision
    probes: List[AttackerProbeResult] = Field(default_factory=list)
    security_status: SecurityStatusType
    controller_status: ControllerStatusType
    pump_status: MotorState
    summary: Dict[str, Any] = Field(default_factory=dict)
    created_at: str


class DeviceRegisterRequest(BaseModel):
    device_id: str = Field(..., min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_-]+$")
    device_name: str = Field(..., min_length=2, max_length=80)
    tank_id: str = Field(default="SMART-TANK-A", min_length=2, max_length=40)


class DeviceConnectionRequest(BaseModel):
    status: Literal["ONLINE", "DISCONNECTED"]


class ControllerConfigRequest(BaseModel):
    low_threshold: float = Field(..., ge=0.0, le=99.0)
    high_threshold: float = Field(..., ge=1.0, le=100.0)
    security_mode: SecurityMode = "experimental"
    stale_timeout_seconds: float = Field(default=120.0, ge=5.0, le=86400.0)
    safe_mode_policy: SafeModePolicy = "FORCE_OFF"
    channel_profile: ChannelProfile = "AUTO_EVENT_ENGINE"


class SystemFaultControlRequest(BaseModel):
    gateway_online: Optional[bool] = None
    verification_service_healthy: Optional[bool] = None
    controller_online: Optional[bool] = None


class StaleSimulationRequest(BaseModel):
    age_seconds: Optional[float] = Field(default=None, ge=1.0, le=86400.0)


class ConnectionCycleResponse(BaseModel):
    device_id: str
    steps: List[Dict[str, Any]]
    final_device_status: DeviceStatus
    verification: Optional[GatewayVerificationResult] = None
    controller_decision: ControllerDecision


SimulationPresetType = Literal[
    "normal_transmission",
    "automatic_attack_sequence",
    "custom_attack",
]
CustomAttackType = Literal[
    "authentication_attack",
    "encryption_attack",
    "integrity_attack",
    "replay_attack",
]


class SessionStartRequest(BaseModel):
    device_id: str = "TANK-SENSOR-01"
    water_level: float = Field(..., ge=0.0, le=100.0)
    preset: SimulationPresetType = "automatic_attack_sequence"
    custom_attack_type: Optional[CustomAttackType] = None
    attempted_tamper_reading: Optional[float] = Field(default=None, ge=0.0, le=100.0)


class SessionStepDescriptor(BaseModel):
    index: int
    step_id: str
    kind: str
    title: str
    actor_label: str
    description: str


class SessionStartResponse(BaseModel):
    session_id: str
    preset: SimulationPresetType
    custom_attack_type: Optional[CustomAttackType] = None
    device_id: str
    device_status: DeviceStatus
    original_reading: float
    attempted_tamper_reading: float
    message_id: str
    sequence_number: int
    protection_mode: str
    wire_preview: str
    steps: List[SessionStepDescriptor] = Field(default_factory=list)
    sensor_stage: Dict[str, Any] = Field(default_factory=dict)
    transmission_stage: Dict[str, Any] = Field(default_factory=dict)
    created_at: str


class SessionStepRequest(BaseModel):
    step_index: int = Field(..., ge=0)
    phase: Literal["prepare_attack", "verify_gateway", "full"] = "full"


class SessionStepResponse(BaseModel):
    session_id: str
    step_index: int
    step_id: str
    kind: str
    phase: str
    title: str
    attacker_active: bool
    attacker_succeeded: bool = False
    attacker_actor: Optional[str] = None
    attempted_operation: str
    original_reading: float
    attempted_value: Optional[float] = None
    wire_preview: Optional[str] = None
    plaintext_accessible: Optional[bool] = None
    probe_result: Optional[AttackerProbeResult] = None
    verification: Optional[GatewayVerificationResult] = None
    controller_decision: Optional[ControllerDecision] = None
    log_id: Optional[int] = None
    security_status: SecurityStatusType
    controller_status: ControllerStatusType
    pump_status: MotorState
    event_trace: Dict[str, Any] = Field(default_factory=dict)
    completed: bool = False
    session_summary: Optional[Dict[str, Any]] = None
    interception_run: Optional[InterceptionPipelineResponse] = None


# ==================== ADMIN CONTROL CENTRE MODELS ====================

RiskLevelType = Literal["HEALTHY", "ATTENTION", "HIGH_RISK", "INSUFFICIENT_DATA"]


class AdminSetupRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=120, pattern=r"^[A-Za-z0-9_.@+-]+$")
    password: str = Field(..., min_length=8, max_length=128)


class AdminLoginRequest(BaseModel):
    username: Optional[str] = Field(default=None, min_length=1, max_length=120)
    email: Optional[str] = Field(default=None, min_length=1, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)


class AdminAuthStatusResponse(BaseModel):
    admin_configured: bool
    authenticated: bool
    demo_autofill_enabled: bool = False
    app_env: str = "development"
    username: Optional[str] = None
    role: Optional[str] = None
    expires_at: Optional[str] = None


class AdminDemoCredentialsResponse(BaseModel):
    email: str
    password: str
    demo_only: bool = True
    warning: str


class AdminLoginResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    username: str
    role: str
    expires_at: str


class SensorLocationUpdateRequest(BaseModel):
    zone: Optional[str] = Field(default=None, max_length=64)
    latitude: Optional[float] = Field(default=None, ge=-90.0, le=90.0)
    longitude: Optional[float] = Field(default=None, ge=-180.0, le=180.0)
    is_simulated_location: bool = True
    location_note: Optional[str] = Field(default=None, max_length=160)


class AdminChatbotRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=500)
    context: Dict[str, Any] = Field(default_factory=dict)


class AdminChatbotResponse(BaseModel):
    answer: str
    intent: str
    supported: bool = True
    data_points: Dict[str, Any] = Field(default_factory=dict)
    references: List[Dict[str, Any]] = Field(default_factory=list)
    updated_context: Dict[str, Any] = Field(default_factory=dict)
    read_only_enforced: bool = True


