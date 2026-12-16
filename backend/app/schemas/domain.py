"""Shared domain enumerations and Pydantic schemas for IMS Copilot."""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class NetworkFunction(str, Enum):
    UE = "UE"
    P_CSCF = "P-CSCF"
    I_CSCF = "I-CSCF"
    S_CSCF = "S-CSCF"
    E_CSCF = "E-CSCF"
    BGCF = "BGCF"
    MGCF = "MGCF"
    TAS = "TAS"
    SBC = "SBC"
    MRF = "MRF"
    PCRF = "PCRF"
    PCF = "PCF"
    HSS = "HSS"
    UDM = "UDM"
    UDR = "UDR"
    SMF = "SMF"
    AMF = "AMF"
    IMS_AS = "IMS_AS"
    DNS = "DNS"
    UNKNOWN = "UNKNOWN"


class SupportedProtocol(str, Enum):
    SIP = "SIP"
    DIAMETER = "Diameter"
    RTP = "RTP"
    RTCP = "RTCP"
    DNS = "DNS"
    SCTP = "SCTP"
    HTTP2 = "HTTP2"
    TLS = "TLS"
    TCP = "TCP"
    UDP = "UDP"


class IMSProcedure(str, Enum):
    IMS_REGISTRATION = "IMS Registration"
    MO_VOICE_CALL = "MO Voice Call"
    MT_VOICE_CALL = "MT Voice Call"
    EMERGENCY_CALL = "Emergency Call"
    CONFERENCE_CALL = "Conference Call"
    CALL_TRANSFER = "Call Transfer"
    CALL_HOLD = "Call Hold"
    CALL_RESUME = "Call Resume"
    VOLTE = "VoLTE"
    VOWIFI = "VoWiFi"
    SRVCC = "SRVCC"
    SMS_OVER_IMS = "SMS over IMS"
    OPTIONS_KEEPALIVE = "OPTIONS Keepalive"
    PRESENCE = "Presence"
    MSRP = "Message Session Relay"
    UNKNOWN = "UNKNOWN"


class CallState(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    INCOMPLETE = "INCOMPLETE"
    CANCELLED = "CANCELLED"
    BUSY = "BUSY"
    USER_NOT_FOUND = "USER_NOT_FOUND"
    TIMEOUT = "TIMEOUT"
    DECLINED = "DECLINED"


class CaptureStatus(str, Enum):
    UPLOADING = "UPLOADING"
    QUEUED = "QUEUED"
    PARSING = "PARSING"
    CORRELATING = "CORRELATING"
    ANALYZING = "ANALYZING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


# --- API Request / Response Schemas ---


class UploadInitRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=512)
    total_size_bytes: int = Field(..., gt=0)
    chunk_size_bytes: int = Field(default=32 * 1024 * 1024, gt=0)
    uploaded_by: str = "noc-engineer"


class UploadInitResponse(BaseModel):
    upload_id: UUID
    capture_id: UUID
    chunk_size_bytes: int
    total_chunks: int
    status: CaptureStatus


class UploadChunkResponse(BaseModel):
    upload_id: UUID
    capture_id: UUID
    chunk_index: int
    bytes_received: int
    total_size_bytes: int
    received_chunks_count: int
    total_chunks: int


class UploadCompleteRequest(BaseModel):
    sha256: str | None = None


class CaptureSummary(BaseModel):
    id: UUID
    filename: str
    file_format: str
    file_size_bytes: int
    status: CaptureStatus
    progress_pct: float
    total_packets: int
    total_sip_calls: int
    total_diameter_sessions: int
    failed_calls: int
    error_message: str | None = None
    uploaded_by: str
    created_at: datetime
    completed_at: datetime | None = None

    model_config = {"from_attributes": True}


class NetworkElementCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    nf_type: NetworkFunction
    ip_address: str
    port: int | None = None
    fqdn: str | None = None
    diameter_host: str | None = None
    diameter_realm: str | None = None
    site: str = "core-dc-1"
    vendor: str | None = None
    description: str | None = None


class NetworkElementOut(NetworkElementCreate):
    id: UUID
    is_auto_discovered: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class ProtocolEventOut(BaseModel):
    id: int
    frame_number: int
    timestamp: datetime
    rel_time_ms: float
    protocol: str
    transport: str | None = None
    src_ip: str
    src_port: int | None = None
    dst_ip: str
    dst_port: int | None = None
    src_nf: NetworkFunction
    dst_nf: NetworkFunction
    src_node_name: str | None = None
    dst_node_name: str | None = None
    call_id: str | None = None
    diam_session_id: str | None = None
    method_or_cmd: str | None = None
    response_code: int | None = None
    cseq: str | None = None
    is_request: bool
    is_error: bool
    summary: str
    headers: dict[str, Any] = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class DiameterSessionOut(BaseModel):
    id: UUID
    session_id: str
    application_id: int
    interface_name: str
    command_code: int
    command_abbrev: str
    origin_host: str | None = None
    destination_host: str | None = None
    origin_ip: str | None = None
    destination_ip: str | None = None
    public_identity: str | None = None
    user_name: str | None = None
    result_code: int | None = None
    experimental_result_code: int | None = None
    result_name: str | None = None
    is_error: bool
    request_frame: int | None = None
    answer_frame: int | None = None
    latency_ms: float | None = None
    correlation_method: str | None = None
    correlation_confidence: float | None = None

    model_config = {"from_attributes": True}


class ComplianceViolation(BaseModel):
    rule_id: str
    spec_reference: str  # e.g., "3GPP TS 24.229 Section 5.4.3.2"
    severity: str        # CRITICAL, HIGH, MEDIUM, LOW
    title: str
    description: str
    frame_number: int | None = None
    node: str | None = None


class RootCauseOut(BaseModel):
    failure_node: NetworkFunction | None = None
    failure_node_name: str | None = None
    failure_reason: str
    summary: str
    likely_causes: list[str]
    evidence_packets: list[int]
    compliance_violations: list[ComplianceViolation]
    recommended_checks: list[str]
    confidence_score: float


class LadderActor(BaseModel):
    id: str
    label: str
    nf_type: NetworkFunction
    ip_address: str | None = None


class LadderStep(BaseModel):
    sequence: int
    frame_number: int
    timestamp: datetime
    rel_time_ms: float
    protocol: str
    from_actor: str
    to_actor: str
    label: str
    detail: str
    is_request: bool
    is_error: bool
    response_code: int | None = None


class LadderDiagram(BaseModel):
    call_id: str
    actors: list[LadderActor]
    steps: list[LadderStep]
    failure_node: str | None = None
    failure_label: str | None = None
    ascii_diagram: str
    mermaid_diagram: str


class SipCallSummary(BaseModel):
    id: UUID
    capture_id: UUID
    call_id: str
    procedure_type: str
    caller_uri: str | None = None
    callee_uri: str | None = None
    caller_msisdn: str | None = None
    callee_msisdn: str | None = None
    impu: str | None = None
    impi: str | None = None
    initial_method: str
    final_response_code: int | None = None
    final_reason_phrase: str | None = None
    call_state: CallState
    failure_node: NetworkFunction | None = None
    failure_node_name: str | None = None
    failure_packet_number: int | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    duration_ms: float | None = None
    packet_count: int
    has_media_rtp: bool
    compliance_score: int

    model_config = {"from_attributes": True}


class SipCallDetail(SipCallSummary):
    source_ip: str | None = None
    destination_ip: str | None = None
    q850_cause: int | None = None
    failure_node_ip: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    events: list[ProtocolEventOut] = Field(default_factory=list)
    diameter_sessions: list[DiameterSessionOut] = Field(default_factory=list)
    root_cause: RootCauseOut | None = None
    ladder: LadderDiagram | None = None


class CopilotMessage(BaseModel):
    role: str = Field(..., pattern="^(user|assistant)$")
    content: str


class CopilotAskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    history: list[CopilotMessage] = Field(default_factory=list)


class CopilotAskResponse(BaseModel):
    answer: str
    failure_node: str | None = None
    reason: str | None = None
    evidence_packets: list[int] = Field(default_factory=list)
    recommended_checks: list[str] = Field(default_factory=list)
    compliance_references: list[str] = Field(default_factory=list)
    provider: str = "deterministic-telecom-engine"
