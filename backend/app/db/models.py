"""SQLAlchemy 2.0 ORM models matching the PostgreSQL IMS Copilot schema."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Double,
    Enum as SAEnum,
    ForeignKey,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.schemas.domain import CallState, CaptureStatus, NetworkFunction


class Base(DeclarativeBase):
    pass


def _enum_values(enum_cls):
    return [e.value for e in enum_cls]


class Capture(Base):
    __tablename__ = "captures"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    file_format: Mapped[str] = mapped_column(String(16), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    storage_path: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[CaptureStatus] = mapped_column(
        SAEnum(CaptureStatus, name="capture_status_enum", values_callable=_enum_values, create_type=False),
        nullable=False,
        default=CaptureStatus.UPLOADING,
    )
    progress_pct: Mapped[float] = mapped_column(Numeric(5, 2), nullable=False, default=0.0)
    total_packets: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    total_sip_calls: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    total_diameter_sessions: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    failed_calls: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    uploaded_by: Mapped[str] = mapped_column(String(128), nullable=False, default="noc-engineer")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    sip_calls: Mapped[list["SipCall"]] = relationship(back_populates="capture", cascade="all, delete-orphan")


class UploadSession(Base):
    __tablename__ = "upload_sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    capture_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("captures.id", ondelete="CASCADE"), nullable=False
    )
    total_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    chunk_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    total_chunks: Mapped[int] = mapped_column(Integer, nullable=False)
    received_chunks: Mapped[list[int]] = mapped_column(ARRAY(Integer), nullable=False, default=list)
    bytes_received: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class NetworkElement(Base):
    __tablename__ = "network_elements"
    __table_args__ = (UniqueConstraint("ip_address", "port", "nf_type"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    nf_type: Mapped[NetworkFunction] = mapped_column(
        SAEnum(NetworkFunction, name="network_function_enum", values_callable=_enum_values, create_type=False),
        nullable=False,
    )
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fqdn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    diameter_host: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    diameter_realm: Mapped[str | None] = mapped_column(String(255), nullable=True)
    site: Mapped[str | None] = mapped_column(String(128), default="core-dc-1")
    vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_auto_discovered: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SipCall(Base):
    __tablename__ = "sip_calls"
    __table_args__ = (UniqueConstraint("capture_id", "call_id"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    capture_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("captures.id", ondelete="CASCADE"), nullable=False
    )
    call_id: Mapped[str] = mapped_column(String(512), nullable=False)
    procedure_type: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN")
    caller_uri: Mapped[str | None] = mapped_column(String(512), nullable=True)
    callee_uri: Mapped[str | None] = mapped_column(String(512), nullable=True)
    caller_msisdn: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    callee_msisdn: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    impu: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    impi: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    initial_method: Mapped[str] = mapped_column(String(32), nullable=False)
    final_response_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    final_reason_phrase: Mapped[str | None] = mapped_column(String(255), nullable=True)
    q850_cause: Mapped[int | None] = mapped_column(Integer, nullable=True)
    call_state: Mapped[CallState] = mapped_column(
        SAEnum(CallState, name="call_state_enum", values_callable=_enum_values, create_type=False),
        nullable=False,
        default=CallState.INCOMPLETE,
    )
    failure_node: Mapped[NetworkFunction | None] = mapped_column(
        SAEnum(NetworkFunction, name="network_function_enum", values_callable=_enum_values, create_type=False),
        nullable=True,
    )
    failure_node_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    failure_node_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    failure_packet_number: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    start_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Double, default=0.0)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    has_media_rtp: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    compliance_score: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    ladder_ascii: Mapped[str | None] = mapped_column(Text, nullable=True)
    extra_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    capture: Mapped["Capture"] = relationship(back_populates="sip_calls")
    events: Mapped[list["ProtocolEvent"]] = relationship(back_populates="sip_call")
    diameter_sessions: Mapped[list["DiameterSession"]] = relationship(back_populates="sip_call")
    root_cause: Mapped["RootCauseAnalysis | None"] = relationship(
        back_populates="sip_call", uselist=False, cascade="all, delete-orphan"
    )


class DiameterSession(Base):
    __tablename__ = "diameter_sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    capture_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("captures.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sip_call_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sip_calls.id", ondelete="SET NULL"), nullable=True, index=True
    )
    session_id: Mapped[str] = mapped_column(String(512), nullable=False)
    application_id: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    interface_name: Mapped[str] = mapped_column(String(16), nullable=False, default="Cx")
    command_code: Mapped[int] = mapped_column(Integer, nullable=False)
    command_abbrev: Mapped[str] = mapped_column(String(16), nullable=False)
    origin_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    destination_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    origin_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    public_identity: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    user_name: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    framed_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    experimental_result_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_error: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    request_frame: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    answer_frame: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    start_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Double, nullable=True)
    correlation_method: Mapped[str | None] = mapped_column(String(64), nullable=True)
    correlation_confidence: Mapped[float | None] = mapped_column(Numeric(4, 2), default=0.0)
    avp_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    sip_call: Mapped["SipCall | None"] = relationship(back_populates="diameter_sessions")


class ProtocolEvent(Base):
    __tablename__ = "protocol_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    capture_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("captures.id", ondelete="CASCADE"), nullable=False
    )
    sip_call_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sip_calls.id", ondelete="SET NULL"), nullable=True
    )
    diameter_session_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("diameter_sessions.id", ondelete="SET NULL"), nullable=True
    )
    frame_number: Mapped[int] = mapped_column(BigInteger, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    rel_time_ms: Mapped[float] = mapped_column(Double, nullable=False, default=0.0)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False)
    transport: Mapped[str | None] = mapped_column(String(16), nullable=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    src_nf: Mapped[NetworkFunction] = mapped_column(
        SAEnum(NetworkFunction, name="network_function_enum", values_callable=_enum_values, create_type=False),
        nullable=False,
        default=NetworkFunction.UNKNOWN,
    )
    dst_nf: Mapped[NetworkFunction] = mapped_column(
        SAEnum(NetworkFunction, name="network_function_enum", values_callable=_enum_values, create_type=False),
        nullable=False,
        default=NetworkFunction.UNKNOWN,
    )
    src_node_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    dst_node_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    call_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    diam_session_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    method_or_cmd: Mapped[str | None] = mapped_column(String(64), nullable=True)
    response_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cseq: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_request: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_error: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    packet_len: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    headers: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    sip_call: Mapped["SipCall | None"] = relationship(back_populates="events")


class RootCauseAnalysis(Base):
    __tablename__ = "root_cause_analysis"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    capture_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("captures.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sip_call_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sip_calls.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    failure_node: Mapped[NetworkFunction | None] = mapped_column(
        SAEnum(NetworkFunction, name="network_function_enum", values_callable=_enum_values, create_type=False),
        nullable=True,
    )
    failure_node_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    failure_reason: Mapped[str] = mapped_column(String(512), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    likely_causes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    evidence_packets: Mapped[list[int]] = mapped_column(JSONB, nullable=False, default=list)
    compliance_violations: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    recommended_checks: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    confidence_score: Mapped[float] = mapped_column(Numeric(4, 2), nullable=False, default=0.90)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    sip_call: Mapped["SipCall"] = relationship(back_populates="root_cause")
