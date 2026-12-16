"""SIP Calls Search, Ladder Diagram, RCA, and AI Copilot Endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import Settings, get_settings
from app.db.models import DiameterSession, ProtocolEvent, SipCall
from app.db.session import get_db
from app.engines.copilot_engine import answer_copilot_question
from app.engines.ladder_generator import generate_ladder_diagram
from app.engines.state_failure import EventSnapshot
from app.schemas.domain import (
    CallState,
    ComplianceViolation,
    CopilotAskRequest,
    CopilotAskResponse,
    DiameterSessionOut,
    NetworkFunction,
    ProtocolEventOut,
    RootCauseOut,
    SipCallDetail,
    SipCallSummary,
)
from app.search.es_client import TelecomSearchClient

router = APIRouter(prefix="/calls", tags=["SIP Calls & AI Copilot"])


@router.get("", response_model=list[SipCallSummary])
async def search_calls(
    q: str | None = Query(default=None, description="Search Call-ID, MSISDN, IMPU, IMPI, or Diameter Session-ID"),
    capture_id: uuid.UUID | None = None,
    call_state: CallState | None = None,
    failure_node: NetworkFunction | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> list[SipCallSummary]:
    """Full-text & structured search across indexed IMS calls (ES primary, PG fallback)."""
    stmt = select(SipCall)

    if q and settings.elasticsearch_enabled:
        es = TelecomSearchClient(settings)
        es_ids = await es.search_call_ids(
            query=q,
            capture_id=str(capture_id) if capture_id else None,
            call_state=call_state.value if call_state else None,
            failure_node=failure_node.value if failure_node else None,
            limit=limit,
        )
        if es_ids is not None:
            if not es_ids:
                return []
            uuid_ids = [uuid.UUID(i) for i in es_ids]
            rows = (await db.execute(select(SipCall).where(SipCall.id.in_(uuid_ids)))).scalars().all()
            order_map = {uid: idx for idx, uid in enumerate(uuid_ids)}
            rows.sort(key=lambda r: order_map.get(r.id, 9999))
            return [SipCallSummary.model_validate(r) for r in rows]

    # PostgreSQL fallback / direct filter query
    if capture_id:
        stmt = stmt.where(SipCall.capture_id == capture_id)
    if call_state:
        stmt = stmt.where(SipCall.call_state == call_state)
    if failure_node:
        stmt = stmt.where(SipCall.failure_node == failure_node)
    if q:
        pattern = f"%{q}%"
        diam_subq = select(DiameterSession.sip_call_id).where(DiameterSession.session_id.ilike(pattern))
        stmt = stmt.where(
            or_(
                SipCall.call_id.ilike(pattern),
                SipCall.caller_msisdn.ilike(pattern),
                SipCall.callee_msisdn.ilike(pattern),
                SipCall.impu.ilike(pattern),
                SipCall.impi.ilike(pattern),
                SipCall.id.in_(diam_subq),
            )
        )

    stmt = stmt.order_by(desc(SipCall.created_at)).offset(offset).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [SipCallSummary.model_validate(r) for r in rows]


async def _load_call_detail(call_db_id: uuid.UUID, db: AsyncSession) -> SipCallDetail:
    stmt = (
        select(SipCall)
        .where(SipCall.id == call_db_id)
        .options(
            selectinload(SipCall.root_cause),
            selectinload(SipCall.diameter_sessions),
        )
    )
    call_row = (await db.execute(stmt)).scalar_one_or_none()
    if call_row is None:
        raise HTTPException(status_code=404, detail="SIP call not found")

    # Fetch ordered SIP + correlated Diameter events
    diam_ids = [d.session_id for d in call_row.diameter_sessions]
    ev_stmt = select(ProtocolEvent).where(ProtocolEvent.capture_id == call_row.capture_id)
    if diam_ids:
        ev_stmt = ev_stmt.where(
            or_(
                ProtocolEvent.sip_call_id == call_row.id,
                ProtocolEvent.diam_session_id.in_(diam_ids),
            )
        )
    else:
        ev_stmt = ev_stmt.where(ProtocolEvent.sip_call_id == call_row.id)

    events = (await db.execute(ev_stmt.order_by(ProtocolEvent.frame_number))).scalars().all()

    snapshots = [
        EventSnapshot(
            frame_number=e.frame_number,
            protocol=e.protocol,
            src_ip=e.src_ip,
            dst_ip=e.dst_ip,
            src_nf=e.src_nf,
            dst_nf=e.dst_nf,
            src_node_name=e.src_node_name or e.src_nf.value,
            dst_node_name=e.dst_node_name or e.dst_nf.value,
            method_or_cmd=e.method_or_cmd,
            response_code=e.response_code,
            cseq=e.cseq,
            is_request=e.is_request,
            is_error=e.is_error,
            summary=e.summary,
            headers=e.headers or {},
        )
        for e in events
    ]
    # Attach timestamps safely onto snapshots for ladder generation
    for snap, ev in zip(snapshots, events):
        snap.timestamp = ev.timestamp  # type: ignore[attr-defined]
        snap.rel_time_ms = ev.rel_time_ms  # type: ignore[attr-defined]

    ladder = generate_ladder_diagram(
        call_id=call_row.call_id,
        events=snapshots,
        failure_node=call_row.failure_node,
        failure_node_name=call_row.failure_node_name,
        failure_packet_number=call_row.failure_packet_number,
    )

    rca_out: RootCauseOut | None = None
    if call_row.root_cause:
        rc = call_row.root_cause
        rca_out = RootCauseOut(
            failure_node=rc.failure_node,
            failure_node_name=rc.failure_node_name,
            failure_reason=rc.failure_reason,
            summary=rc.summary,
            likely_causes=rc.likely_causes or [],
            evidence_packets=rc.evidence_packets or [],
            compliance_violations=[ComplianceViolation(**v) for v in (rc.compliance_violations or [])],
            recommended_checks=rc.recommended_checks or [],
            confidence_score=float(rc.confidence_score),
        )

    return SipCallDetail(
        id=call_row.id,
        capture_id=call_row.capture_id,
        call_id=call_row.call_id,
        procedure_type=call_row.procedure_type,
        caller_uri=call_row.caller_uri,
        callee_uri=call_row.callee_uri,
        caller_msisdn=call_row.caller_msisdn,
        callee_msisdn=call_row.callee_msisdn,
        impu=call_row.impu,
        impi=call_row.impi,
        initial_method=call_row.initial_method,
        final_response_code=call_row.final_response_code,
        final_reason_phrase=call_row.final_reason_phrase,
        call_state=call_row.call_state,
        failure_node=call_row.failure_node,
        failure_node_name=call_row.failure_node_name,
        failure_packet_number=call_row.failure_packet_number,
        start_time=call_row.start_time,
        end_time=call_row.end_time,
        duration_ms=call_row.duration_ms,
        packet_count=call_row.packet_count,
        has_media_rtp=call_row.has_media_rtp,
        compliance_score=call_row.compliance_score,
        source_ip=call_row.source_ip,
        destination_ip=call_row.destination_ip,
        q850_cause=call_row.q850_cause,
        failure_node_ip=call_row.failure_node_ip,
        metadata=call_row.extra_metadata or {},
        events=[ProtocolEventOut.model_validate(e) for e in events],
        diameter_sessions=[DiameterSessionOut.model_validate(d) for d in call_row.diameter_sessions],
        root_cause=rca_out,
        ladder=ladder,
    )


@router.get("/{call_db_id}", response_model=SipCallDetail)
async def get_call_detail(call_db_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> SipCallDetail:
    """Get complete SIP call trace, ladder diagram, Diameter correlations, 3GPP compliance, and RCA."""
    return await _load_call_detail(call_db_id, db)


@router.post("/{call_db_id}/copilot", response_model=CopilotAskResponse)
async def ask_ai_copilot(
    call_db_id: uuid.UUID,
    payload: CopilotAskRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> CopilotAskResponse:
    """Ask IMS Copilot natural-language troubleshooting questions about a specific call."""
    detail = await _load_call_detail(call_db_id, db)
    return await answer_copilot_question(detail, payload.question, payload.history, settings)
