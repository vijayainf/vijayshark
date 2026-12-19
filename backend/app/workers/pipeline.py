"""Streaming PCAP -> SIP/Diameter Session Builder -> Correlation -> RCA Pipeline."""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import (
    Capture,
    DiameterSession,
    NetworkElement,
    ProtocolEvent,
    RootCauseAnalysis,
    SipCall,
)
from app.engines.compliance_engine import evaluate_3gpp_compliance
from app.engines.diameter_correlator import (
    DiameterTxCandidate,
    SipCallCandidate,
    correlate_diameter_sessions,
)
from app.engines.ladder_generator import generate_ladder_diagram
from app.engines.rca_engine import build_root_cause_analysis
from app.engines.state_failure import EventSnapshot, detect_failure_point
from app.parsers.diameter_parser import ParsedDiameterMessage, parse_diameter_fields
from app.parsers.nf_resolver import NetworkElementResolver
from app.parsers.sip_parser import ParsedSipMessage, classify_ims_procedure, parse_sip_fields
from app.parsers.tshark_stream import RawPacketRecord, stream_pcap_packets
from app.schemas.domain import CaptureStatus, NetworkFunction
from app.search.es_client import TelecomSearchClient

logger = structlog.get_logger(__name__)


@dataclass(slots=True)
class SipCallAccumulator:
    call_id: str
    icid_value: str | None = None
    db_id: uuid.UUID = field(default_factory=uuid.uuid4)
    call_ids: set[str] = field(default_factory=set)
    cseqs: list[str] = field(default_factory=list)
    messages: list[ParsedSipMessage] = field(default_factory=list)
    events: list[EventSnapshot] = field(default_factory=list)
    node_ips: set[str] = field(default_factory=set)
    src_nfs: list[str] = field(default_factory=list)
    caller_uri: str | None = None
    callee_uri: str | None = None
    caller_msisdn: str | None = None
    callee_msisdn: str | None = None
    impu: str | None = None
    impi: str | None = None
    initial_method: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    q850_cause: int | None = None
    contact: str | None = None
    p_ani: str | None = None
    record_route: str | None = None
    via: str | None = None
    expires: str | None = None
    p_charging_vector: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    has_media_rtp: bool = False


@dataclass(slots=True)
class DiamAccumulator:
    session_id: str
    command_code: int
    application_id: int
    interface_name: str
    command_abbrev: str
    origin_host: str | None = None
    destination_host: str | None = None
    origin_ip: str | None = None
    destination_ip: str | None = None
    public_identity: str | None = None
    user_name: str | None = None
    framed_ip: str | None = None
    result_code: int | None = None
    experimental_result_code: int | None = None
    result_name: str | None = None
    is_error: bool = False
    request_frame: int | None = None
    answer_frame: int | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    avp_summary: dict[str, Any] = field(default_factory=dict)
    events: list[EventSnapshot] = field(default_factory=list)


def process_capture_streaming(capture_id: uuid.UUID, db: Session, settings: Settings) -> None:
    """Stream a PCAP/PCAPNG capture through TShark -T fields and run all IMS engines."""
    capture = db.get(Capture, capture_id)
    if capture is None:
        raise ValueError(f"Capture {capture_id} not found")

    pcap_path = Path(capture.storage_path)
    logger.info("pipeline_started", capture_id=str(capture_id), path=str(pcap_path))

    try:
        db.execute(
            update(Capture)
            .where(Capture.id == capture_id)
            .values(status=CaptureStatus.PARSING, progress_pct=5.0)
        )
        db.commit()

        # Load known network elements
        known_rows = db.execute(select(NetworkElement)).scalars().all()
        resolver = NetworkElementResolver(
            [
                {
                    "name": row.name,
                    "nf_type": row.nf_type.value,
                    "ip_address": row.ip_address,
                    "fqdn": row.fqdn,
                    "diameter_host": row.diameter_host,
                }
                for row in known_rows
            ]
        )

        call_accs: dict[str, SipCallAccumulator] = {}
        call_id_to_key: dict[str, str] = {}
        icid_to_key: dict[str, str] = {}
        diam_accs: dict[tuple[str, int], DiamAccumulator] = {}
        rtp_ips: set[str] = set()
        event_batch: list[dict[str, Any]] = []
        total_packets = 0
        first_ts: datetime | None = None

        # --- STREAMING PASS (Constant Memory Pipe Read) ---
        for pkt in stream_pcap_packets(
            pcap_path,
            tshark_bin=settings.tshark_bin,
            read_buffer_bytes=settings.tshark_read_buffer_bytes,
        ):
            total_packets += 1
            if first_ts is None:
                first_ts = pkt.timestamp
            rel_ms = (pkt.timestamp - first_ts).total_seconds() * 1000.0

            sip_msg: ParsedSipMessage | None = None
            diam_msg: ParsedDiameterMessage | None = None

            if pkt.protocol == "SIP":
                sip_msg = parse_sip_fields(pkt.fields)
            elif pkt.protocol == "Diameter":
                diam_msg = parse_diameter_fields(pkt.fields)
            elif pkt.protocol in ("RTP", "RTCP"):
                rtp_ips.add(pkt.src_ip)
                rtp_ips.add(pkt.dst_ip)

            # Resolve Network Functions
            src_host_hint = diam_msg.origin_host if diam_msg else (sip_msg.via if sip_msg else None)
            dst_host_hint = diam_msg.destination_host if diam_msg else None
            src_node = resolver.resolve(
                pkt.src_ip,
                pkt.src_port,
                protocol=pkt.protocol,
                host_hint=src_host_hint,
                header_hint=sip_msg.user_agent if sip_msg else None,
                is_client_ephemeral=(pkt.protocol == "SIP" and pkt.src_port not in (5060, 5061)),
            )
            dst_node = resolver.resolve(
                pkt.dst_ip,
                pkt.dst_port,
                protocol=pkt.protocol,
                host_hint=dst_host_hint,
                is_client_ephemeral=False,
            )

            summary = _build_packet_summary(pkt, sip_msg, diam_msg)
            is_err = (sip_msg.is_error if sip_msg else False) or (diam_msg.is_error if diam_msg else False)
            if pkt.protocol == "DNS" and pkt.fields.get("dns.flags.rcode", "0") not in ("0", ""):
                is_err = True

            snapshot = EventSnapshot(
                frame_number=pkt.frame_number,
                protocol=pkt.protocol,
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_nf=src_node.nf_type,
                dst_nf=dst_node.nf_type,
                src_node_name=src_node.name,
                dst_node_name=dst_node.name,
                method_or_cmd=(
                    sip_msg.method if sip_msg else (diam_msg.command_abbrev if diam_msg else pkt.protocol)
                ),
                response_code=sip_msg.response_code if sip_msg else (
                    (diam_msg.experimental_result_code or diam_msg.result_code) if diam_msg else None
                ),
                cseq=sip_msg.cseq if sip_msg else None,
                is_request=sip_msg.is_request if sip_msg else (diam_msg.is_request if diam_msg else True),
                is_error=is_err,
                summary=summary,
                headers=sip_msg.headers if sip_msg else (diam_msg.avp_summary if diam_msg else pkt.fields),
            )

            sip_call_db_id: uuid.UUID | None = None
            if sip_msg:
                icid = sip_msg.icid_value
                # Unique call resolution: prefer sip.icid_value (P-Charging-Vector) across B2BUA legs,
                # transitively merging any matching Call-ID legs into one unique call.
                key = None
                if icid and icid in icid_to_key:
                    key = icid_to_key[icid]
                elif sip_msg.call_id in call_id_to_key:
                    key = call_id_to_key[sip_msg.call_id]
                elif icid:
                    key = f"icid:{icid}"
                else:
                    key = f"cid:{sip_msg.call_id}"

                if icid and key != f"icid:{icid}" and key in call_accs and not call_accs[key].icid_value:
                    # Upgrade earlier Call-ID-only leg with discovered ICID
                    call_accs[key].icid_value = icid
                    icid_to_key[icid] = key

                acc = call_accs.get(key)
                if acc is None:
                    acc = SipCallAccumulator(
                        call_id=sip_msg.call_id,
                        icid_value=icid,
                        start_time=pkt.timestamp,
                    )
                    call_accs[key] = acc

                call_id_to_key[sip_msg.call_id] = key
                if icid:
                    icid_to_key[icid] = key
                acc.call_ids.add(sip_msg.call_id)
                if sip_msg.cseq and sip_msg.cseq not in acc.cseqs:
                    acc.cseqs.append(sip_msg.cseq)

                sip_call_db_id = acc.db_id
                acc.end_time = pkt.timestamp
                acc.messages.append(sip_msg)
                acc.events.append(snapshot)
                acc.node_ips.update((pkt.src_ip, pkt.dst_ip))
                acc.src_nfs.append(src_node.nf_type.value)
                acc.initial_method = acc.initial_method or sip_msg.method or sip_msg.cseq_method
                acc.source_ip = acc.source_ip or pkt.src_ip
                acc.destination_ip = acc.destination_ip or pkt.dst_ip
                acc.caller_uri = acc.caller_uri or sip_msg.from_uri
                acc.callee_uri = acc.callee_uri or sip_msg.request_uri or sip_msg.to_uri
                acc.caller_msisdn = acc.caller_msisdn or sip_msg.caller_msisdn
                acc.callee_msisdn = acc.callee_msisdn or sip_msg.callee_msisdn
                acc.impu = acc.impu or sip_msg.impu
                acc.impi = acc.impi or sip_msg.impi
                acc.contact = acc.contact or sip_msg.contact
                acc.p_ani = acc.p_ani or sip_msg.p_ani
                acc.record_route = acc.record_route or sip_msg.record_route
                acc.via = acc.via or sip_msg.via
                acc.expires = acc.expires or sip_msg.expires
                acc.p_charging_vector = acc.p_charging_vector or sip_msg.p_charging_vector
                if sip_msg.q850_cause is not None:
                    acc.q850_cause = sip_msg.q850_cause

            if diam_msg:
                dkey = (diam_msg.session_id, diam_msg.command_code)
                dacc = diam_accs.get(dkey)
                if dacc is None:
                    dacc = DiamAccumulator(
                        session_id=diam_msg.session_id,
                        command_code=diam_msg.command_code,
                        application_id=diam_msg.application_id,
                        interface_name=diam_msg.interface_name,
                        command_abbrev=diam_msg.command_abbrev,
                        start_time=pkt.timestamp,
                    )
                    diam_accs[dkey] = dacc
                dacc.end_time = pkt.timestamp
                dacc.origin_host = dacc.origin_host or diam_msg.origin_host
                dacc.destination_host = dacc.destination_host or diam_msg.destination_host
                dacc.origin_ip = dacc.origin_ip or pkt.src_ip
                dacc.destination_ip = dacc.destination_ip or pkt.dst_ip
                dacc.public_identity = dacc.public_identity or diam_msg.public_identity
                dacc.user_name = dacc.user_name or diam_msg.user_name
                dacc.framed_ip = dacc.framed_ip or diam_msg.framed_ip
                dacc.avp_summary.update(diam_msg.avp_summary)
                dacc.events.append(snapshot)
                if diam_msg.is_request:
                    dacc.request_frame = dacc.request_frame or pkt.frame_number
                else:
                    dacc.answer_frame = pkt.frame_number
                    dacc.command_abbrev = diam_msg.command_abbrev
                    dacc.result_code = diam_msg.result_code
                    dacc.experimental_result_code = diam_msg.experimental_result_code
                    dacc.result_name = diam_msg.result_name
                    dacc.is_error = diam_msg.is_error

            # Queue protocol_event batch insert for SIP, Diameter, DNS, or HTTP2/TLS errors
            if pkt.protocol in ("SIP", "Diameter", "DNS", "HTTP2") or is_err:
                event_batch.append(
                    {
                        "capture_id": capture_id,
                        "sip_call_id": sip_call_db_id,
                        "frame_number": pkt.frame_number,
                        "timestamp": pkt.timestamp,
                        "rel_time_ms": rel_ms,
                        "protocol": pkt.protocol,
                        "transport": pkt.transport,
                        "src_ip": pkt.src_ip,
                        "src_port": pkt.src_port,
                        "dst_ip": pkt.dst_ip,
                        "dst_port": pkt.dst_port,
                        "src_nf": src_node.nf_type,
                        "dst_nf": dst_node.nf_type,
                        "src_node_name": src_node.name,
                        "dst_node_name": dst_node.name,
                        "call_id": sip_msg.call_id if sip_msg else None,
                        "diam_session_id": diam_msg.session_id if diam_msg else None,
                        "method_or_cmd": snapshot.method_or_cmd,
                        "response_code": snapshot.response_code,
                        "cseq": snapshot.cseq,
                        "is_request": snapshot.is_request,
                        "is_error": is_err,
                        "packet_len": pkt.packet_len,
                        "summary": summary,
                        "headers": snapshot.headers,
                    }
                )

            if len(event_batch) >= settings.stream_batch_size:
                db.bulk_insert_mappings(ProtocolEvent, event_batch)
                db.commit()
                event_batch.clear()

        if event_batch:
            db.bulk_insert_mappings(ProtocolEvent, event_batch)
            db.commit()
            event_batch.clear()

        # Persist auto-discovered network elements
        for node in resolver.auto_discovered_nodes:
            existing = db.execute(
                select(NetworkElement).where(
                    NetworkElement.ip_address == node.ip_address,
                    NetworkElement.nf_type == node.nf_type,
                )
            ).scalar_one_or_none()
            if existing is None:
                db.add(
                    NetworkElement(
                        name=node.name,
                        nf_type=node.nf_type,
                        ip_address=node.ip_address,
                        is_auto_discovered=True,
                    )
                )
        db.commit()

        # --- CORRELATION PHASE ---
        db.execute(
            update(Capture)
            .where(Capture.id == capture_id)
            .values(status=CaptureStatus.CORRELATING, progress_pct=65.0, total_packets=total_packets)
        )
        db.commit()

        diam_list = list(diam_accs.values())
        diam_candidates = [
            DiameterTxCandidate(
                session_id=d.session_id,
                application_id=d.application_id,
                interface_name=d.interface_name,
                command_code=d.command_code,
                command_abbrev=d.command_abbrev,
                origin_host=d.origin_host,
                destination_host=d.destination_host,
                origin_ip=d.origin_ip,
                destination_ip=d.destination_ip,
                public_identity=d.public_identity,
                user_name=d.user_name,
                framed_ip=d.framed_ip,
                result_code=d.result_code,
                experimental_result_code=d.experimental_result_code,
                result_name=d.result_name,
                is_error=d.is_error,
                request_frame=d.request_frame,
                answer_frame=d.answer_frame,
                start_time=d.start_time,
                end_time=d.end_time,
                latency_ms=((d.end_time - d.start_time).total_seconds() * 1000.0)
                if (d.start_time and d.end_time)
                else None,
                avp_summary=d.avp_summary,
            )
            for d in diam_list
        ]
        sip_candidates = [
            SipCallCandidate(
                call_id=c.call_id,
                impu=c.impu,
                impi=c.impi,
                caller_uri=c.caller_uri,
                callee_uri=c.callee_uri,
                caller_msisdn=c.caller_msisdn,
                callee_msisdn=c.callee_msisdn,
                source_ip=c.source_ip,
                node_ips=c.node_ips,
                start_time=c.start_time,
                end_time=c.end_time,
            )
            for c in call_accs.values()
        ]

        matches = correlate_diameter_sessions(
            diam_candidates,
            sip_candidates,
            window_sec=settings.diameter_correlation_window_sec,
        )

        # Group correlated Diameter sessions per unique SipCallAccumulator.db_id
        call_diam_map: dict[uuid.UUID, list[DiameterTxCandidate]] = defaultdict(list)
        call_diam_events: dict[uuid.UUID, list[EventSnapshot]] = defaultdict(list)
        call_diam_ids: dict[uuid.UUID, list[str]] = defaultdict(list)

        # --- ANALYSIS PHASE (State, Failure Point, Ladder, 3GPP, RCA) ---
        db.execute(
            update(Capture)
            .where(Capture.id == capture_id)
            .values(status=CaptureStatus.ANALYZING, progress_pct=85.0)
        )
        db.commit()

        for idx, dacc in enumerate(diam_list):
            dcand = diam_candidates[idx]
            match = matches.get(idx)
            matched_call_db_id: uuid.UUID | None = None
            if match:
                resolved_key = call_id_to_key.get(match.call_id, f"cid:{match.call_id}")
                matched_acc = call_accs[resolved_key]
                matched_call_db_id = matched_acc.db_id
                call_diam_map[matched_call_db_id].append(dcand)
                call_diam_events[matched_call_db_id].extend(dacc.events)
                call_diam_ids[matched_call_db_id].append(dacc.session_id)

            db.add(
                DiameterSession(
                    capture_id=capture_id,
                    sip_call_id=matched_call_db_id,
                    session_id=dacc.session_id,
                    application_id=dacc.application_id,
                    interface_name=dacc.interface_name,
                    command_code=dacc.command_code,
                    command_abbrev=dacc.command_abbrev,
                    origin_host=dacc.origin_host,
                    destination_host=dacc.destination_host,
                    origin_ip=dacc.origin_ip,
                    destination_ip=dacc.destination_ip,
                    public_identity=dacc.public_identity,
                    user_name=dacc.user_name,
                    framed_ip=dacc.framed_ip,
                    result_code=dacc.result_code,
                    experimental_result_code=dacc.experimental_result_code,
                    result_name=dacc.result_name,
                    is_error=dacc.is_error,
                    request_frame=dacc.request_frame,
                    answer_frame=dacc.answer_frame,
                    start_time=dacc.start_time,
                    end_time=dacc.end_time,
                    latency_ms=dcand.latency_ms,
                    correlation_method=match.method if match else None,
                    correlation_confidence=match.confidence if match else 0.0,
                    avp_summary=dacc.avp_summary,
                )
            )

        failed_calls = 0
        es_docs: list[dict[str, Any]] = []

        for _key, acc in call_accs.items():
            call_id = acc.call_id
            combined_events = sorted(
                acc.events + call_diam_events.get(acc.db_id, []),
                key=lambda e: e.frame_number,
            )
            # Re-normalize relative timestamps if first event present
            init_method = acc.initial_method or "INVITE"
            procedure = classify_ims_procedure(acc.messages, acc.src_nfs)
            diam_for_call = call_diam_map.get(acc.db_id, [])

            state_res = detect_failure_point(combined_events, call_state=None or __import__("app.schemas.domain", fromlist=["CallState"]).CallState.INCOMPLETE, initial_method=init_method)
            if state_res.call_state.value != "SUCCESS":
                failed_calls += 1

            violations, comp_score = evaluate_3gpp_compliance(combined_events, diam_for_call, init_method)
            ladder = generate_ladder_diagram(
                call_id=call_id,
                events=combined_events,
                failure_node=state_res.failure_node,
                failure_node_name=state_res.failure_node_name,
                failure_packet_number=state_res.failure_packet_number,
            )
            rca = build_root_cause_analysis(call_id, state_res, combined_events, diam_for_call, violations)

            has_rtp = acc.has_media_rtp or bool(acc.source_ip and acc.source_ip in rtp_ips)
            duration_ms = (
                ((acc.end_time - acc.start_time).total_seconds() * 1000.0)
                if (acc.start_time and acc.end_time)
                else 0.0
            )

            db.add(
                SipCall(
                    id=acc.db_id,
                    capture_id=capture_id,
                    call_id=call_id,
                    procedure_type=procedure.value,
                    caller_uri=acc.caller_uri,
                    callee_uri=acc.callee_uri,
                    caller_msisdn=acc.caller_msisdn,
                    callee_msisdn=acc.callee_msisdn,
                    impu=acc.impu,
                    impi=acc.impi,
                    initial_method=init_method,
                    final_response_code=state_res.final_response_code,
                    final_reason_phrase=state_res.final_reason_phrase,
                    q850_cause=acc.q850_cause,
                    call_state=state_res.call_state,
                    failure_node=state_res.failure_node,
                    failure_node_name=state_res.failure_node_name,
                    failure_node_ip=state_res.failure_node_ip,
                    failure_packet_number=state_res.failure_packet_number,
                    source_ip=acc.source_ip,
                    destination_ip=acc.destination_ip,
                    start_time=acc.start_time,
                    end_time=acc.end_time,
                    duration_ms=duration_ms,
                    packet_count=len(acc.events),
                    has_media_rtp=has_rtp,
                    compliance_score=comp_score,
                    ladder_ascii=ladder.ascii_diagram,
                    extra_metadata={
                        "mermaid": ladder.mermaid_diagram,
                        "icid_value": acc.icid_value,
                        "call_ids": sorted(acc.call_ids),
                        "cseqs": acc.cseqs,
                        "contact": acc.contact,
                        "p_ani": acc.p_ani,
                        "record_route": acc.record_route,
                        "via": acc.via,
                        "expires": acc.expires,
                        "p_charging_vector": acc.p_charging_vector,
                    },
                )
            )

            db.add(
                RootCauseAnalysis(
                    capture_id=capture_id,
                    sip_call_id=acc.db_id,
                    failure_node=rca.failure_node,
                    failure_node_name=rca.failure_node_name,
                    failure_reason=rca.failure_reason,
                    summary=rca.summary,
                    likely_causes=rca.likely_causes,
                    evidence_packets=rca.evidence_packets,
                    compliance_violations=[v.model_dump() for v in rca.compliance_violations],
                    recommended_checks=rca.recommended_checks,
                    confidence_score=rca.confidence_score,
                )
            )

            es_docs.append(
                {
                    "sip_call_db_id": str(acc.db_id),
                    "capture_id": str(capture_id),
                    "call_id": call_id,
                    "icid_value": acc.icid_value,
                    "caller_msisdn": acc.caller_msisdn,
                    "callee_msisdn": acc.callee_msisdn,
                    "impu": acc.impu,
                    "impi": acc.impi,
                    "diameter_session_ids": call_diam_ids.get(acc.db_id, []),
                    "procedure_type": procedure.value,
                    "call_state": state_res.call_state.value,
                    "failure_node": state_res.failure_node.value if state_res.failure_node else None,
                    "final_response_code": state_res.final_response_code,
                    "start_time": acc.start_time.isoformat() if acc.start_time else None,
                }
            )

        db.commit()

        # Index into Elasticsearch
        es_client = TelecomSearchClient(settings)
        es_client.bulk_index_sessions_sync(es_docs)

        db.execute(
            update(Capture)
            .where(Capture.id == capture_id)
            .values(
                status=CaptureStatus.COMPLETED,
                progress_pct=100.0,
                total_packets=total_packets,
                total_sip_calls=len(call_accs),
                total_diameter_sessions=len(diam_list),
                failed_calls=failed_calls,
                completed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()
        logger.info(
            "pipeline_completed",
            capture_id=str(capture_id),
            total_packets=total_packets,
            sip_calls=len(call_accs),
            diameter_sessions=len(diam_list),
            failed_calls=failed_calls,
        )

    except Exception as exc:
        logger.exception("pipeline_failed", capture_id=str(capture_id), error=str(exc))
        db.rollback()
        db.execute(
            update(Capture)
            .where(Capture.id == capture_id)
            .values(status=CaptureStatus.FAILED, error_message=str(exc)[:2000])
        )
        db.commit()
        raise


def _build_packet_summary(
    pkt: RawPacketRecord,
    sip_msg: ParsedSipMessage | None,
    diam_msg: ParsedDiameterMessage | None,
) -> str:
    if sip_msg:
        return sip_msg.summary
    if diam_msg:
        return diam_msg.summary
    if pkt.protocol == "DNS":
        qname = pkt.fields.get("dns.qry.name", "")
        rcode = pkt.fields.get("dns.flags.rcode", "")
        return f"DNS {qname} (rcode={rcode or 'query'})".strip()
    if pkt.protocol == "HTTP2":
        path = pkt.fields.get("http2.headers.path", "")
        status = pkt.fields.get("http2.headers.status", "")
        return f"HTTP/2 {pkt.fields.get('http2.headers.method', '')} {path} {status}".strip()
    return f"{pkt.protocol} {pkt.src_ip}:{pkt.src_port or ''} -> {pkt.dst_ip}:{pkt.dst_port or ''}"
