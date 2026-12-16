"""Unit tests for Failure Point Detection, Diameter Correlator, 3GPP Compliance, RCA, and Copilot."""

from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import Settings
from app.engines.compliance_engine import evaluate_3gpp_compliance
from app.engines.copilot_engine import answer_copilot_question
from app.engines.diameter_correlator import (
    DiameterTxCandidate,
    SipCallCandidate,
    correlate_diameter_sessions,
)
from app.engines.ladder_generator import generate_ladder_diagram
from app.engines.rca_engine import build_root_cause_analysis
from app.engines.state_failure import EventSnapshot, detect_failure_point
from app.schemas.domain import CallState, NetworkFunction, SipCallDetail


def _ev(
    frame: int,
    src_nf: NetworkFunction,
    src_name: str,
    src_ip: str,
    dst_nf: NetworkFunction,
    dst_name: str,
    dst_ip: str,
    method: str | None = None,
    code: int | None = None,
    cseq: str = "1 INVITE",
    headers: dict | None = None,
) -> EventSnapshot:
    is_req = code is None
    snap = EventSnapshot(
        frame_number=frame,
        protocol="SIP",
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_nf=src_nf,
        dst_nf=dst_nf,
        src_node_name=src_name,
        dst_node_name=dst_name,
        method_or_cmd=method,
        response_code=code,
        cseq=cseq,
        is_request=is_req,
        is_error=(code is not None and code >= 400),
        summary=f"SIP {method}" if is_req else f"SIP {code}",
        headers=headers or {"CSeq": cseq},
    )
    snap.timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=frame * 10)  # type: ignore[attr-defined]
    snap.rel_time_ms = float(frame * 10)  # type: ignore[attr-defined]
    return snap


def test_failure_point_isolates_tas_not_relayers() -> None:
    events = [
        _ev(100, NetworkFunction.UE, "UE-1", "100.64.0.1", NetworkFunction.P_CSCF, "PCSCF01", "10.10.1.10", method="INVITE"),
        _ev(101, NetworkFunction.P_CSCF, "PCSCF01", "10.10.1.10", NetworkFunction.S_CSCF, "SCSCF01", "10.10.3.10", method="INVITE"),
        _ev(102, NetworkFunction.S_CSCF, "SCSCF01", "10.10.3.10", NetworkFunction.TAS, "TAS01", "10.10.4.10", method="INVITE"),
        # TAS emits 503 first; S-CSCF & P-CSCF relay 503
        _ev(4532, NetworkFunction.TAS, "TAS01", "10.10.4.10", NetworkFunction.S_CSCF, "SCSCF01", "10.10.3.10", code=503, headers={"Status-Line": "SIP/2.0 503 Service Unavailable", "CSeq": "1 INVITE"}),
        _ev(4533, NetworkFunction.S_CSCF, "SCSCF01", "10.10.3.10", NetworkFunction.P_CSCF, "PCSCF01", "10.10.1.10", code=503, headers={"Status-Line": "SIP/2.0 503 Service Unavailable", "CSeq": "1 INVITE"}),
        _ev(4534, NetworkFunction.P_CSCF, "PCSCF01", "10.10.1.10", NetworkFunction.UE, "UE-1", "100.64.0.1", code=503, headers={"Status-Line": "SIP/2.0 503 Service Unavailable", "CSeq": "1 INVITE"}),
    ]

    res = detect_failure_point(events, CallState.INCOMPLETE, "INVITE")
    assert res.call_state == CallState.FAILED
    assert res.failure_node == NetworkFunction.TAS
    assert res.failure_node_name == "TAS01"
    assert res.failure_packet_number == 4532

    ladder = generate_ladder_diagram("call-503", events, res.failure_node, res.failure_node_name, res.failure_packet_number)
    assert "TAS01" in ladder.ascii_diagram
    assert "4532" in ladder.ascii_diagram

    rca = build_root_cause_analysis("call-503", res, events, [], [])
    assert rca.failure_node == NetworkFunction.TAS
    assert 4532 in rca.evidence_packets
    assert any("TAS" in chk or "SIP route" in chk or "DNS" in chk for chk in rca.recommended_checks)


def test_3gpp_compliance_detects_missing_prack_and_reg_without_401() -> None:
    invite_events = [
        _ev(1, NetworkFunction.UE, "UE", "100.64.0.1", NetworkFunction.P_CSCF, "PCSCF01", "10.10.1.10", method="INVITE"),
        _ev(
            2,
            NetworkFunction.P_CSCF,
            "PCSCF01",
            "10.10.1.10",
            NetworkFunction.UE,
            "UE",
            "100.64.0.1",
            code=183,
            headers={"Require": "100rel", "RSeq": "777", "CSeq": "1 INVITE"},
        ),
        _ev(3, NetworkFunction.P_CSCF, "PCSCF01", "10.10.1.10", NetworkFunction.UE, "UE", "100.64.0.1", code=200),
    ]
    violations, score = evaluate_3gpp_compliance(invite_events, [], "INVITE")
    rule_ids = {v.rule_id for v in violations}
    assert "TS24229-PRACK-001" in rule_ids
    assert "TS24229-ACK-003" in rule_ids
    assert score < 100

    reg_events = [
        _ev(10, NetworkFunction.UE, "UE", "100.64.0.1", NetworkFunction.S_CSCF, "SCSCF01", "10.10.3.10", method="REGISTER", cseq="1 REGISTER"),
        _ev(11, NetworkFunction.S_CSCF, "SCSCF01", "10.10.3.10", NetworkFunction.UE, "UE", "100.64.0.1", code=200, cseq="1 REGISTER"),
    ]
    reg_violations, _ = evaluate_3gpp_compliance(reg_events, [], "REGISTER")
    assert any(v.rule_id == "TS24229-REG-004" for v in reg_violations)


def test_diameter_correlator_matches_public_identity() -> None:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    diam = DiameterTxCandidate(
        session_id="scscf01.ims.local;111;222",
        application_id=16777216,
        interface_name="Cx",
        command_code=301,
        command_abbrev="SAA",
        origin_host="hss01.ims.local",
        destination_host="scscf01.ims.local",
        origin_ip="10.10.6.10",
        destination_ip="10.10.3.10",
        public_identity="sip:+15550001111@ims.local",
        user_name=None,
        framed_ip=None,
        result_code=2001,
        experimental_result_code=None,
        result_name="DIAMETER_SUCCESS",
        is_error=False,
        request_frame=50,
        answer_frame=51,
        start_time=now,
        end_time=now,
        latency_ms=4.2,
        avp_summary={},
    )
    call = SipCallCandidate(
        call_id="reg-call-1",
        impu="sip:+15550001111@ims.local",
        impi=None,
        caller_uri="sip:+15550001111@ims.local",
        callee_uri=None,
        caller_msisdn="+15550001111",
        callee_msisdn=None,
        source_ip="100.64.0.1",
        node_ips={"10.10.3.10"},
        start_time=now,
        end_time=now + timedelta(seconds=1),
    )
    matches = correlate_diameter_sessions([diam], [call])
    assert 0 in matches
    assert matches[0].call_id == "reg-call-1"
    assert matches[0].confidence >= 0.9


@pytest.mark.asyncio
async def test_copilot_answers_with_packet_evidence() -> None:
    import uuid
    detail = SipCallDetail(
        id=uuid.uuid4(),
        capture_id=uuid.uuid4(),
        call_id="call-fail-503@ims",
        procedure_type="MO Voice Call",
        initial_method="INVITE",
        final_response_code=503,
        final_reason_phrase="Service Unavailable",
        call_state=CallState.FAILED,
        failure_node=NetworkFunction.TAS,
        failure_node_name="TAS01",
        failure_packet_number=4532,
        packet_count=6,
        has_media_rtp=False,
        compliance_score=100,
        root_cause=build_root_cause_analysis(
            "call-fail-503@ims",
            detect_failure_point(
                [_ev(4532, NetworkFunction.TAS, "TAS01", "10.10.4.10", NetworkFunction.S_CSCF, "SCSCF01", "10.10.3.10", code=503, headers={"Status-Line": "SIP/2.0 503 Service Unavailable", "CSeq": "1 INVITE"})],
                CallState.INCOMPLETE,
                "INVITE",
            ),
            [],
            [],
            [],
        ),
    )
    resp = await answer_copilot_question(detail, "Why did this call fail?", [], Settings(llm_provider="deterministic"))
    assert "TAS01" in resp.answer
    assert "503" in resp.answer
    assert 4532 in resp.evidence_packets
