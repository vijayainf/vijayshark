"""Telecom Root Cause Analysis (RCA) Engine for SIP, Diameter, and 3GPP Failures."""

from __future__ import annotations

from app.engines.diameter_correlator import DiameterTxCandidate
from app.engines.state_failure import EventSnapshot, StateAndFailureResult
from app.schemas.domain import CallState, ComplianceViolation, RootCauseOut

# Comprehensive SIP status code knowledge base
SIP_RCA_KB: dict[int, dict] = {
    401: {
        "title": "401 Unauthorized — IMS AKA Authentication Challenge / Failure",
        "causes": [
            "Initial REGISTER security challenge (normal if followed by authenticated REGISTER -> 200 OK)",
            "USIM/ISIM Milenage Ki/OPc mismatch between UE and HSS",
            "SQN synchronization failure (AUTS re-sync required)",
            "Missing or invalid Authorization header in second REGISTER",
        ],
        "checks": [
            "Verify S-CSCF MAR/MAA exchange with HSS for valid 5G/IMS AKA vectors.",
            "Compare IMPI username in Authorization header against HSS subscriber profile.",
            "Check if UE sent AUTS synchronization parameter after 401.",
        ],
    },
    403: {
        "title": "403 Forbidden — Subscriber Barred / Provisioning or Screening Failure",
        "causes": [
            "Subscriber barred (ODB / Operator Determined Barring) in HSS",
            "HSS provisioning issue or IMPU/IMPI mismatch",
            "TAS originating/terminating call screening or service authorization failure",
            "Unregistered user attempting MO call without active P-CSCF security association",
        ],
        "checks": [
            "Inspect HSS subscriber profile (IMPU registration state & ODB flags).",
            "Check TAS originating service logic and barring/ACL policies.",
            "Verify P-CSCF IPSec/TLS SA and P-Asserted-Identity match.",
        ],
    },
    404: {
        "title": "404 Not Found — Callee Identity Unknown or Unregistered",
        "causes": [
            "Called MSISDN / IMPU does not exist in HSS (DIAMETER_ERROR_USER_UNKNOWN 5001)",
            "ENUM / DNS NAPTR lookup failed for target number",
            "Missing BGCF/MGCF breakout route for PSTN destination",
        ],
        "checks": [
            "Review Cx LIR/LIA response from HSS for callee IMPU.",
            "Verify ENUM/DNS lookup results for E.164 target number.",
            "Check S-CSCF iFC and BGCF routing tables.",
        ],
    },
    408: {
        "title": "408 Request Timeout — Downstream Hop Unresponsive",
        "causes": [
            "Timer B / Timer F expiration (32s) due to unreachable downstream SIP peer",
            "Network firewall / IPSec drop or routing blackhole between IMS nodes",
            "Terminating UE lost radio coverage (RRC drop / paging failure)",
        ],
        "checks": [
            "Check SIP OPTIONS keepalive status to target node IP.",
            "Verify IP reachability, MTU/fragmentation (UDP SIP > 1300B), and firewall ACLs.",
            "Check AMF/SMF paging & UE reachability for MT calls.",
        ],
    },
    480: {
        "title": "480 Temporarily Unavailable — User Unreachable / Registration Missing",
        "causes": [
            "Terminating UE is not registered in S-CSCF or registration expired",
            "UE unreachable over LTE/NR radio (paging timeout or coverage loss)",
            "HSS returned DIAMETER_ERROR_IDENTITY_NOT_REGISTERED",
        ],
        "checks": [
            "Verify terminating subscriber registration state in S-CSCF & HSS.",
            "Check Cx LIR/LIA or UDR/UDA for serving S-CSCF assignment.",
            "Verify VoLTE/VoWiFi bearer availability and paging success rate.",
        ],
    },
    486: {
        "title": "486 Busy Here — Terminating Subscriber Busy",
        "causes": [
            "Callee already engaged in an active call without Call Waiting enabled",
            "UE rejected incoming INVITE locally (DND / user busy)",
        ],
        "checks": [
            "Confirm subscriber Call Waiting (CW) and Busy Call Forwarding (CFB) settings in TAS.",
            "Check Q.850 Reason header (cause=17 User busy) if relayed from MGCF/SBC.",
        ],
    },
    487: {
        "title": "487 Request Terminated — Call Cancelled Before Answer",
        "causes": [
            "Calling party hung up (sent CANCEL) before callee answered",
            "Forking branch terminated after another branch answered",
        ],
        "checks": [
            "Check time delta between INVITE and CANCEL to distinguish user abandon vs PDD delay.",
            "If PDD > 4s, inspect downstream TAS/HSS/paging latency.",
        ],
    },
    488: {
        "title": "488 Not Acceptable Here — SDP Codec / Precondition Mismatch",
        "causes": [
            "No common audio/video codec (e.g. EVS vs AMR-WB vs G.711) between peers",
            "SIP QoS preconditions (RFC 3312) failed or PCRF Rx bearer allocation rejected",
            "SRTP vs RTP media profile mismatch across SBC",
        ],
        "checks": [
            "Compare SDP offer (m=audio, rtpmap, a=curr/des) vs SDP answer or SBC transcoding profile.",
            "Check Rx AAR/AAA with PCRF/PCF for dedicated bearer setup failures.",
        ],
    },
    500: {
        "title": "500 Server Internal Error — IMS Core Node Processing Fault",
        "causes": [
            "Internal application exception or database timeout at CSCF/TAS/SBC",
            "Out-of-order CSeq received by UAS",
            "Uncaught Diameter Cx/Sh failure triggering SIP 500 fallback",
        ],
        "checks": [
            "Inspect application logs on the failing node around the failure packet timestamp.",
            "Review correlated Diameter Cx/Sh/Rx errors for upstream dependency faults.",
        ],
    },
    503: {
        "title": "503 Service Unavailable — Node Overload, Outage, or Routing Failure",
        "causes": [
            "Target IMS node (e.g., TAS / SBC / S-CSCF) pod or service unavailable",
            "SIP routing loop, overload control / congestion threshold breached",
            "DNS SRV/NAPTR resolution failure or Diameter peer disconnected",
        ],
        "checks": [
            "Verify target node pod/VM health and SIP OPTIONS health checks.",
            "Check SIP route tables / iFC trigger points on S-CSCF.",
            "Verify DNS SRV/A resolution and Diameter peer link state.",
            "Review target node error logs for overload or license exhaustion.",
        ],
    },
    504: {
        "title": "504 Server Time-out — Downstream Application / Interconnect Timeout",
        "causes": [
            "iFC Application Server (TAS) or MGCF did not respond within SIP proxy timer",
            "Interconnect trunk or peer carrier SBC unresponsive",
        ],
        "checks": [
            "Check TAS/AS responsiveness and thread pool / DB latency.",
            "Verify interconnect trunk status on SBC/MGCF.",
        ],
    },
    603: {
        "title": "603 Decline — Call Explicitly Declined",
        "causes": [
            "Callee actively pressed reject/decline on the handset",
            "Anti-fraud / robocall screening or SBC policy rejected the call",
        ],
        "checks": [
            "Check Q.850 Reason header (cause=21 Call rejected).",
            "Verify SBC/TAS screening rules if failure originated in core rather than UE.",
        ],
    },
}

DIAMETER_RCA_KB: dict[int, tuple[str, list[str], list[str]]] = {
    5001: (
        "DIAMETER_ERROR_USER_UNKNOWN (5001) — Subscriber Unknown in HSS",
        ["IMPU/IMPI not provisioned in HSS", "Wrong realm/domain routing to HSS"],
        ["Verify subscriber IMPU & IMPI provisioning in HSS/UDM.", "Check Diameter Realm routing on DRA/S-CSCF."],
    ),
    5003: (
        "DIAMETER_ERROR_IDENTITIES_DONT_MATCH (5003) — IMPU/IMPI Mismatch",
        ["Public-Identity and User-Name (IMPI) do not belong to the same IMS subscription"],
        ["Compare SIP From/P-Asserted-Identity IMPU vs Authorization IMPI in HSS."],
    ),
    5004: (
        "DIAMETER_ERROR_USER_DATA_NOT_AVAILABLE (5004) — HSS Profile Retrieval Failed",
        ["HSS backend database error or missing iFC service profile"],
        ["Check HSS/UDR logs and subscriber iFC profile integrity."],
    ),
    5063: (
        "DIAMETER_ERROR_IP_CAN_SESSION_NOT_AVAILABLE (5063) — No Active Gx/IP-CAN Session",
        ["P-CSCF Rx AAR could not locate matching PGW/SMF Gx session for UE IP", "UE IP NAT mismatch or bearer dropped"],
        ["Check UE IP consistency across P-CSCF, SBC, and PGW/SMF.", "Verify PCRF/PCF Gx session exists for the subscriber."],
    ),
    3002: (
        "DIAMETER_UNABLE_TO_DELIVER (3002) — Diameter Routing / Peer Failure",
        ["Target HSS/PCRF Diameter peer down or SCTP/TCP association disconnected"],
        ["Check SCTP/Diameter peer link state on DRA, CSCF, and HSS/PCRF."],
    ),
}


def build_root_cause_analysis(
    call_id: str,
    state_result: StateAndFailureResult,
    events: list[EventSnapshot],
    diameter_txs: list[DiameterTxCandidate],
    violations: list[ComplianceViolation],
) -> RootCauseOut:
    """Synthesize evidence-backed Root Cause Analysis for a SIP call."""
    if state_result.call_state == CallState.SUCCESS and not violations:
        return RootCauseOut(
            failure_node=None,
            failure_node_name=None,
            failure_reason="Call Completed Successfully",
            summary=f"Call {call_id} succeeded with SIP {state_result.final_response_code or 200} and no 3GPP violations.",
            likely_causes=[],
            evidence_packets=[e.frame_number for e in events[:3]],
            compliance_violations=[],
            recommended_checks=["No corrective action required."],
            confidence_score=0.98,
        )

    code = state_result.final_response_code
    node_label = state_result.failure_node_name or (
        state_result.failure_node.value if state_result.failure_node else "UNKNOWN"
    )

    likely_causes: list[str] = []
    recommended_checks: list[str] = []
    evidence_packets: list[int] = []

    if state_result.failure_packet_number:
        evidence_packets.append(state_result.failure_packet_number)

    # Check SIP Knowledge Base
    if code and code in SIP_RCA_KB:
        kb = SIP_RCA_KB[code]
        failure_reason = f"{code} {state_result.final_reason_phrase or ''}".strip()
        likely_causes.extend(kb["causes"])
        recommended_checks.extend(kb["checks"])
    elif code:
        failure_reason = f"SIP {code} {state_result.final_reason_phrase or 'Error'}".strip()
        likely_causes.append(f"SIP error response {code} originated at {node_label}.")
        recommended_checks.append(f"Inspect SIP signaling logs on {node_label} around packet #{state_result.failure_packet_number}.")
    else:
        failure_reason = state_result.final_reason_phrase or f"Call {state_result.call_state.value}"
        likely_causes.append("Call failed to reach a confirmed 2xx final response.")
        recommended_checks.append(f"Inspect downstream reachability from {node_label}.")

    # Enrich with Diameter error evidence
    for dtx in diameter_txs:
        if dtx.is_error:
            dcode = dtx.experimental_result_code or dtx.result_code or 0
            if dtx.answer_frame:
                evidence_packets.append(dtx.answer_frame)
            if dcode in DIAMETER_RCA_KB:
                title, dcauses, dchecks = DIAMETER_RCA_KB[dcode]
                likely_causes.insert(0, title)
                likely_causes.extend(dcauses)
                recommended_checks = dchecks + recommended_checks
            else:
                likely_causes.insert(0, f"Correlated Diameter {dtx.interface_name} {dtx.command_abbrev} failed: {dtx.result_name}")

    # Enrich with Q.850 Cause if present
    for ev in events:
        if ev.headers.get("Reason"):
            if ev.frame_number not in evidence_packets:
                evidence_packets.append(ev.frame_number)
            likely_causes.append(f"Reason Header at packet #{ev.frame_number}: {ev.headers['Reason']}")

    # Enrich with 3GPP compliance checks
    for v in violations:
        if v.frame_number and v.frame_number not in evidence_packets:
            evidence_packets.append(v.frame_number)
        recommended_checks.append(f"Resolve {v.spec_reference} finding: {v.title}")

    # Deduplicate preserving order
    likely_causes = list(dict.fromkeys(likely_causes))
    recommended_checks = list(dict.fromkeys(recommended_checks))
    evidence_packets = sorted(set(evidence_packets))

    summary = (
        f"Call failed at {node_label}. Reason: {failure_reason}. "
        f"Evidence: Packet(s) {', '.join(f'#{p}' for p in evidence_packets) or 'N/A'}."
    )

    confidence = 0.94 if (state_result.failure_packet_number and code in SIP_RCA_KB) else 0.82
    return RootCauseOut(
        failure_node=state_result.failure_node,
        failure_node_name=node_label,
        failure_reason=failure_reason,
        summary=summary,
        likely_causes=likely_causes,
        evidence_packets=evidence_packets,
        compliance_violations=violations,
        recommended_checks=recommended_checks,
        confidence_score=confidence,
    )
