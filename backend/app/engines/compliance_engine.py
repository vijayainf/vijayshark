"""3GPP IMS Compliance Engine (TS 24.229, TS 23.228, TS 29.228, TS 29.229)."""

from __future__ import annotations

from app.engines.diameter_correlator import DiameterTxCandidate
from app.engines.state_failure import EventSnapshot
from app.schemas.domain import ComplianceViolation


def evaluate_3gpp_compliance(
    events: list[EventSnapshot],
    diameter_txs: list[DiameterTxCandidate],
    initial_method: str,
) -> tuple[list[ComplianceViolation], int]:
    """Run 3GPP specification checks on an IMS SIP+Diameter session.

    Returns (violations, compliance_score 0..100).
    """
    violations: list[ComplianceViolation] = []
    sip_events = [e for e in events if e.protocol == "SIP"]

    # Rule 1: TS 24.229 — Missing PRACK when 180/183 requires 100rel
    for ev in sip_events:
        if not ev.is_request and ev.response_code in (180, 183):
            require_hdr = (ev.headers.get("Require") or "").lower()
            rseq_hdr = ev.headers.get("RSeq")
            if "100rel" in require_hdr or rseq_hdr:
                prack_seen = any(
                    later.frame_number > ev.frame_number
                    and later.method_or_cmd == "PRACK"
                    and later.is_request
                    for later in sip_events
                )
                if not prack_seen:
                    violations.append(
                        ComplianceViolation(
                            rule_id="TS24229-PRACK-001",
                            spec_reference="3GPP TS 24.229 Section 5.1.3 / RFC 3262",
                            severity="HIGH",
                            title="Missing PRACK for Reliable Provisional Response (100rel)",
                            description=(
                                f"Packet #{ev.frame_number} returned SIP {ev.response_code} with "
                                f"Require: 100rel / RSeq={rseq_hdr or 'present'}, but no PRACK was sent by the UAC."
                            ),
                            frame_number=ev.frame_number,
                            node=ev.dst_node_name or ev.dst_nf.value,
                        )
                    )

    # Rule 2: TS 24.229 — PRACK missing RAck header
    for ev in sip_events:
        if ev.is_request and ev.method_or_cmd == "PRACK":
            if not ev.headers.get("RAck"):
                violations.append(
                    ComplianceViolation(
                        rule_id="TS24229-RACK-002",
                        spec_reference="3GPP TS 24.229 / RFC 3262 Section 7.2",
                        severity="MEDIUM",
                        title="PRACK Request Missing Mandatory RAck Header",
                        description=f"PRACK in packet #{ev.frame_number} lacks a RAck header.",
                        frame_number=ev.frame_number,
                        node=ev.src_node_name or ev.src_nf.value,
                    )
                )

    # Rule 3: TS 24.229 — INVITE final response (>=200) missing ACK
    if initial_method == "INVITE":
        for ev in sip_events:
            if not ev.is_request and ev.response_code is not None and ev.response_code >= 200:
                cseq = ev.headers.get("CSeq", "")
                if "INVITE" in cseq.upper() or ev.method_or_cmd == "INVITE":
                    ack_seen = any(
                        later.frame_number > ev.frame_number
                        and later.is_request
                        and later.method_or_cmd == "ACK"
                        for later in sip_events
                    )
                    if not ack_seen:
                        violations.append(
                            ComplianceViolation(
                                rule_id="TS24229-ACK-003",
                                spec_reference="3GPP TS 24.229 Section 5.1.3 / RFC 3261",
                                severity="MEDIUM",
                                title=f"Missing ACK for Final INVITE Response ({ev.response_code})",
                                description=(
                                    f"SIP {ev.response_code} at packet #{ev.frame_number} was not acknowledged "
                                    f"with an ACK within the captured trace."
                                ),
                                frame_number=ev.frame_number,
                                node=ev.dst_node_name or ev.dst_nf.value,
                            )
                        )
                    break

    # Rule 4: TS 24.229 §5.1.1 — Registration flow violation (REGISTER 200 without 401 challenge)
    if initial_method == "REGISTER":
        reg_reqs = [e for e in sip_events if e.is_request and e.method_or_cmd == "REGISTER"]
        has_401 = any((not e.is_request) and e.response_code == 401 for e in sip_events)
        has_200 = any((not e.is_request) and e.response_code == 200 for e in sip_events)
        if has_200 and not has_401 and len(reg_reqs) == 1:
            violations.append(
                ComplianceViolation(
                    rule_id="TS24229-REG-004",
                    spec_reference="3GPP TS 24.229 Section 5.1.1.2 / 5.4.1.2",
                    severity="HIGH",
                    title="IMS Registration Accepted Without AKA 401 Challenge",
                    description=(
                        "REGISTER received 200 OK without a 401 Unauthorized AKA authentication challenge. "
                        "Verify S-CSCF early-IMS/digest security bypass."
                    ),
                    frame_number=reg_reqs[0].frame_number,
                    node="S-CSCF",
                )
            )

    # Rule 5: Unexpected SIP sequence — BYE sent before dialog confirmation (200 OK)
    if initial_method == "INVITE":
        first_200_idx = next(
            (i for i, e in enumerate(sip_events) if (not e.is_request) and e.response_code == 200 and "INVITE" in (e.headers.get("CSeq") or "INVITE").upper()),
            None,
        )
        for idx, ev in enumerate(sip_events):
            if ev.is_request and ev.method_or_cmd == "BYE":
                if first_200_idx is None or idx < first_200_idx:
                    violations.append(
                        ComplianceViolation(
                            rule_id="TS24229-SEQ-005",
                            spec_reference="3GPP TS 24.229 / RFC 3261 Section 15",
                            severity="HIGH",
                            title="Unexpected SIP Sequence: BYE Sent Before Confirmed Dialog",
                            description=(
                                f"BYE at packet #{ev.frame_number} was transmitted before INVITE 200 OK. "
                                "Early dialog termination must use CANCEL (UAC) or 4xx/5xx/6xx (UAS)."
                            ),
                            frame_number=ev.frame_number,
                            node=ev.src_node_name or ev.src_nf.value,
                        )
                    )

    # Rule 6: TS 23.228 — Missing P-Asserted-Identity on core NNI INVITE
    if initial_method == "INVITE":
        core_invites = [
            e for e in sip_events
            if e.is_request and e.method_or_cmd == "INVITE"
            and e.src_nf.value in {"P-CSCF", "I-CSCF", "S-CSCF", "TAS"}
        ]
        for inv in core_invites:
            if not inv.headers.get("P-Asserted-Identity"):
                violations.append(
                    ComplianceViolation(
                        rule_id="TS23228-PAI-006",
                        spec_reference="3GPP TS 23.228 / TS 24.229 Section 5.2.6",
                        severity="LOW",
                        title="Missing P-Asserted-Identity on IMS Core Hop",
                        description=(
                            f"Core INVITE at packet #{inv.frame_number} from {inv.src_node_name} lacks "
                            "P-Asserted-Identity header required inside the IMS Trust Domain."
                        ),
                        frame_number=inv.frame_number,
                        node=inv.src_node_name or inv.src_nf.value,
                    )
                )
                break

    # Rule 7: TS 29.214 / TS 24.229 — Policy control (Rx AAR/AAA) failures
    for dtx in diameter_txs:
        if dtx.interface_name == "Rx" and dtx.command_abbrev in {"AAR", "AAA"} and dtx.is_error:
            violations.append(
                ComplianceViolation(
                    rule_id="TS29214-RX-007",
                    spec_reference="3GPP TS 29.214 / TS 24.229 Policy Control",
                    severity="CRITICAL",
                    title=f"Policy Control Violation: Diameter Rx AAA Failed ({dtx.result_name})",
                    description=(
                        f"PCRF/PCF rejected Rx AAR (Session-Id: {dtx.session_id}) with "
                        f"{dtx.experimental_result_code or dtx.result_code} ({dtx.result_name}). "
                        "Dedicated EPS/5G QoS bearer could not be authorized."
                    ),
                    frame_number=dtx.answer_frame or dtx.request_frame,
                    node=dtx.origin_host or "PCRF",
                )
            )
        # Rule 8: TS 29.228 / TS 29.229 — Cx/Dx HSS errors
        if dtx.interface_name == "Cx" and dtx.is_error:
            violations.append(
                ComplianceViolation(
                    rule_id="TS29228-CX-008",
                    spec_reference="3GPP TS 29.228 / TS 29.229 Cx Interface",
                    severity="CRITICAL",
                    title=f"Cx Diameter Error on {dtx.command_abbrev}: {dtx.result_name}",
                    description=(
                        f"HSS returned {dtx.experimental_result_code or dtx.result_code} ({dtx.result_name}) "
                        f"for {dtx.command_abbrev} (IMPU: {dtx.public_identity or 'N/A'})."
                    ),
                    frame_number=dtx.answer_frame or dtx.request_frame,
                    node=dtx.origin_host or "HSS",
                )
            )

    deductions = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
    score = max(0, 100 - sum(deductions.get(v.severity, 10) for v in violations))
    return violations, score
