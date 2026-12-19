"""Call State Detection and Failure Point Isolation Engine."""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas.domain import CallState, NetworkFunction


@dataclass(slots=True)
class EventSnapshot:
    frame_number: int
    protocol: str
    src_ip: str
    dst_ip: str
    src_nf: NetworkFunction
    dst_nf: NetworkFunction
    src_node_name: str
    dst_node_name: str
    method_or_cmd: str | None
    response_code: int | None
    cseq: str | None
    is_request: bool
    is_error: bool
    summary: str
    headers: dict


@dataclass(slots=True)
class StateAndFailureResult:
    call_state: CallState
    final_response_code: int | None
    final_reason_phrase: str | None
    failure_node: NetworkFunction | None
    failure_node_name: str | None
    failure_node_ip: str | None
    failure_packet_number: int | None


def detect_call_state(events: list[EventSnapshot], initial_method: str) -> tuple[CallState, int | None, str | None]:
    """Classify the IMS call state from ordered SIP protocol events."""
    sip_events = [e for e in events if e.protocol == "SIP"]
    if not sip_events:
        return CallState.INCOMPLETE, None, None

    methods = [e.method_or_cmd for e in sip_events if e.is_request and e.method_or_cmd]
    responses = [e for e in sip_events if not e.is_request and e.response_code is not None]

    # Look at responses belonging to the initial transaction first (INVITE/REGISTER/etc.)
    init_responses = [
        r for r in responses
        if (r.cseq and initial_method in r.cseq.upper()) or r.method_or_cmd == initial_method
    ]
    target_responses = init_responses or responses

    final_resp = None
    for r in target_responses:
        if r.response_code is not None and r.response_code >= 200:
            final_resp = r

    # Handle CANCEL explicitly (only if INVITE did not already fail with another 4xx/5xx/6xx)
    if "CANCEL" in methods:
        if final_resp and final_resp.response_code == 200 and initial_method == "INVITE":
            return CallState.SUCCESS, 200, _extract_reason(final_resp)
        if final_resp is None or final_resp.response_code == 487 or final_resp.response_code < 400:
            return CallState.CANCELLED, (final_resp.response_code if final_resp else 487), "Request Terminated (CANCEL)"

    if final_resp is None:
        # No final >= 200 response seen
        if any(r.response_code in (100, 180, 183) for r in target_responses):
            return CallState.INCOMPLETE, target_responses[-1].response_code, _extract_reason(target_responses[-1])
        # Single request with retransmissions and zero responses suggests timeout
        if len(sip_events) >= 2 and all(e.is_request for e in sip_events):
            return CallState.TIMEOUT, 408, "No SIP response received (Timeout)"
        return CallState.INCOMPLETE, None, None

    code = final_resp.response_code or 0
    reason = _extract_reason(final_resp)

    if 200 <= code < 300:
        # Special case: REGISTER challenged with 401 and later succeeded with 200
        return CallState.SUCCESS, code, reason

    # 401/407 during REGISTER is normal challenge unless registration never finishes with 200
    if code in (401, 407) and initial_method == "REGISTER":
        if any(r.response_code == 200 for r in target_responses):
            return CallState.SUCCESS, 200, "OK"
        return CallState.FAILED, code, reason

    if code in (486, 600):
        return CallState.BUSY, code, reason
    if code in (404, 410, 604):
        return CallState.USER_NOT_FOUND, code, reason
    if code in (408, 504):
        return CallState.TIMEOUT, code, reason
    if code in (603, 606):
        return CallState.DECLINED, code, reason
    if code == 487:
        return CallState.CANCELLED, code, reason
    if code >= 400:
        return CallState.FAILED, code, reason

    return CallState.INCOMPLETE, code, reason


def _extract_reason(ev: EventSnapshot) -> str:
    sl = ev.headers.get("Status-Line", "")
    if sl:
        parts = sl.split(" ", 2)
        if len(parts) == 3:
            return parts[2].strip()
    return ev.summary


def detect_failure_point(
    events: list[EventSnapshot],
    call_state: CallState,
    initial_method: str,
) -> StateAndFailureResult:
    """Identify the FIRST network element generating the failure in the signaling chain.

    Example: UE -> P-CSCF -> I-CSCF -> S-CSCF -> TAS; TAS emits 503, S-CSCF/P-CSCF
    relay 503 back toward UE. The first node sending >=400 (ignoring normal REGISTER 401
    challenges when followed by 200) is TAS.
    """
    final_state, final_code, final_reason = detect_call_state(events, initial_method)
    if call_state != CallState.INCOMPLETE:
        final_state = call_state

    if final_state == CallState.SUCCESS:
        return StateAndFailureResult(
            call_state=final_state,
            final_response_code=final_code,
            final_reason_phrase=final_reason,
            failure_node=None,
            failure_node_name=None,
            failure_node_ip=None,
            failure_packet_number=None,
        )

    # Search chronologically for the first fatal error response in SIP or Diameter
    for ev in events:
        if ev.protocol == "SIP" and not ev.is_request and ev.response_code is not None:
            code = ev.response_code
            # Ignore 401/407 auth challenges on REGISTER if another REGISTER followed
            if code in (401, 407) and initial_method == "REGISTER":
                has_followup_reg = any(
                    later.frame_number > ev.frame_number
                    and later.protocol == "SIP"
                    and later.method_or_cmd == "REGISTER"
                    for later in events
                )
                if has_followup_reg:
                    continue
            if code >= 400:
                return StateAndFailureResult(
                    call_state=final_state,
                    final_response_code=final_code or code,
                    final_reason_phrase=final_reason or _extract_reason(ev),
                    failure_node=ev.src_nf,
                    failure_node_name=ev.src_node_name,
                    failure_node_ip=ev.src_ip,
                    failure_packet_number=ev.frame_number,
                )

    # Check if a Diameter error occurred (e.g., HSS or PCRF failed before SIP answer)
    for ev in events:
        if ev.protocol == "Diameter" and ev.is_error:
            return StateAndFailureResult(
                call_state=final_state,
                final_response_code=final_code,
                final_reason_phrase=final_reason or ev.summary,
                failure_node=ev.src_nf,
                failure_node_name=ev.src_node_name,
                failure_node_ip=ev.src_ip,
                failure_packet_number=ev.frame_number,
            )

    # Timeout / Incomplete: the last destination hop that failed to respond
    sip_reqs = [e for e in events if e.protocol == "SIP" and e.is_request]
    if sip_reqs:
        last_req = sip_reqs[-1]
        return StateAndFailureResult(
            call_state=final_state,
            final_response_code=final_code,
            final_reason_phrase=final_reason or "No response from downstream node",
            failure_node=last_req.dst_nf,
            failure_node_name=last_req.dst_node_name,
            failure_node_ip=last_req.dst_ip,
            failure_packet_number=last_req.frame_number,
        )

    return StateAndFailureResult(
        call_state=final_state,
        final_response_code=final_code,
        final_reason_phrase=final_reason,
        failure_node=None,
        failure_node_name=None,
        failure_node_ip=None,
        failure_packet_number=None,
    )
