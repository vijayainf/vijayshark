"""Diameter Correlation Engine (Cx/Dx UAR, SAR, MAR, LIR & Rx AAR/RAR/STR)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class DiameterTxCandidate:
    session_id: str
    application_id: int
    interface_name: str
    command_code: int
    command_abbrev: str
    origin_host: str | None
    destination_host: str | None
    origin_ip: str | None
    destination_ip: str | None
    public_identity: str | None
    user_name: str | None
    framed_ip: str | None
    result_code: int | None
    experimental_result_code: int | None
    result_name: str | None
    is_error: bool
    request_frame: int | None
    answer_frame: int | None
    start_time: datetime | None
    end_time: datetime | None
    latency_ms: float | None
    avp_summary: dict


@dataclass(slots=True)
class SipCallCandidate:
    call_id: str
    impu: str | None
    impi: str | None
    caller_uri: str | None
    callee_uri: str | None
    caller_msisdn: str | None
    callee_msisdn: str | None
    source_ip: str | None
    node_ips: set[str]
    start_time: datetime | None
    end_time: datetime | None


@dataclass(slots=True)
class CorrelationMatch:
    call_id: str
    method: str
    confidence: float


def _normalize_id(val: str | None) -> str:
    if not val:
        return ""
    return val.strip().lower().replace("sip:", "").replace("tel:", "")


def score_diameter_to_sip(
    diam: DiameterTxCandidate,
    call: SipCallCandidate,
    window_sec: float = 5.0,
) -> CorrelationMatch | None:
    """Compute correlation confidence between a Diameter transaction and a SIP call."""
    # Check temporal overlap (+- window_sec)
    if diam.start_time and call.start_time and call.end_time:
        t_min = call.start_time.timestamp() - window_sec
        t_max = call.end_time.timestamp() + window_sec
        d_ts = diam.start_time.timestamp()
        if d_ts < t_min or d_ts > t_max:
            return None

    # 1. Exact Session-Id embedding Call-ID
    if call.call_id and call.call_id in diam.session_id:
        return CorrelationMatch(call_id=call.call_id, method="session_id_match", confidence=0.99)

    # 2. Public-Identity (IMPU) match
    diam_pub = _normalize_id(diam.public_identity)
    if diam_pub:
        sip_identities = {
            _normalize_id(call.impu),
            _normalize_id(call.caller_uri),
            _normalize_id(call.callee_uri),
        }
        sip_identities.discard("")
        if diam_pub in sip_identities:
            return CorrelationMatch(call_id=call.call_id, method="public_identity_match", confidence=0.95)
        if call.caller_msisdn and call.caller_msisdn in diam_pub:
            return CorrelationMatch(call_id=call.call_id, method="msisdn_public_id_match", confidence=0.90)
        if call.callee_msisdn and call.callee_msisdn in diam_pub:
            return CorrelationMatch(call_id=call.call_id, method="callee_public_id_match", confidence=0.88)

    # 3. User-Name (IMPI) match
    diam_user = _normalize_id(diam.user_name)
    if diam_user and call.impi and diam_user == _normalize_id(call.impi):
        return CorrelationMatch(call_id=call.call_id, method="impi_user_name_match", confidence=0.94)

    # 4. Framed-IP-Address match (Rx AAR for VoLTE/VoWiFi UE IP)
    if diam.framed_ip and call.source_ip and diam.framed_ip == call.source_ip:
        return CorrelationMatch(call_id=call.call_id, method="framed_ip_match", confidence=0.86)

    # 5. Shared CSCF/TAS node IP + tight 1.5s time window fallback
    shared_nodes = {ip for ip in (diam.origin_ip, diam.destination_ip) if ip} & call.node_ips
    if shared_nodes and diam.start_time and call.start_time:
        delta = abs(diam.start_time.timestamp() - call.start_time.timestamp())
        if delta <= 1.5:
            return CorrelationMatch(call_id=call.call_id, method="node_temporal_proximity", confidence=0.72)

    return None


def correlate_diameter_sessions(
    diam_txs: list[DiameterTxCandidate],
    sip_calls: list[SipCallCandidate],
    window_sec: float = 5.0,
) -> dict[int, CorrelationMatch]:
    """Match each Diameter transaction index to the highest-confidence SIP call."""
    matches: dict[int, CorrelationMatch] = {}
    for idx, diam in enumerate(diam_txs):
        best: CorrelationMatch | None = None
        for call in sip_calls:
            candidate = score_diameter_to_sip(diam, call, window_sec=window_sec)
            if candidate is not None and (best is None or candidate.confidence > best.confidence):
                best = candidate
        if best is not None:
            matches[idx] = best
    return matches
