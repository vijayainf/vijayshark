"""SIP message parser & IMS procedure classifier."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.schemas.domain import IMSProcedure

_SIP_URI_RE = re.compile(r"(sips?:[^>;\s]+|tel:[^>;\s]+)", re.IGNORECASE)
_MSISDN_RE = re.compile(r"(?:sip:|tel:)(\+?[0-9]{5,18})", re.IGNORECASE)
_Q850_RE = re.compile(r"Q\.850\s*;\s*cause\s*=\s*(\d+)", re.IGNORECASE)
_AUTH_USER_RE = re.compile(r'username\s*=\s*"([^"]+)"', re.IGNORECASE)
_STATUS_PHRASE_RE = re.compile(r"^SIP/2\.0\s+\d{3}\s+(.+)$", re.IGNORECASE)
_REQ_URI_RE = re.compile(r"^[A-Z]+\s+(\S+)\s+SIP/2\.0", re.IGNORECASE)
_ICID_RE = re.compile(r'icid-value\s*=\s*"?([^";\s,]+)"?', re.IGNORECASE)
_CONTACT_EXPIRES_RE = re.compile(r";\s*expires\s*=\s*(\d+)", re.IGNORECASE)


@dataclass(slots=True)
class ParsedSipMessage:
    call_id: str
    icid_value: str | None
    method: str | None
    response_code: int | None
    reason_phrase: str | None
    cseq: str | None
    cseq_method: str | None
    from_uri: str | None
    to_uri: str | None
    request_uri: str | None
    caller_msisdn: str | None
    callee_msisdn: str | None
    impu: str | None
    impi: str | None
    pai_uri: str | None
    p_ani: str | None
    p_charging_vector: str | None
    expires: str | None
    record_route: str | None
    route: str | None
    q850_cause: int | None
    reason_header: str | None
    user_agent: str | None
    require: str | None
    supported: str | None
    rseq: str | None
    rack: str | None
    contact: str | None
    via: str | None
    content_type: str | None
    sdp_proto: str | None
    sdp_attrs: str | None
    is_request: bool
    is_error: bool
    summary: str
    headers: dict[str, Any] = field(default_factory=dict)


def extract_uri(header_val: str | None) -> str | None:
    if not header_val:
        return None
    m = _SIP_URI_RE.search(header_val)
    return m.group(1) if m else header_val.strip()


def extract_msisdn(uri: str | None) -> str | None:
    if not uri:
        return None
    m = _MSISDN_RE.search(uri)
    if m:
        return m.group(1)
    # Handle user part before @ if numeric
    cleaned = uri.replace("sip:", "").replace("sips:", "").split("@")[0]
    digits = re.sub(r"[^0-9+]", "", cleaned)
    return digits if len(digits) >= 5 else None


def parse_sip_fields(fields: dict[str, str]) -> ParsedSipMessage | None:
    """Parse extracted TShark SIP fields into a structured SIP message object."""
    call_id = fields.get("sip.Call-ID", "").split("|")[0].strip()
    if not call_id:
        return None

    method = fields.get("sip.Method", "").split("|")[0].strip().upper() or None
    status_str = fields.get("sip.Status-Code", "").split("|")[0].strip()
    response_code = int(status_str) if status_str.isdigit() else None

    pcv = fields.get("sip.P-Charging-Vector", "").strip() or None
    icid_value = fields.get("sip.icid_value", "").split("|")[0].strip() or None
    if not icid_value and pcv:
        im = _ICID_RE.search(pcv)
        if im:
            icid_value = im.group(1)

    contact_val = fields.get("sip.Contact", "").strip() or None
    expires_val = fields.get("sip.Expires", "").split("|")[0].strip() or None
    if not expires_val and contact_val:
        em = _CONTACT_EXPIRES_RE.search(contact_val)
        if em:
            expires_val = em.group(1)

    status_line = fields.get("sip.Status-Line", "").strip()
    request_line = fields.get("sip.Request-Line", "").strip()

    reason_phrase: str | None = None
    if status_line:
        m = _STATUS_PHRASE_RE.match(status_line)
        if m:
            reason_phrase = m.group(1).strip()

    request_uri: str | None = None
    if request_line:
        m = _REQ_URI_RE.match(request_line)
        if m:
            request_uri = m.group(1).strip()

    cseq = fields.get("sip.CSeq", "").strip() or None
    cseq_method: str | None = None
    if cseq:
        parts = cseq.split()
        if len(parts) >= 2:
            cseq_method = parts[-1].upper()

    from_uri = extract_uri(fields.get("sip.From"))
    to_uri = extract_uri(fields.get("sip.To"))
    pai_uri = extract_uri(fields.get("sip.P-Asserted-Identity"))

    caller_msisdn = extract_msisdn(pai_uri) or extract_msisdn(from_uri)
    callee_msisdn = extract_msisdn(request_uri) or extract_msisdn(to_uri)

    # IMPU & IMPI extraction
    impu = pai_uri or (from_uri if method == "REGISTER" else None) or to_uri
    impi: str | None = None
    auth_hdr = fields.get("sip.Authorization", "")
    if auth_hdr:
        um = _AUTH_USER_RE.search(auth_hdr)
        if um:
            impi = um.group(1)

    reason_hdr = fields.get("sip.Reason", "").strip() or None
    q850_cause: int | None = None
    if reason_hdr:
        qm = _Q850_RE.search(reason_hdr)
        if qm:
            q850_cause = int(qm.group(1))

    is_request = method is not None and response_code is None
    is_error = response_code is not None and response_code >= 400

    if is_request:
        summary = f"SIP {method} {request_uri or to_uri or ''}".strip()
    else:
        summary = f"SIP {response_code} {reason_phrase or ''} ({cseq_method or ''})".strip()

    headers: dict[str, Any] = {
        k.replace("sip.", ""): v
        for k, v in fields.items()
        if k.startswith(("sip.", "sdp.")) and v
    }

    return ParsedSipMessage(
        call_id=call_id,
        icid_value=icid_value,
        method=method or cseq_method,
        response_code=response_code,
        reason_phrase=reason_phrase,
        cseq=cseq,
        cseq_method=cseq_method,
        from_uri=from_uri,
        to_uri=to_uri,
        request_uri=request_uri,
        caller_msisdn=caller_msisdn,
        callee_msisdn=callee_msisdn,
        impu=impu,
        impi=impi,
        pai_uri=pai_uri,
        p_ani=fields.get("sip.P-Access-Network-Info", "").strip() or None,
        p_charging_vector=pcv,
        expires=expires_val,
        record_route=fields.get("sip.Record-Route", "").strip() or None,
        route=fields.get("sip.Route", "").strip() or None,
        q850_cause=q850_cause,
        reason_header=reason_hdr,
        user_agent=fields.get("sip.User-Agent", "").strip() or None,
        require=fields.get("sip.Require", "").strip() or None,
        supported=fields.get("sip.Supported", "").strip() or None,
        rseq=fields.get("sip.RSeq", "").strip() or None,
        rack=fields.get("sip.RAck", "").strip() or None,
        contact=contact_val,
        via=fields.get("sip.Via", "").strip() or None,
        content_type=fields.get("sip.Content-Type", "").strip() or None,
        sdp_proto=fields.get("sdp.media.proto", "").strip() or None,
        sdp_attrs=fields.get("sdp.media_attr", "").strip() or None,
        is_request=is_request,
        is_error=is_error,
        summary=summary,
        headers=headers,
    )


def classify_ims_procedure(messages: list[ParsedSipMessage], src_nfs: list[str] | None = None) -> IMSProcedure:
    """Classify the IMS procedure from a dialog's ordered SIP messages."""
    if not messages:
        return IMSProcedure.UNKNOWN

    methods = [m.method for m in messages if m.is_request and m.method]
    initial = methods[0] if methods else (messages[0].cseq_method or "")
    all_text = " ".join(
        filter(
            None,
            [
                *(m.request_uri or "" for m in messages),
                *(m.to_uri or "" for m in messages),
                *(m.p_ani or "" for m in messages),
                *(m.sdp_attrs or "" for m in messages),
                *(m.sdp_proto or "" for m in messages),
                *(m.content_type or "" for m in messages),
                *(m.contact or "" for m in messages),
            ],
        )
    ).lower()

    if initial == "REGISTER":
        return IMSProcedure.IMS_REGISTRATION
    if initial == "OPTIONS":
        return IMSProcedure.OPTIONS_KEEPALIVE
    if initial == "MESSAGE":
        return IMSProcedure.SMS_OVER_IMS
    if initial in {"SUBSCRIBE", "PUBLISH"} or (initial == "NOTIFY" and "presence" in all_text):
        return IMSProcedure.PRESENCE
    if initial == "REFER" or "REFER" in methods:
        return IMSProcedure.CALL_TRANSFER
    if "msrp" in all_text or "tcp/msrp" in all_text:
        return IMSProcedure.MSRP

    if initial == "INVITE":
        if "urn:service:sos" in all_text or "sos" in all_text or "112" in all_text or "911" in all_text:
            return IMSProcedure.EMERGENCY_CALL
        if "isfocus" in all_text or "conf" in all_text:
            return IMSProcedure.CONFERENCE_CALL
        if "srvcc" in all_text or "stn-sr" in all_text:
            return IMSProcedure.SRVCC
        if "sendonly" in all_text or "inactive" in all_text:
            return IMSProcedure.CALL_HOLD
        if len([m for m in methods if m == "INVITE"]) > 1 and "sendrecv" in all_text:
            return IMSProcedure.CALL_RESUME
        if "ieee-802.11" in all_text or "iwlan" in all_text:
            return IMSProcedure.VOWIFI
        if "3gpp-e-utran" in all_text or "3gpp-nr" in all_text:
            return IMSProcedure.VOLTE
        # Distinguish MO vs MT based on first hop NF if available
        if src_nfs and src_nfs[0] in {"UE", "P-CSCF"}:
            return IMSProcedure.MO_VOICE_CALL
        if src_nfs and src_nfs[0] in {"I-CSCF", "S-CSCF", "MGCF", "SBC"}:
            return IMSProcedure.MT_VOICE_CALL
        return IMSProcedure.MO_VOICE_CALL

    return IMSProcedure.UNKNOWN
