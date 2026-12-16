"""Diameter Cx/Dx, Rx, Gx, Sh protocol parser for IMS correlation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# 3GPP Diameter Application IDs
DIAMETER_APPLICATIONS: dict[int, str] = {
    16777216: "Cx",     # 3GPP Cx/Dx (CSCF <-> HSS)
    16777217: "Sh",     # 3GPP Sh (TAS/AS <-> HSS)
    16777236: "Rx",     # 3GPP Rx (P-CSCF <-> PCRF/PCF)
    16777238: "Gx",     # 3GPP Gx (PCEF/PGW/SMF <-> PCRF/PCF)
    4: "Ro",            # Online Charging
    3: "Rf",            # Offline Charging
}

# 3GPP Diameter Command Codes
DIAMETER_COMMANDS: dict[int, tuple[str, str]] = {
    300: ("UAR", "UAA"),  # User-Authorization-Request / Answer (Cx)
    301: ("SAR", "SAA"),  # Server-Assignment-Request / Answer (Cx)
    302: ("LIR", "LIA"),  # Location-Info-Request / Answer (Cx)
    303: ("MAR", "MAA"),  # Multimedia-Auth-Request / Answer (Cx)
    304: ("RTR", "RTA"),  # Registration-Termination (Cx)
    305: ("PPR", "PPA"),  # Push-Profile (Cx)
    306: ("UDR", "UDA"),  # User-Data (Sh)
    307: ("PUR", "PUA"),  # Profile-Update (Sh)
    265: ("AAR", "AAA"),  # AA-Request / Answer (Rx)
    258: ("RAR", "RAA"),  # Re-Auth-Request / Answer (Rx/Gx)
    275: ("STR", "STA"),  # Session-Termination (Rx)
    274: ("ASR", "ASA"),  # Abort-Session (Rx)
    272: ("CCR", "CCA"),  # Credit-Control (Gx/Ro)
}

DIAMETER_RESULT_NAMES: dict[int, str] = {
    2001: "DIAMETER_SUCCESS",
    2002: "DIAMETER_LIMITED_SUCCESS",
    3001: "DIAMETER_COMMAND_UNSUPPORTED",
    3002: "DIAMETER_UNABLE_TO_DELIVER",
    3003: "DIAMETER_REALM_NOT_SERVED",
    3004: "DIAMETER_TOO_BUSY",
    3007: "DIAMETER_APPLICATION_UNSUPPORTED",
    4001: "DIAMETER_AUTHENTICATION_REJECTED",
    4100: "DIAMETER_USER_DATA_NOT_AVAILABLE",
    5001: "DIAMETER_ERROR_USER_UNKNOWN",
    5002: "DIAMETER_ERROR_ROAMING_NOT_ALLOWED",
    5003: "DIAMETER_ERROR_IDENTITIES_DONT_MATCH",
    5004: "DIAMETER_ERROR_USER_DATA_NOT_AVAILABLE",
    5005: "DIAMETER_ERROR_PRIOR_UPDATE_IN_PROGRESS",
    5006: "DIAMETER_ERROR_TOO_MUCH_DATA",
    5007: "DIAMETER_ERROR_OPERATION_NOT_ALLOWED",
    5012: "DIAMETER_UNABLE_TO_COMPLY",
    5030: "DIAMETER_USER_UNKNOWN",
    5031: "DIAMETER_RATING_FAILED",
    5061: "DIAMETER_ERROR_INVALID_SERVICE_INFORMATION",
    5063: "DIAMETER_ERROR_IP_CAN_SESSION_NOT_AVAILABLE",
    5065: "DIAMETER_ERROR_UNAUTHORIZED_SERVICE_INFO",
}


@dataclass(slots=True)
class ParsedDiameterMessage:
    session_id: str
    application_id: int
    interface_name: str
    command_code: int
    command_abbrev: str
    is_request: bool
    origin_host: str | None
    destination_host: str | None
    public_identity: str | None
    user_name: str | None
    framed_ip: str | None
    result_code: int | None
    experimental_result_code: int | None
    result_name: str | None
    is_error: bool
    summary: str
    avp_summary: dict[str, Any] = field(default_factory=dict)


def _parse_bool_flag(val: str) -> bool:
    return val.strip().lower() in {"1", "true", "set"}


def _parse_int(val: str) -> int | None:
    if not val:
        return None
    try:
        return int(val.strip().split(",")[0])
    except ValueError:
        return None


def parse_diameter_fields(fields: dict[str, str]) -> ParsedDiameterMessage | None:
    """Parse extracted TShark Diameter fields into a structured transaction message."""
    cmd_code = _parse_int(fields.get("diameter.cmd.code", ""))
    session_id = fields.get("diameter.Session-Id", "").strip()
    if cmd_code is None or not session_id:
        return None

    is_request = _parse_bool_flag(fields.get("diameter.flags.request", "1"))
    app_id = _parse_int(fields.get("diameter.applicationId", "")) or 0
    interface_name = DIAMETER_APPLICATIONS.get(app_id, "Cx" if 300 <= cmd_code <= 305 else "Rx")

    req_abbr, ans_abbr = DIAMETER_COMMANDS.get(cmd_code, (f"CMD{cmd_code}R", f"CMD{cmd_code}A"))
    command_abbrev = req_abbr if is_request else ans_abbr

    result_code = _parse_int(fields.get("diameter.Result-Code", ""))
    exp_result_code = _parse_int(fields.get("diameter.Experimental-Result-Code", ""))

    effective_code = exp_result_code if exp_result_code is not None else result_code
    result_name = DIAMETER_RESULT_NAMES.get(effective_code) if effective_code else None
    if effective_code and not result_name:
        result_name = f"DIAMETER_CODE_{effective_code}"

    is_error = (not is_request) and effective_code is not None and effective_code >= 3000

    origin_host = fields.get("diameter.Origin-Host", "").strip() or None
    destination_host = fields.get("diameter.Destination-Host", "").strip() or None
    public_identity = fields.get("diameter.Public-Identity", "").strip() or None
    user_name = fields.get("diameter.User-Name", "").strip() or None
    framed_ip = fields.get("diameter.Framed-IP-Address", "").strip() or None

    summary = f"Diameter {interface_name} {command_abbrev}"
    if not is_request and result_name:
        summary = f"{summary} ({effective_code} {result_name})"

    avp_summary = {
        k.replace("diameter.", ""): v
        for k, v in fields.items()
        if k.startswith("diameter.") and v
    }

    return ParsedDiameterMessage(
        session_id=session_id,
        application_id=app_id,
        interface_name=interface_name,
        command_code=cmd_code,
        command_abbrev=command_abbrev,
        is_request=is_request,
        origin_host=origin_host,
        destination_host=destination_host,
        public_identity=public_identity,
        user_name=user_name,
        framed_ip=framed_ip,
        result_code=result_code,
        experimental_result_code=exp_result_code,
        result_name=result_name,
        is_error=is_error,
        summary=summary,
        avp_summary=avp_summary,
    )
