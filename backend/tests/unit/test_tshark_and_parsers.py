"""Unit tests for TShark -T fields streaming parser, SIP parser, Diameter parser, and NF resolver."""

from pathlib import Path

from app.parsers.diameter_parser import parse_diameter_fields
from app.parsers.nf_resolver import NetworkElementResolver
from app.parsers.sip_parser import classify_ims_procedure, parse_sip_fields
from app.parsers.tshark_stream import TSHARK_FIELDS, build_tshark_command, parse_tshark_line
from app.schemas.domain import IMSProcedure, NetworkFunction


def test_tshark_command_uses_fields_never_json_or_pdml() -> None:
    cmd = build_tshark_command(Path("/data/captures/sample.pcapng"))
    assert "-T" in cmd
    idx = cmd.index("-T")
    assert cmd[idx + 1] == "fields"
    assert "json" not in cmd
    assert "pdml" not in cmd


def test_parse_tshark_line_sip_invite() -> None:
    cols = [""] * len(TSHARK_FIELDS)
    cols[0] = "4532"
    cols[1] = "1730000000.123456"
    cols[2] = "1024"
    cols[3] = "SIP/SDP"
    cols[4] = "10.10.3.10"
    cols[5] = "10.10.4.10"
    cols[8] = "5060"
    cols[9] = "5060"
    cols[14] = "call-12345@ims.core"
    cols[15] = "INVITE"
    cols[18] = "INVITE sip:+15550002222@ims.mnc001.mcc001.3gppnetwork.org SIP/2.0"
    cols[19] = "<sip:+15550001111@ims.mnc001.mcc001.3gppnetwork.org>;tag=abc"
    cols[20] = "<sip:+15550002222@ims.mnc001.mcc001.3gppnetwork.org>"
    cols[21] = "1 INVITE"
    cols[24] = "<sip:+15550001111@ims.mnc001.mcc001.3gppnetwork.org>"
    cols[25] = '3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010000001'

    pkt = parse_tshark_line("\t".join(cols))
    assert pkt is not None
    assert pkt.frame_number == 4532
    assert pkt.protocol == "SIP"
    assert pkt.transport == "TCP"

    sip = parse_sip_fields(pkt.fields)
    assert sip is not None
    assert sip.call_id == "call-12345@ims.core"
    assert sip.method == "INVITE"
    assert sip.caller_msisdn == "+15550001111"
    assert sip.callee_msisdn == "+15550002222"
    assert classify_ims_procedure([sip]) == IMSProcedure.VOLTE


def test_parse_diameter_cx_and_rx() -> None:
    uaa = parse_diameter_fields(
        {
            "diameter.cmd.code": "300",
            "diameter.flags.request": "0",
            "diameter.applicationId": "16777216",
            "diameter.Session-Id": "icscf01;100;1",
            "diameter.Origin-Host": "hss01.ims.local",
            "diameter.Destination-Host": "icscf01.ims.local",
            "diameter.Experimental-Result-Code": "5001",
            "diameter.Public-Identity": "sip:+15550002222@ims.local",
        }
    )
    assert uaa is not None
    assert uaa.interface_name == "Cx"
    assert uaa.command_abbrev == "UAA"
    assert uaa.is_error is True
    assert uaa.result_name == "DIAMETER_ERROR_USER_UNKNOWN"

    aar = parse_diameter_fields(
        {
            "diameter.cmd.code": "265",
            "diameter.flags.request": "1",
            "diameter.applicationId": "16777236",
            "diameter.Session-Id": "pcscf01;rx;999",
            "diameter.Framed-IP-Address": "100.64.1.25",
        }
    )
    assert aar is not None
    assert aar.interface_name == "Rx"
    assert aar.command_abbrev == "AAR"
    assert aar.is_error is False


def test_nf_resolver_known_and_heuristics() -> None:
    resolver = NetworkElementResolver(
        [{"name": "TAS01", "nf_type": "TAS", "ip_address": "10.10.4.10"}]
    )
    known = resolver.resolve("10.10.4.10", 5060, "SIP")
    assert known.nf_type == NetworkFunction.TAS
    assert known.name == "TAS01"

    inferred = resolver.resolve("10.20.1.5", 5060, "SIP", host_hint="scscf02.ims.local")
    assert inferred.nf_type == NetworkFunction.S_CSCF
