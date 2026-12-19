"""Streaming TShark -T fields runner for constant-memory multi-GB PCAP analysis.

NEVER uses -T json or -T pdml. Streams tab-delimited fields line by line
from tshark stdout so 100 GB captures run with flat O(1) worker RAM.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import structlog

logger = structlog.get_logger(__name__)

# Ordered TShark field list extracted in a single streaming pass.
# Using -E occurrence=f keeps output strictly 1 line per packet.
TSHARK_FIELDS: list[str] = [
    "frame.number",               # 0
    "frame.time_epoch",           # 1
    "frame.len",                  # 2
    "_ws.col.Protocol",           # 3
    "ip.src",                     # 4
    "ip.dst",                     # 5
    "ipv6.src",                   # 6
    "ipv6.dst",                   # 7
    "tcp.srcport",                # 8
    "tcp.dstport",                # 9
    "udp.srcport",                # 10
    "udp.dstport",                # 11
    "sctp.srcport",               # 12
    "sctp.dstport",               # 13
    # SIP fields (all occurrences aggregated with | for Via / Record-Route / Route)
    "sip.Call-ID",                # 14
    "sip.Method",                 # 15
    "sip.Status-Code",            # 16
    "sip.Status-Line",            # 17
    "sip.Request-Line",           # 18
    "sip.From",                   # 19
    "sip.To",                     # 20
    "sip.CSeq",                   # 21
    "sip.Via",                    # 22
    "sip.Contact",                # 23
    "sip.Record-Route",           # 24
    "sip.Route",                  # 25
    "sip.Expires",                # 26
    "sip.P-Asserted-Identity",    # 27
    "sip.P-Access-Network-Info",  # 28
    "sip.P-Charging-Vector",      # 29
    "sip.icid_value",             # 30
    "sip.P-Charging-Function-Addresses",  # 31
    "sip.P-Visited-Network-ID",   # 32
    "sip.Max-Forwards",           # 33
    "sip.Session-Expires",        # 34
    "sip.Privacy",                # 35
    "sip.History-Info",           # 36
    "sip.Diversion",              # 37
    "sip.Allow",                  # 38
    "sip.Reason",                 # 39
    "sip.User-Agent",             # 40
    "sip.Server",                 # 41
    "sip.Require",                # 42
    "sip.Supported",              # 43
    "sip.RSeq",                   # 44
    "sip.RAck",                   # 45
    "sip.Authorization",          # 46
    "sip.WWW-Authenticate",       # 47
    "sip.Content-Type",           # 48
    "sdp.media.proto",            # 49
    "sdp.media_attr",             # 50
    # Diameter fields
    "diameter.cmd.code",          # 51
    "diameter.flags.request",     # 52
    "diameter.applicationId",     # 53
    "diameter.Session-Id",        # 54
    "diameter.Origin-Host",       # 55
    "diameter.Destination-Host",  # 56
    "diameter.Result-Code",       # 57
    "diameter.Experimental-Result-Code",  # 58
    "diameter.Public-Identity",   # 59
    "diameter.User-Name",         # 60
    "diameter.Framed-IP-Address", # 61
    # DNS / HTTP2 / RTP / RTCP / TLS fields
    "dns.qry.name",               # 62
    "dns.flags.rcode",            # 63
    "http2.headers.method",       # 64
    "http2.headers.path",         # 65
    "http2.headers.status",       # 66
    "rtp.ssrc",                   # 67
    "rtcp.ssrc.fraction",         # 68
    "tls.handshake.type",         # 69
]

# Display filter limiting tshark output to IMS-relevant protocols
IMS_DISPLAY_FILTER = (
    "sip || diameter || rtp || rtcp || dns || sctp || http2 || tls || tcp || udp"
)


@dataclass(slots=True)
class RawPacketRecord:
    """Compact slot-based record representing one streamed packet from TShark."""

    frame_number: int
    timestamp: datetime
    packet_len: int
    protocol: str
    transport: str
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    fields: dict[str, str] = field(default_factory=dict)


def _safe_int(val: str) -> int | None:
    if not val:
        return None
    try:
        return int(val.split("|")[0].split(",")[0].strip())
    except ValueError:
        return None


def _normalize_protocol(ws_proto: str, fields_map: dict[str, str]) -> str:
    """Normalize Wireshark _ws.col.Protocol to one of the supported IMS Copilot protocols."""
    p = (ws_proto or "").upper()
    if fields_map.get("sip.Call-ID") or "SIP" in p:
        return "SIP"
    if fields_map.get("diameter.cmd.code") or "DIAMETER" in p:
        return "Diameter"
    if "RTCP" in p or fields_map.get("rtcp.ssrc.fraction"):
        return "RTCP"
    if "RTP" in p or fields_map.get("rtp.ssrc"):
        return "RTP"
    if "DNS" in p or fields_map.get("dns.qry.name"):
        return "DNS"
    if "HTTP2" in p or fields_map.get("http2.headers.path"):
        return "HTTP2"
    if "TLS" in p or "SSL" in p or fields_map.get("tls.handshake.type"):
        return "TLS"
    if "SCTP" in p:
        return "SCTP"
    if "TCP" in p:
        return "TCP"
    if "UDP" in p:
        return "UDP"
    return ws_proto or "UDP"


def parse_tshark_line(line: str) -> RawPacketRecord | None:
    """Parse a single tab-separated line emitted by `tshark -T fields`."""
    raw = line.rstrip("\r\n")
    if not raw:
        return None
    parts = raw.split("\t")
    if len(parts) < 14:
        return None
    # Pad missing trailing tabs if tshark omits empty tail fields
    if len(parts) < len(TSHARK_FIELDS):
        parts.extend([""] * (len(TSHARK_FIELDS) - len(parts)))

    frame_num = _safe_int(parts[0])
    if frame_num is None:
        return None

    try:
        epoch = float(parts[1])
    except ValueError:
        epoch = 0.0
    ts = datetime.fromtimestamp(epoch, tz=timezone.utc)
    pkt_len = _safe_int(parts[2]) or 0

    src_ip = parts[4] or parts[6] or "0.0.0.0"
    dst_ip = parts[5] or parts[7] or "0.0.0.0"

    tcp_sp, tcp_dp = _safe_int(parts[8]), _safe_int(parts[9])
    udp_sp, udp_dp = _safe_int(parts[10]), _safe_int(parts[11])
    sctp_sp, sctp_dp = _safe_int(parts[12]), _safe_int(parts[13])

    if sctp_sp is not None or sctp_dp is not None:
        transport, src_port, dst_port = "SCTP", sctp_sp, sctp_dp
    elif tcp_sp is not None or tcp_dp is not None:
        transport, src_port, dst_port = "TCP", tcp_sp, tcp_dp
    elif udp_sp is not None or udp_dp is not None:
        transport, src_port, dst_port = "UDP", udp_sp, udp_dp
    else:
        transport, src_port, dst_port = "IP", None, None

    extracted: dict[str, str] = {}
    for idx in range(14, len(TSHARK_FIELDS)):
        val = parts[idx].strip()
        if val:
            extracted[TSHARK_FIELDS[idx]] = val

    protocol = _normalize_protocol(parts[3], extracted)
    return RawPacketRecord(
        frame_number=frame_num,
        timestamp=ts,
        packet_len=pkt_len,
        protocol=protocol,
        transport=transport,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        fields=extracted,
    )


def build_tshark_command(pcap_path: Path, tshark_bin: str = "tshark") -> list[str]:
    """Construct the memory-safe streaming TShark -T fields command."""
    cmd = [
        tshark_bin,
        "-r",
        str(pcap_path),
        "-n",                        # Disable DNS name resolution for high throughput
        "-l",                        # Flush stdout after every packet
        "-Y",
        IMS_DISPLAY_FILTER,
        "-T",
        "fields",
        "-E",
        "header=n",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=|",
        "-E",
        "quote=n",
    ]
    for field_name in TSHARK_FIELDS:
        cmd.extend(["-e", field_name])
    return cmd


def stream_pcap_packets(
    pcap_path: Path,
    tshark_bin: str = "tshark",
    read_buffer_bytes: int = 4 * 1024 * 1024,
) -> Iterator[RawPacketRecord]:
    """Stream packets from .pcap or .pcapng using TShark -T fields in O(1) memory."""
    if not pcap_path.exists():
        raise FileNotFoundError(f"Capture file not found: {pcap_path}")

    cmd = build_tshark_command(pcap_path, tshark_bin=tshark_bin)
    logger.info("starting_tshark_stream", path=str(pcap_path), field_count=len(TSHARK_FIELDS))

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=read_buffer_bytes,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None

    try:
        for line in proc.stdout:
            record = parse_tshark_line(line)
            if record is not None:
                yield record
    finally:
        proc.stdout.close()
        stderr_out = proc.stderr.read().strip()
        proc.stderr.close()
        rc = proc.wait()
        if rc != 0:
            logger.error("tshark_stream_error", return_code=rc, stderr=stderr_out[:1000])
            raise RuntimeError(f"TShark failed (exit={rc}): {stderr_out[:500]}")
        logger.info("tshark_stream_completed", path=str(pcap_path))
