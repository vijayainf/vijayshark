"""vijayshark Local Web Server & Live Packet Capture Bridge (Zero Docker, Pure Python Stdlib).

1. Serves the vijayshark Web UI at http://127.0.0.1:8766
2. Streams live packets from PC network interfaces over ws://127.0.0.1:8765
   - Uses TShark if installed (all interfaces, BPF filters)
   - Falls back to Windows IPv4 raw socket capture (SIO_RCVALL) if TShark is absent
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import http.server
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import threading
import time
import webbrowser
from pathlib import Path

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
HOST = "127.0.0.1"
WS_PORT = 8765
HTTP_PORT = 8766
WEB_DIR = Path(__file__).resolve().parent / "web-app"


def find_tshark() -> str | None:
    found = shutil.which("tshark")
    if found:
        return found
    for candidate in (
        Path(r"C:\Program Files\Wireshark\tshark.exe"),
        Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
    ):
        if candidate.exists():
            return str(candidate)
    return None


def list_pc_interfaces() -> list[dict[str, str]]:
    tshark = find_tshark()
    interfaces: list[dict[str, str]] = []
    if tshark:
        proc = subprocess.run([tshark, "-D"], capture_output=True, text=True, check=False)
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            dot = line.find(".")
            if dot > 0:
                idx = line[:dot].strip()
                label = line[dot + 1 :].strip()
                interfaces.append({"id": idx, "label": f"[TShark] {idx}: {label}"})

    # Always include local IPv4 adapters for raw socket capture fallback
    seen_ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in seen_ips:
                seen_ips.add(ip)
                interfaces.append({"id": f"raw:{ip}", "label": f"[Python Raw IPv4] Adapter {ip}"})
    except Exception:
        pass
    if "127.0.0.1" not in seen_ips:
        interfaces.append({"id": "raw:127.0.0.1", "label": "[Python Raw IPv4] Loopback 127.0.0.1"})
    return interfaces


def encode_ws_text(text: str) -> bytes:
    payload = text.encode("utf-8")
    n = len(payload)
    if n < 126:
        header = struct.pack("!BB", 0x81, n)
    elif n < 65536:
        header = struct.pack("!BBH", 0x81, 126, n)
    else:
        header = struct.pack("!BBQ", 0x81, 127, n)
    return header + payload


async def read_ws_frame(reader: asyncio.StreamReader) -> str | None:
    hdr = await reader.readexactly(2)
    opcode = hdr[0] & 0x0F
    if opcode == 0x8:
        return None
    masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    mask_key = await reader.readexactly(4) if masked else b""
    data = bytearray(await reader.readexactly(length))
    if masked:
        for i in range(length):
            data[i] ^= mask_key[i % 4]
    return data.decode("utf-8", errors="replace")


async def _send_json(writer: asyncio.StreamWriter, obj: dict) -> None:
    writer.write(encode_ws_text(json.dumps(obj)))
    await writer.drain()


async def stream_tshark_live(
    iface: str,
    bpf_filter: str,
    writer: asyncio.StreamWriter,
    stop_event: asyncio.Event,
) -> None:
    tshark = find_tshark()
    if not tshark:
        await _send_json(writer, {"type": "error", "message": "TShark not found; switching to raw IPv4 mode."})
        return

    cmd = [tshark, "-i", iface, "-l", "-F", "pcap", "-w", "-"]
    if bpf_filter.strip() and "||" not in bpf_filter:
        cmd.extend(["-f", bpf_filter.strip()])

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    assert proc.stdout is not None
    try:
        global_hdr = await proc.stdout.readexactly(24)
        endian = "<" if global_hdr[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        link_type = struct.unpack(f"{endian}I", global_hdr[20:24])[0]

        while not stop_event.is_set():
            pkt_hdr = await proc.stdout.readexactly(16)
            ts_sec, ts_usec, incl_len, _ = struct.unpack(f"{endian}IIII", pkt_hdr)
            pkt_bytes = await proc.stdout.readexactly(incl_len)
            await _send_json(
                writer,
                {
                    "type": "packet",
                    "ts": ts_sec + ts_usec / 1_000_000.0,
                    "link_type": link_type,
                    "b64": base64.b64encode(pkt_bytes).decode("ascii"),
                },
            )
    except (asyncio.IncompleteReadError, ConnectionResetError):
        pass
    finally:
        if proc.returncode is None:
            proc.terminate()
            await proc.wait()


async def stream_raw_ipv4_live(
    bind_ip: str,
    writer: asyncio.StreamWriter,
    stop_event: asyncio.Event,
) -> None:
    """Pure-Python Windows SIO_RCVALL raw IPv4 capture (wraps IP packet in Ethernet header)."""
    eth_prefix = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00"
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sock.bind((bind_ip, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        if os.name == "nt" and hasattr(socket, "SIO_RCVALL"):
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        sock.setblocking(False)
    except PermissionError:
        await _send_json(
            writer,
            {
                "type": "error",
                "message": (
                    "Windows blocked raw socket capture (Administrator privileges required). "
                    "Right-click launch-vijayshark.bat -> 'Run as administrator', OR install Wireshark/TShark."
                ),
            },
        )
        if sock:
            sock.close()
        return
    except Exception as exc:
        await _send_json(writer, {"type": "error", "message": f"Raw capture failed on {bind_ip}: {exc}"})
        if sock:
            sock.close()
        return

    loop = asyncio.get_running_loop()
    try:
        while not stop_event.is_set():
            try:
                raw_ip = await asyncio.wait_for(loop.sock_recv(sock, 65535), timeout=0.5)
            except TimeoutError:
                continue
            frame_bytes = eth_prefix + raw_ip
            await _send_json(
                writer,
                {
                    "type": "packet",
                    "ts": time.time(),
                    "link_type": 1,
                    "b64": base64.b64encode(frame_bytes).decode("ascii"),
                },
            )
    finally:
        if os.name == "nt" and hasattr(socket, "SIO_RCVALL"):
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except Exception:
                pass
        sock.close()


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        req = (await reader.readuntil(b"\r\n\r\n")).decode("utf-8", errors="ignore")
    except Exception:
        writer.close()
        return

    ws_key = ""
    for line in req.splitlines():
        if line.lower().startswith("sec-websocket-key:"):
            ws_key = line.split(":", 1)[1].strip()
            break
    if not ws_key:
        writer.close()
        return

    accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode()).digest()).decode()
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    writer.write(resp.encode())
    await writer.drain()

    capture_task: asyncio.Task | None = None
    stop_event = asyncio.Event()

    try:
        while True:
            msg_text = await read_ws_frame(reader)
            if msg_text is None:
                break
            cmd = json.loads(msg_text)
            action = cmd.get("action")
            if action == "list_interfaces":
                await _send_json(writer, {"type": "interfaces", "interfaces": list_pc_interfaces()})
            elif action == "start_capture":
                if capture_task and not capture_task.done():
                    stop_event.set()
                    await capture_task
                stop_event = asyncio.Event()
                iface = str(cmd.get("iface", "any"))
                if iface.startswith("raw:") or not find_tshark():
                    bind_ip = iface.replace("raw:", "") if iface.startswith("raw:") else socket.gethostbyname(socket.gethostname())
                    capture_task = asyncio.create_task(stream_raw_ipv4_live(bind_ip, writer, stop_event))
                else:
                    capture_task = asyncio.create_task(
                        stream_tshark_live(iface, cmd.get("filter", ""), writer, stop_event)
                    )
            elif action == "stop_capture":
                stop_event.set()
                if capture_task:
                    await capture_task
    except Exception:
        pass
    finally:
        stop_event.set()
        if capture_task:
            capture_task.cancel()
        writer.close()


def start_http_server() -> None:
    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            pass

    handler = functools.partial(QuietHandler, directory=str(WEB_DIR))
    with socketserver.TCPServer((HOST, HTTP_PORT), handler) as httpd:
        httpd.serve_forever()


async def main() -> None:
    http_thread = threading.Thread(target=start_http_server, daemon=True)
    http_thread.start()

    ws_server = await asyncio.start_server(handle_client, HOST, WS_PORT)
    url = f"http://{HOST}:{HTTP_PORT}"
    print(f"vijayshark Web UI:            {url}")
    print(f"vijayshark Live Capture WS:   ws://{HOST}:{WS_PORT}")
    print(f"Detected TShark:              {find_tshark() or 'Not installed (Python raw IPv4 fallback active)'}")
    webbrowser.open(url)
    async with ws_server:
        await ws_server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
