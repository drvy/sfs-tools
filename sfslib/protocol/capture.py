"""Copy SmartFox TCP off a tunnel interface and print or hand off each frame."""

from __future__ import annotations

import json
import socket
import time
from typing import Any

from .decode import Flow, StreamDecoder, ipv4_packets, tcp_pieces
from .format import format_message


def emit(direction: str, endpoints: str, record: dict[str, Any], show_ping: bool, as_json: bool) -> None:
    """Print one message. JSON keeps the previous full object."""
    if record.get("action") == "PingPong" and not show_ping:
        return
    if as_json:
        cmd = record.get("cmd") or record.get("action")
        line: dict[str, Any] = {
            "t": time.strftime("%H:%M:%S"),
            "dir": direction,
            "flow": endpoints,
            "cmd": cmd,
            "ctrl": record.get("ctrl"),
            "action": record.get("action"),
            "params": record.get("params"),
        }
        if "room" in record:
            line["room"] = record["room"]
        if record.get("encrypted"):
            line = {"t": line["t"], "dir": direction, "flow": endpoints, "encrypted": True, "len": record.get("len")}
        print(json.dumps(line, ensure_ascii=False, default=str), flush=True)
        return
    print(format_message(direction, record), flush=True)


def sniff(iface: str, show_ping: bool, as_json: bool, handler: Any = None, stop: Any = None) -> None:
    """Copy TCP off iface. Packets are not altered. handler replaces printing."""
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    try:
        raw.bind((iface, 0))
        if stop is not None:
            raw.settimeout(0.5)
        flows: dict[tuple[str, str], Flow] = {}
        if handler is None:
            print(f"reading {iface} (copy only; --json for the full object)", flush=True)
        while True:
            if stop is not None and stop.is_set():
                return
            try:
                frame = raw.recv(65535)
            except (TimeoutError, socket.timeout):
                continue
            ip = ipv4_packets(frame)
            if ip is None:
                continue
            parsed = tcp_pieces(ip)
            if parsed is None:
                continue
            src, dst, seq, payload, flags = parsed
            sport = int(src.rsplit(":", 1)[1])
            dport = int(dst.rsplit(":", 1)[1])
            if sport not in (9000, 9001) and dport not in (9000, 9001):
                continue
            if not payload and not flags & 0x02:
                continue
            flow = flows.get((src, dst))
            if flow is None:
                flow = Flow()
                flows[(src, dst)] = flow
            if flags & 0x02:
                flow.next_seq = seq + 1
                flow.decoder = StreamDecoder()
                continue
            if not payload:
                continue
            if flow.next_seq is None:
                flow.next_seq = seq
            if seq < flow.next_seq:
                continue
            if seq > flow.next_seq:
                flow.pending[seq] = payload
                continue
            chunks = [payload]
            flow.next_seq = seq + len(payload)
            while flow.next_seq in flow.pending:
                more = flow.pending.pop(flow.next_seq)
                chunks.append(more)
                flow.next_seq += len(more)
            direction = "c2s" if src.startswith("10.88.0.") else "s2c"
            endpoints = f"{src} -> {dst}"
            for chunk in chunks:
                for record in flow.decoder.feed(chunk):
                    if handler is not None:
                        handler(direction, endpoints, record)
                    else:
                        emit(direction, endpoints, record, show_ping, as_json)
    finally:
        raw.close()
