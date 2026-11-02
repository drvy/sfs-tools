"""NFQUEUE netlink wire format: config/verdict messages and the packet handler.

handle_netlink is the glue between the kernel queue and Session.collect(); it
has no self-test of its own (covered end to end by core.py's splice tests).
"""

from __future__ import annotations

import socket
import struct
import sys
from typing import Any

from .iptables import QUEUE

NETLINK_NETFILTER = 12
NFNL_SUBSYS_QUEUE = 3
NF_DROP = 0
NF_ACCEPT = 1
NFQNL_MSG_PACKET = 0
NFQNL_MSG_VERDICT = 1
NFQNL_MSG_CONFIG = 2
NFQA_PACKET_HDR = 1
NFQA_VERDICT_HDR = 2
NFQA_PAYLOAD = 10
NFQA_CFG_CMD = 1
NFQA_CFG_PARAMS = 2
NFQA_CFG_QUEUE_MAXLEN = 3
NFQA_CFG_MASK = 4
NFQA_CFG_FLAGS = 5
NFQNL_CFG_CMD_BIND = 1
NFQNL_COPY_PACKET = 2
NFQA_CFG_F_FAIL_OPEN = 1
NLM_F_REQUEST = 1
NLM_F_ACK = 4
NLMSG_ERROR = 2
NLMSG_DONE = 3


def nla(kind: int, payload: bytes) -> bytes:
    """One netlink attribute, padded to 4 bytes."""
    body = struct.pack("HH", 4 + len(payload), kind) + payload
    return body + b"\x00" * ((4 - len(body) % 4) % 4)


def nlmsg(kind: int, body: bytes, seq: int) -> bytes:
    """One netlink request. The length field excludes alignment padding."""
    header = struct.pack("IHHII", 16 + len(body), kind, NLM_F_REQUEST | NLM_F_ACK, seq, 0)
    message = header + body
    return message + b"\x00" * ((4 - len(message) % 4) % 4)


def config_message(queue: int, attrs: bytes, seq: int) -> bytes:
    """Build an NFQUEUE config message for one queue."""
    kind = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG
    body = struct.pack(">BBH", socket.AF_INET, 0, queue) + attrs
    return nlmsg(kind, body, seq)


def bind_queue(sock: socket.socket) -> None:
    """Bind queue 29 and copy full packets. Fail-open if this process dies."""
    seq = 1
    messages = [
        config_message(QUEUE, nla(NFQA_CFG_CMD, struct.pack(">BBH", NFQNL_CFG_CMD_BIND, 0, socket.AF_INET)), seq),
        config_message(QUEUE, nla(NFQA_CFG_PARAMS, struct.pack(">IB", 65535, NFQNL_COPY_PACKET)), seq + 1),
        config_message(
            QUEUE,
            nla(NFQA_CFG_MASK, struct.pack(">I", NFQA_CFG_F_FAIL_OPEN))
            + nla(NFQA_CFG_FLAGS, struct.pack(">I", NFQA_CFG_F_FAIL_OPEN))
            + nla(NFQA_CFG_QUEUE_MAXLEN, struct.pack(">I", 4096)),
            seq + 2,
        ),
    ]
    for message in messages:
        sock.sendto(message, (0, 0))
        check_ack(sock)


def check_ack(sock: socket.socket) -> None:
    """Raise if the kernel rejected the last config message."""
    data = sock.recv(65535)
    offset = 0
    while offset + 16 <= len(data):
        length, kind, _flags, _seq, _pid = struct.unpack_from("IHHII", data, offset)
        if length < 16:
            break
        if kind == NLMSG_ERROR:
            code = struct.unpack_from("i", data, offset + 16)[0]
            if code != 0:
                raise RuntimeError(f"nfqueue config failed: {-code}")
        offset += (length + 3) & ~3


def verdict_message(packet_id: int, payload: bytes | None, seq: int, accept: bool = True) -> bytes:
    """Accept or drop one queued packet, replacing it when payload is set."""
    code = NF_ACCEPT if accept else NF_DROP
    kind = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT
    attrs = nla(NFQA_VERDICT_HDR, struct.pack(">II", code, packet_id))
    if payload is not None and accept:
        attrs += nla(NFQA_PAYLOAD, payload)
    body = struct.pack(">BBH", socket.AF_INET, 0, QUEUE) + attrs
    return nlmsg(kind, body, seq)


def parse_packet(data: bytes) -> tuple[int, bytes] | None:
    """Return the queue id and IP packet from one NFQUEUE packet message."""
    if len(data) < 4:
        return None
    attrs: dict[int, bytes] = {}
    offset = 4
    while offset + 4 <= len(data):
        attr_len, attr_type = struct.unpack_from("HH", data, offset)
        if attr_len < 4:
            break
        attrs[attr_type & 0x3FFF] = data[offset + 4 : offset + attr_len]
        offset += (attr_len + 3) & ~3
    header = attrs.get(NFQA_PACKET_HDR)
    payload = attrs.get(NFQA_PAYLOAD)
    if header is None or payload is None or len(header) < 7:
        return None
    packet_id = struct.unpack(">I", header[:4])[0]
    return packet_id, payload


def open_netlink() -> socket.socket:
    """Open a netfilter netlink socket and bind queue 29."""
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    sock.bind((0, 0))
    bind_queue(sock)
    sock.setblocking(False)
    return sock


def handle_netlink(session: Any, sock: socket.socket) -> None:
    """Verdict every queued packet, rewriting only the game flow."""
    try:
        data = sock.recv(262144)
    except BlockingIOError:
        return
    offset = 0
    while offset + 16 <= len(data):
        length, kind, _flags, _seq, _pid = struct.unpack_from("IHHII", data, offset)
        if length < 16:
            break
        body = data[offset + 16 : offset + length]
        message = kind & 0xFF
        if message == NFQNL_MSG_PACKET:
            parsed = parse_packet(body)
            if parsed is None:
                session.seq += 1
                sock.sendto(verdict_message(0, None, session.seq), (0, 0))
            else:
                packet_id, payload = parsed
                decisions: list[tuple[int, bytes | None, bool]] = [(packet_id, None, True)]
                try:
                    src = socket.inet_ntoa(payload[12:16]) if len(payload) >= 16 else ""
                    decisions = session.collect(packet_id, payload, src.startswith("10.88.0."))
                except Exception as exc:
                    print(f"rewrite failed: {exc}", file=sys.stderr)
                    decisions = [(packet_id, None, True)]
                for queued_id, changed, accept in decisions:
                    session.seq += 1
                    sock.sendto(verdict_message(queued_id, changed, session.seq, accept), (0, 0))
        session._send_pending(sock)
        offset += (length + 3) & ~3
