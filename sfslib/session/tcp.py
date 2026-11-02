"""Raw TCP/IPv4 helpers: sequence-shift math, checksums, and packet rewriting."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Patch:
    """Extra bytes inserted after one phone segment."""

    phone_seq: int
    phone_len: int
    extra: bytes


@dataclass
class GmChannel:
    """Same-width rewrite state for one direction of one flow."""

    next_seq: int | None = None
    walker: Any = None
    hold: list[tuple[int, bytes, bytearray, int]] = field(default_factory=list)
    notes: set[str] = field(default_factory=set)


@dataclass
class Flow:
    """Sequence shift for one phone-to-server TCP flow."""

    next_phone: int | None = None
    patches: list[Patch] = field(default_factory=list)
    saw_syn: bool = False
    s2c: GmChannel = field(default_factory=GmChannel)
    c2s: GmChannel = field(default_factory=GmChannel)


def seq_before(left: int, right: int) -> bool:
    """True when left is strictly earlier than right in TCP sequence space."""
    return left != right and ((right - left) & 0xFFFFFFFF) < 0x80000000


def seq_le(left: int, right: int) -> bool:
    """True when left is earlier than or equal to right."""
    return left == right or seq_before(left, right)


def delta_before(flow: Flow, phone_seq: int) -> int:
    """Count extra bytes inserted before this phone sequence."""
    total = 0
    for patch in flow.patches:
        end = (patch.phone_seq + patch.phone_len) & 0xFFFFFFFF
        if not seq_before(phone_seq, end):
            total += len(patch.extra)
    return total


def to_phone_ack(flow: Flow, wire_ack: int) -> int:
    """Map a server ACK back into the sequence space the phone knows."""
    phone = wire_ack
    for patch in flow.patches:
        shift = delta_before(flow, patch.phone_seq)
        start = (patch.phone_seq + patch.phone_len + shift) & 0xFFFFFFFF
        end = (start + len(patch.extra)) & 0xFFFFFFFF
        if seq_le(wire_ack, start):
            break
        if seq_le(end, wire_ack):
            phone = (phone - len(patch.extra)) & 0xFFFFFFFF
        else:
            return (patch.phone_seq + patch.phone_len) & 0xFFFFFFFF
    return phone


def checksum(data: bytes) -> int:
    """Internet checksum over data, padded to an even length."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[index : index + 2], "big") for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def rewrite_tcp(packet: bytes, seq: int | None, ack: int | None, payload: bytes | None) -> bytes:
    """Return the packet with a new sequence, ACK, or payload and fresh checksums."""
    header_len = (packet[0] & 0x0F) * 4
    ip = bytearray(packet[:header_len])
    tcp = bytearray(packet[header_len:])
    offset = ((tcp[12] >> 4) & 0x0F) * 4
    if seq is not None:
        tcp[4:8] = (seq & 0xFFFFFFFF).to_bytes(4, "big")
    if ack is not None:
        tcp[8:12] = (ack & 0xFFFFFFFF).to_bytes(4, "big")
    if payload is not None:
        tcp = tcp[:offset] + bytearray(payload)
    tcp[16:18] = b"\x00\x00"
    pseudo = bytes(ip[12:20]) + b"\x00\x06" + len(tcp).to_bytes(2, "big")
    tcp[16:18] = checksum(pseudo + bytes(tcp)).to_bytes(2, "big")
    total = header_len + len(tcp)
    ip[2:4] = total.to_bytes(2, "big")
    ip[10:12] = b"\x00\x00"
    ip[10:12] = checksum(bytes(ip)).to_bytes(2, "big")
    return bytes(ip) + bytes(tcp)


def tcp_parts(packet: bytes) -> tuple[int, int, int, int, bytes] | None:
    """Return seq, ack, payload length, header length and payload for an IPv4 TCP packet."""
    if len(packet) < 40 or packet[0] >> 4 != 4 or packet[9] != 6:
        return None
    header_len = (packet[0] & 0x0F) * 4
    if len(packet) < header_len + 20:
        return None
    offset = ((packet[header_len + 12] >> 4) & 0x0F) * 4
    if len(packet) < header_len + offset:
        return None
    seq, ack = struct.unpack_from(">II", packet, header_len + 4)
    payload = packet[header_len + offset :]
    return seq, ack, len(payload), header_len + offset, payload


def flow_key(packet: bytes, toward_server: bool) -> tuple[str, int, str, int] | None:
    """Normalize a packet to phone ip, phone port, server ip, server port."""
    if len(packet) < 40 or packet[0] >> 4 != 4 or packet[9] != 6:
        return None
    header_len = (packet[0] & 0x0F) * 4
    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])
    sport, dport = struct.unpack_from(">HH", packet, header_len)
    if toward_server:
        return src, sport, dst, dport
    return dst, dport, src, sport


# --- self-test ---------------------------------------------------------


def _ip_tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    """One IPv4 TCP packet with fresh checksums."""
    raw = bytearray(40 + len(payload))
    raw[0] = 0x45
    raw[8] = 64
    raw[9] = 6
    raw[12:16] = socket.inet_aton(src)
    raw[16:20] = socket.inet_aton(dst)
    struct.pack_into(">HHII", raw, 20, sport, dport, seq, ack)
    raw[32] = 5 << 4
    raw[33] = flags
    raw[40:] = payload
    return rewrite_tcp(bytes(raw), None, None, payload)


def _test_sequence_shift() -> None:
    """delta_before/to_phone_ack track one inserted patch."""
    flow = Flow()
    flow.patches.append(Patch(1000, 10, b"12345"))
    if delta_before(flow, 1000) != 0 or delta_before(flow, 1010) != 5:
        raise SystemExit(f"session self-test failed: delta: {delta_before(flow, 1000)} {delta_before(flow, 1010)}")
    if to_phone_ack(flow, 1015) != 1010 or to_phone_ack(flow, 1012) != 1010 or to_phone_ack(flow, 1005) != 1005:
        raise SystemExit(
            f"session self-test failed: ack: {to_phone_ack(flow, 1015)} {to_phone_ack(flow, 1012)} {to_phone_ack(flow, 1005)}"
        )


def _test_rewrite_tcp() -> None:
    """rewrite_tcp keeps valid checksums after a sequence/ack/payload change."""
    packet = bytearray(40)
    packet[0] = 0x45
    packet[2:4] = (40).to_bytes(2, "big")
    packet[8] = 64
    packet[9] = 6
    packet[12:16] = socket.inet_aton("10.88.0.2")
    packet[16:20] = socket.inet_aton("203.0.113.10")
    packet[20:22] = (40000).to_bytes(2, "big")
    packet[22:24] = (10029).to_bytes(2, "big")
    packet[24:28] = (1000).to_bytes(4, "big")
    packet[28:32] = (50).to_bytes(4, "big")
    packet[32] = 5 << 4
    packet[33] = 0x18
    raw = bytes(packet) + b"abc"
    raw = rewrite_tcp(raw, None, None, b"abc")
    changed = rewrite_tcp(raw, 1000, 50, b"abcXYZ")
    parts = tcp_parts(changed)
    if parts is None or parts[0] != 1000 or parts[2] != 6:
        raise SystemExit(f"session self-test failed: rewrite_tcp: {parts}")
    again = rewrite_tcp(changed, None, None, None)
    if checksum(again[:20]) != 0:
        raise SystemExit("session self-test failed: ip checksum")


def self_test() -> None:
    """Run tcp.py's own sub-tests."""
    _test_sequence_shift()
    _test_rewrite_tcp()
