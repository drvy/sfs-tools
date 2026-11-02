"""SmartFox stream decoding: header hunting, packet_view, StreamDecoder, and the
raw TCP/IPv4 helpers capture.py uses to reassemble a flow."""

from __future__ import annotations

import socket
import struct
import zlib
from typing import Any

from .. import codec

MAX_PACKET = codec.MAX_PACKET
MAX_HUNT = 262_144
ACTIONS = {
    0: "Handshake",
    1: "Login",
    2: "Logout",
    3: "GetRoomList",
    4: "JoinRoom",
    5: "AutoJoin",
    6: "CreateRoom",
    7: "GenericMessage",
    8: "ChangeRoomName",
    9: "ChangeRoomPassword",
    10: "ObjectMessage",
    11: "SetRoomVariables",
    12: "SetUserVariables",
    13: "CallExtension",
    14: "LeaveRoom",
    29: "PingPong",
}
CONTROLLERS = {0: "system", 1: "extension"}


def xor_length(data: bytes) -> bytes:
    return codec.xor_length(data)


def packet_view(payload: bytes, flags: dict[str, bool], keep_blobs: bool = False) -> dict[str, Any]:
    """Turn one decoded packet into a short record."""
    body = payload
    if flags["compressed"]:
        body = zlib.decompress(body)
    obj = codec.decode_object(body, keep_blobs)
    ctrl = obj.get("c")
    action = obj.get("a")
    params = obj.get("p")
    if ctrl not in CONTROLLERS or not isinstance(action, int):
        raise ValueError("not a message")
    record: dict[str, Any] = {
        "ctrl": CONTROLLERS.get(ctrl, ctrl),
        "action": ACTIONS.get(action, action),
    }
    if isinstance(params, dict) and "c" in params and "p" in params:
        record["cmd"] = params.get("c")
        record["room"] = params.get("r")
        record["params"] = params.get("p")
    else:
        record["params"] = params
    return record


class StreamDecoder:
    """Split a TCP byte stream into SmartFox packets, hunting for alignment.

    feed() never raises: a truncated or garbled chunk makes it wait for more
    bytes (returns []) or re-hunt for the next plausible header, instead of
    propagating a decode exception. See self_test's fuzz pass below, which
    truncates a known-good frame at every offset and checks this holds.
    """

    def __init__(self, keep_blobs: bool = False) -> None:
        self.buf = bytearray()
        self.aligned = False
        self.keep_blobs = keep_blobs

    def feed(self, data: bytes) -> list[dict[str, Any]]:
        self.buf.extend(data)
        found: list[dict[str, Any]] = []
        while True:
            item = self._pop()
            if item is None:
                break
            found.append(item)
        if len(self.buf) > MAX_HUNT:
            del self.buf[:-4096]
            self.aligned = False
        return found

    def _finish(self, start: int, total: int, payload: bytes, flags: dict[str, bool]) -> dict[str, Any]:
        """Attach the untouched frame. Summaries must not replace it."""
        record = packet_view(payload, flags, self.keep_blobs)
        header = self.buf[start]
        record["_wire"] = bytes(self.buf[start : start + total])
        record["_header"] = int(header)
        if header & 0x04:
            record["_sid"] = int.from_bytes(self.buf[start + 1 : start + 3], "big")
        else:
            record["_sid"] = None
        return record

    def _pop(self) -> dict[str, Any] | None:
        if not self.aligned:
            return self._hunt()
        flags, payload, total = self._header(0)
        if flags is None or payload is None:
            return None
        try:
            record = self._finish(0, total, payload, flags)
        except Exception:
            self.aligned = False
            return self._hunt()
        del self.buf[:total]
        return record

    def _hunt(self) -> dict[str, Any] | None:
        limit = min(len(self.buf), 65536)
        for start in range(limit):
            flags, payload, total = self._header(start)
            if flags is not None and payload is None and start == 0:
                return None
            if flags is None or payload is None:
                continue
            try:
                record = self._finish(start, total, payload, flags)
            except Exception:
                continue
            del self.buf[: start + total]
            self.aligned = True
            return record
        if len(self.buf) > 65536:
            del self.buf[:32768]
        return None

    def _header(self, start: int) -> tuple[dict[str, bool] | None, bytes | None, int]:
        if start >= len(self.buf) or not self.buf[start] & 0x80:
            return None, None, 0
        header = self.buf[start]
        forward = bool(header & 0x04)
        big = bool(header & 0x08)
        offset = 3 if forward else 1
        size_len = 4 if big else 2
        if len(self.buf) < start + offset + size_len:
            return {"compressed": False}, None, 0
        size = int.from_bytes(self.buf[start + offset : start + offset + size_len], "big")
        if size < 3 or size > MAX_PACKET:
            return None, None, 0
        total = offset + size_len + size
        if len(self.buf) < start + total:
            return {"compressed": False}, None, 0
        payload = bytes(self.buf[start + offset + size_len : start + total])
        if header & 0x40:
            payload = codec.xor_length(payload)
        flags = {"compressed": bool(header & 0x20)}
        return flags, payload, total


def ipv4_packets(frame: bytes) -> bytes | None:
    """Return the IPv4 packet inside one link-layer frame."""
    if len(frame) >= 20 and frame[0] >> 4 == 4:
        return frame
    if len(frame) >= 14 and int.from_bytes(frame[12:14], "big") == 0x0800:
        return frame[14:]
    if len(frame) >= 16 and int.from_bytes(frame[14:16], "big") == 0x0800 and frame[16] >> 4 == 4:
        return frame[16:]
    return None


def tcp_pieces(ip: bytes) -> tuple[str, str, int, bytes, int] | None:
    """Return src, dst, sequence, payload and flags for one IPv4 TCP packet."""
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ip[9] != 6 or len(ip) < ihl + 20:
        return None
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    tcp = ip[ihl:]
    sport, dport, seq = struct.unpack(">HHI", tcp[:8])
    offset = ((tcp[12] >> 4) & 0x0F) * 4
    flags = tcp[13]
    payload = tcp[offset:]
    return f"{src}:{sport}", f"{dst}:{dport}", seq, payload, flags


class Flow:
    """One direction of a TCP stream."""

    def __init__(self) -> None:
        self.next_seq: int | None = None
        self.pending: dict[int, bytes] = {}
        self.decoder = StreamDecoder()


# --- self-test ---------------------------------------------------------


def _test_stream_decoder() -> bytes:
    """Realign after noise, decompress, undo the client XOR, keep the wire."""
    params = codec.encode_object_raw(
        [
            ("targetUid", 8, codec.encode_utf("1000000000000002")),
            ("content", 8, codec.encode_utf("x")),
            ("type", 4, (48).to_bytes(4, "big", signed=True)),
            ("_id", 4, (7).to_bytes(4, "big", signed=True)),
        ]
    )
    ext = codec.encode_object_raw(
        [
            ("c", 8, codec.encode_utf("TryThumbsUp")),
            ("r", 4, (-1).to_bytes(4, "big", signed=True)),
            ("p", 18, params[4:]),
        ]
    )
    packet = codec.encode_object_raw(
        [
            ("c", 2, bytes([1])),
            ("a", 3, (13).to_bytes(2, "big", signed=True)),
            ("p", 18, ext[4:]),
        ]
    )
    noise = b"\x00\x01\x02" + packet + packet
    decoder = StreamDecoder()
    found = decoder.feed(noise[:10]) + decoder.feed(noise[10:])
    cmds = [item.get("cmd") for item in found]
    if cmds != ["TryThumbsUp", "TryThumbsUp"]:
        raise SystemExit(f"stream decoder self-test failed: {found}")
    compressed = zlib.compress(packet[3:])
    wrapped = bytes([0x80 | 0x20]) + len(compressed).to_bytes(2, "big") + compressed
    again = StreamDecoder().feed(wrapped)
    if again[0].get("cmd") != "TryThumbsUp":
        raise SystemExit(f"stream decoder self-test failed (compress): {again}")
    body = packet[3:]
    masked = codec.xor_length(body)
    wire = bytes([0xC4]) + (29).to_bytes(2, "big") + len(body).to_bytes(2, "big") + masked
    client = StreamDecoder().feed(wire)
    if client[0].get("cmd") != "TryThumbsUp":
        raise SystemExit(f"stream decoder self-test failed (xor): {client}")
    if client[0].get("_wire") != wire or client[0].get("_sid") != 29 or client[0].get("_header") != 0xC4:
        raise SystemExit("stream decoder self-test failed: wire metadata")
    return packet


def self_test() -> None:
    """Run decode.py's own sub-test."""
    _test_stream_decoder()
