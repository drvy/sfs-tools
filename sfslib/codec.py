"""One SmartFox value codec: decode a payload, or encode Python values back into it.

Replaces two codecs that used to live side by side (sfs-view.py's decoder plus
hand-built encode_object, and sfs-send.py's encode_value/encode_list/encode_fields)
and that disagreed in subtle ways, such as how an integer picks 32 vs 64 bits
(see fits_int32/fits_width below, now the single place that decides it). The
wire format itself (type byte, length-prefixed strings/blobs, nested objects)
is unchanged; only the Python-side implementation is unified.
"""

from __future__ import annotations

import struct
from typing import Any

MAX_PACKET = 8_000_000


class Cursor:
    """Big-endian reader over one SmartFox payload."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.i = 0

    def need(self, n: int) -> None:
        if self.i + n > len(self.data):
            raise ValueError("truncated")

    def u8(self) -> int:
        self.need(1)
        value = self.data[self.i]
        self.i += 1
        return value

    def i16(self) -> int:
        self.need(2)
        value = int.from_bytes(self.data[self.i : self.i + 2], "big", signed=True)
        self.i += 2
        return value

    def u16(self) -> int:
        self.need(2)
        value = int.from_bytes(self.data[self.i : self.i + 2], "big")
        self.i += 2
        return value

    def i32(self) -> int:
        self.need(4)
        value = int.from_bytes(self.data[self.i : self.i + 4], "big", signed=True)
        self.i += 4
        return value

    def i64(self) -> int:
        self.need(8)
        value = int.from_bytes(self.data[self.i : self.i + 8], "big", signed=True)
        self.i += 8
        return value

    def f32(self) -> float:
        self.need(4)
        value = struct.unpack(">f", self.data[self.i : self.i + 4])[0]
        self.i += 4
        return value

    def f64(self) -> float:
        self.need(8)
        value = struct.unpack(">d", self.data[self.i : self.i + 8])[0]
        self.i += 8
        return value

    def raw(self, n: int) -> bytes:
        self.need(n)
        value = self.data[self.i : self.i + n]
        self.i += n
        return value

    def utf(self) -> str:
        return self.raw(self.u16()).decode("utf-8", "replace")

    def text(self) -> str:
        return self.raw(self.i32()).decode("utf-8", "replace")


def _array(cur: Cursor, read: Any) -> list[Any]:
    count = cur.i16()
    if count < 0 or count > 100_000:
        raise ValueError("bad array size")
    return [read() for _ in range(count)]


def decode_value(cur: Cursor, depth: int = 0, keep_blobs: bool = False) -> Any:
    """Decode one typed SmartFox value. The type byte is still unread."""
    if depth > 12:
        raise ValueError("too deep")
    kind = cur.u8()
    if kind == 0:
        return None
    if kind == 1:
        return cur.u8() == 1
    if kind == 2:
        return cur.u8()
    if kind == 3:
        return cur.i16()
    if kind == 4:
        return cur.i32()
    if kind == 5:
        return cur.i64()
    if kind == 6:
        return cur.f32()
    if kind == 7:
        return cur.f64()
    if kind == 8:
        return cur.utf()
    if kind == 9:
        return _array(cur, lambda: cur.u8() == 1)
    if kind == 10:
        size = cur.i32()
        if size < 0 or size > MAX_PACKET:
            raise ValueError("bad byte array")
        blob = cur.raw(size)
        if keep_blobs or len(blob) <= 32:
            return {"$bytes": blob.hex()}
        return {"$bytes": len(blob)}
    if kind == 11:
        return _array(cur, cur.i16)
    if kind == 12:
        return _array(cur, cur.i32)
    if kind == 13:
        return _array(cur, cur.i64)
    if kind == 14:
        return _array(cur, cur.f32)
    if kind == 15:
        return _array(cur, cur.f64)
    if kind == 16:
        return _array(cur, cur.utf)
    if kind == 17:
        count = cur.i16()
        if count < 0:
            raise ValueError("bad sfs array")
        return [decode_value(cur, depth + 1, keep_blobs) for _ in range(count)]
    if kind == 18:
        return decode_object_body(cur, depth + 1, keep_blobs)
    if kind == 20:
        return cur.text()
    raise ValueError(f"unknown type {kind}")


def decode_object_body(cur: Cursor, depth: int, keep_blobs: bool = False) -> dict[str, Any]:
    """Decode the fields of an SFS object. The 0x12 type byte is already consumed."""
    count = cur.i16()
    if count < 0 or count > 100_000:
        raise ValueError("bad object size")
    obj: dict[str, Any] = {}
    for _ in range(count):
        key = cur.utf()
        obj[key] = decode_value(cur, depth, keep_blobs)
    return obj


def decode_object(payload: bytes, keep_blobs: bool = False) -> dict[str, Any]:
    """Decode one SFS object payload, including its type byte."""
    cur = Cursor(payload)
    if cur.u8() != 18:
        raise ValueError("not an sfs object")
    obj = decode_object_body(cur, 0, keep_blobs)
    if cur.i != len(payload):
        raise ValueError("trailing bytes")
    return obj


def xor_length(data: bytes) -> bytes:
    """Undo (or apply) NetPacket.Encrypt: XOR with the payload length, little-endian, every 4 bytes."""
    key = len(data).to_bytes(4, "little")
    return bytes(byte ^ key[index % 4] for index, byte in enumerate(data))


def fits_int32(value: int) -> bool:
    """True when value fits a signed 32-bit SmartFox int (type 4)."""
    return -2147483648 <= value <= 2147483647


def fits_width(kind: int, value: int) -> bool:
    """True when value fits the SmartFox int width named by kind (4 or 5).

    Single place that decides 32 vs 64 bits: used both when encoding a fresh
    int value and when a rewrite rule checks whether its replacement still
    fits the field it is about to overwrite.
    """
    if kind == 4:
        return fits_int32(value)
    return -9223372036854775808 <= value <= 9223372036854775807


def encode_utf(text: str) -> bytes:
    """Encode an SFS key or short string with a uint16 length."""
    raw = text.encode()
    if len(raw) > 65535:
        raise ValueError("string longer than 65535 bytes")
    return len(raw).to_bytes(2, "big") + raw


def encode_value(value: Any) -> tuple[int, bytes]:
    """Encode one Python value as an SFS type byte plus its payload, auto-picking the type."""
    if value is None:
        return 0, b""
    if isinstance(value, bool):
        return 1, bytes([1 if value else 0])
    if isinstance(value, int):
        if fits_int32(value):
            return 4, value.to_bytes(4, "big", signed=True)
        return 5, value.to_bytes(8, "big", signed=True)
    if isinstance(value, float):
        return 7, struct.pack(">d", value)
    if isinstance(value, str):
        raw = value.encode()
        if len(raw) > 65535:
            return 20, len(raw).to_bytes(4, "big", signed=True) + raw
        return 8, encode_utf(value)
    if isinstance(value, list):
        return encode_list(value)
    if isinstance(value, dict):
        if set(value) == {"$bytes"}:
            blob = value["$bytes"]
            if isinstance(blob, str):
                raw = bytes.fromhex(blob)
            elif isinstance(blob, (bytes, bytearray)):
                raw = bytes(blob)
            else:
                raise ValueError("truncated byte array")
            return 10, len(raw).to_bytes(4, "big", signed=True) + raw
        return 18, encode_fields(value)
    raise ValueError(f"cannot encode {type(value).__name__}")


def encode_list(items: list[Any]) -> tuple[int, bytes]:
    """Pick an SFS array type when every element shares one kind, else a mixed sfsArray."""
    if not items:
        return 12, (0).to_bytes(2, "big", signed=True)
    if all(isinstance(item, bool) for item in items):
        body = len(items).to_bytes(2, "big", signed=True)
        body += bytes(1 if item else 0 for item in items)
        return 9, body
    if all(isinstance(item, int) and not isinstance(item, bool) for item in items):
        kind = 12 if all(fits_int32(item) for item in items) else 13
        width = 4 if kind == 12 else 8
        body = len(items).to_bytes(2, "big", signed=True)
        for item in items:
            body += item.to_bytes(width, "big", signed=True)
        return kind, body
    if all(isinstance(item, float) for item in items):
        body = len(items).to_bytes(2, "big", signed=True)
        body += b"".join(struct.pack(">d", item) for item in items)
        return 15, body
    if all(isinstance(item, str) for item in items):
        body = len(items).to_bytes(2, "big", signed=True)
        body += b"".join(encode_utf(item) for item in items)
        return 16, body
    body = len(items).to_bytes(2, "big", signed=True)
    for item in items:
        kind, raw = encode_value(item)
        body += bytes([kind]) + raw
    return 17, body


def encode_fields(fields: dict[str, Any]) -> bytes:
    """Encode the body of an SFS object (field count, then key+type+payload), no 0x12 byte."""
    body = len(fields).to_bytes(2, "big", signed=True)
    for key, value in fields.items():
        kind, raw = encode_value(value)
        body += encode_utf(key) + bytes([kind]) + raw
    return body


def encode_object(fields: dict[str, Any]) -> bytes:
    """A full top-level object frame (0x80 header + size + body) from a plain dict."""
    body = bytes([18]) + encode_fields(fields)
    header = bytes([0x80]) + len(body).to_bytes(2, "big")
    return header + body


def encode_object_raw(fields: list[tuple[str, int, bytes]]) -> bytes:
    """A full top-level object frame built field by field, type and payload already chosen.

    Used to hand-construct frames in self-tests (forcing a specific type byte,
    such as the 20-text type or a short-vs-long blob) where encode_object's
    automatic type choice from a Python value would not reach that case.
    """
    body = bytes([18]) + len(fields).to_bytes(2, "big", signed=True)
    for key, kind, value in fields:
        body += encode_utf(key) + bytes([kind]) + value
    header = bytes([0x80]) + len(body).to_bytes(2, "big")
    return header + body


def self_test() -> None:
    """Round-trip values through encode_value/encode_object and decode_object."""
    if encode_value(5) != (4, (5).to_bytes(4, "big", signed=True)):
        raise SystemExit("codec self-test failed: small int should be type 4")
    big = 2**40
    if encode_value(big) != (5, big.to_bytes(8, "big", signed=True)):
        raise SystemExit("codec self-test failed: large int should be type 5")
    if not fits_width(4, 5) or fits_width(4, big):
        raise SystemExit("codec self-test failed: fits_width disagreed with encode_value")
    frame = encode_object({"name": "a", "uid": 1000000000000001, "ok": True, "tags": ["x", "y"]})
    decoded = decode_object(frame[3:])
    if decoded != {"name": "a", "uid": 1000000000000001, "ok": True, "tags": ["x", "y"]}:
        raise SystemExit(f"codec self-test failed: round-trip mismatch: {decoded}")
    blob = encode_value({"$bytes": "00ff"})
    if blob != (10, (2).to_bytes(4, "big", signed=True) + b"\x00\xff"):
        raise SystemExit(f"codec self-test failed: blob encode: {blob}")
    try:
        encode_value({"$bytes": 3})
    except ValueError:
        pass
    else:
        raise SystemExit("codec self-test failed: truncated blob encoded")
    raw = encode_object_raw([("note", 20, (1).to_bytes(4, "big", signed=True) + b"x")])
    if decode_object(raw[3:])["note"] != "x":
        raise SystemExit("codec self-test failed: encode_object_raw text field")
    print("codec self-test ok")
