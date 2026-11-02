"""The SFSLOG1 binary capture format.

File format is unchanged from before this refactor (compatibility with
existing requests/*.bin captures): an 8-byte magic header, then one
length-prefixed record per frame, each record holding the whole wire frame
untouched.
"""

from __future__ import annotations

import os
import struct
import time
from pathlib import Path
from typing import Any

MAGIC = b"SFSLOG1\n"
MAX_RECORD = 16_000_000


class Saved:
    """One frame as stored in the binary log."""

    __slots__ = ("when_ms", "direction", "src", "dst", "wire")

    def __init__(self, when_ms: int, direction: str, src: str, dst: str, wire: bytes) -> None:
        self.when_ms = when_ms
        self.direction = direction
        self.src = src
        self.dst = dst
        self.wire = wire


def default_save_path(root: Path) -> Path:
    """Daily binary log under root/requests, named by today's date."""
    return root / "requests" / f"sfs-{time.strftime('%Y%m%d')}.bin"


def give_to_user(path: Path) -> None:
    """Let the sudo user read a capture created as root."""
    owner = os.environ.get("SUDO_USER")
    if not owner or os.geteuid() != 0:
        return
    import pwd

    try:
        user = pwd.getpwnam(owner)
    except KeyError:
        return
    os.chown(path, user.pw_uid, user.pw_gid)


def open_log(path: Path) -> Any:
    """Append to an SFSLOG1 file, creating the magic header when it is new."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fresh = not path.exists() or path.stat().st_size == 0
    if not fresh:
        with path.open("rb") as handle:
            if handle.read(8) != MAGIC:
                raise SystemExit(f"{path} is not an SFSLOG1 capture")
    handle = path.open("ab", buffering=0)
    if fresh:
        handle.write(MAGIC)
        if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
            os.chmod(path, 0o600)
        give_to_user(path)
    return handle


def pack_record(when_ms: int, direction: str, src: str, dst: str, wire: bytes) -> bytes:
    """Build one length-prefixed record. The frame is copied whole."""
    src_raw = src.encode()
    dst_raw = dst.encode()
    if len(src_raw) > 65535 or len(dst_raw) > 65535:
        raise ValueError("endpoint too long")
    body = struct.pack(">QB", when_ms, 1 if direction == "c2s" else 2)
    body += struct.pack(">H", len(src_raw)) + src_raw
    body += struct.pack(">H", len(dst_raw)) + dst_raw
    body += wire
    return struct.pack(">I", len(body)) + body


def unpack_record(body: bytes) -> Saved:
    """Read one record. A short body is an error, not a trimmed frame."""
    if len(body) < 13:
        raise ValueError("short record")
    when_ms, direction = struct.unpack_from(">QB", body, 0)
    if direction not in (1, 2):
        raise ValueError("bad direction")
    pos = 9
    src_len = struct.unpack_from(">H", body, pos)[0]
    pos += 2
    if pos + src_len + 2 > len(body):
        raise ValueError("short record")
    src = body[pos : pos + src_len].decode("utf-8", "replace")
    pos += src_len
    dst_len = struct.unpack_from(">H", body, pos)[0]
    pos += 2
    if pos + dst_len > len(body):
        raise ValueError("short record")
    dst = body[pos : pos + dst_len].decode("utf-8", "replace")
    pos += dst_len
    return Saved(when_ms, "c2s" if direction == 1 else "s2c", src, dst, body[pos:])


def iter_records(path: Path) -> Any:
    """Yield every stored frame. Stop with an error if the file is cut off."""
    with path.open("rb") as handle:
        if handle.read(8) != MAGIC:
            raise SystemExit(f"{path} is not an SFSLOG1 capture")
        while True:
            head = handle.read(4)
            if not head:
                return
            if len(head) < 4:
                raise SystemExit("truncated capture: incomplete length")
            size = int.from_bytes(head, "big")
            if size <= 0 or size > MAX_RECORD:
                raise SystemExit("truncated capture: invalid length")
            body = handle.read(size)
            if len(body) < size:
                raise SystemExit("truncated capture: the frame is not whole")
            try:
                yield unpack_record(body)
            except ValueError as exc:
                raise SystemExit(f"truncated capture: {exc}") from exc


def extract_record(path: Path, index: int) -> bytes:
    """Return one whole frame by its position in the file."""
    found = iter_records(path)
    try:
        for number, saved in enumerate(found):
            if number == index:
                return saved.wire
    finally:
        found.close()
    raise SystemExit(f"no frame {index}")


def self_test() -> None:
    """The on-disk log keeps every frame whole, and a truncated file is refused, not trimmed."""
    path = Path("/tmp/tl-sfslib-log-selftest.bin")
    packet = b"\x80\x00\x05hello"
    try:
        path.unlink(missing_ok=True)
        handle = open_log(path)
        try:
            handle.write(pack_record(1_700_000_000_000, "c2s", "10.88.0.2:1111", "1.2.3.4:10029", packet))
        finally:
            handle.close()
        saved = list(iter_records(path))
        if len(saved) != 1 or saved[0].wire != packet or saved[0].direction != "c2s":
            raise SystemExit("log self-test failed: dropped bytes")
        if path.read_bytes().count(packet) != 1:
            raise SystemExit("log self-test failed: frame not stored exactly once")
        if extract_record(path, 0) != packet:
            raise SystemExit("log self-test failed: extract was not the whole frame")
        raw = path.read_bytes()
        path.write_bytes(raw[:-3])
        try:
            list(iter_records(path))
        except SystemExit as exc:
            if "truncated" not in str(exc):
                raise
        else:
            raise SystemExit("log self-test failed: short file was accepted")
    finally:
        path.unlink(missing_ok=True)
    print("log self-test ok")
