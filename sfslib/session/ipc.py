"""The headless unix socket: framed jobs/rules in, "ok"/"err ..." out.

Session itself (core.py) is reached here only through duck typing (the
`session` parameter), so there is no import cycle: core.py imports Job,
SocketReplySink, open_server and read_jobs from this module.
"""

from __future__ import annotations

import os
import queue
import signal
import socket
import struct
from dataclasses import dataclass
from typing import Any, Protocol

from .. import framing, security

SOCK_PATH = "/tmp/tl-sfs-session.sock"
MTU = 1500


def gm_rule_frame(value: int | None) -> bytes:
    """Legacy TLRW frame. An int arms gmFlag=int. None clears it."""
    if value is None:
        return b"TLRW" + struct.pack(">Bi", 0, 0)
    if value < -2147483648 or value > 2147483647:
        raise ValueError("gmFlag does not fit in int32")
    return b"TLRW" + struct.pack(">Bi", 1, value)


def gm_rule_text(value: str | None) -> bytes:
    """TLRJ plus the rule text. None or empty clears it. Not a game frame."""
    if not value:
        return b"TLRJ"
    raw = value.encode("utf-8")
    if len(raw) > 4000:
        raise ValueError("rule too long")
    return b"TLRJ" + raw


def gm_rule_value(body: bytes) -> tuple[bool, int | str | None]:
    """Return whether body is a rewrite rule, and the value (None clears)."""
    if len(body) == 9 and body.startswith(b"TLRW"):
        enabled, value = struct.unpack_from(">Bi", body, 4)
        if enabled not in (0, 1):
            return False, None
        return True, (value if enabled else None)
    if body.startswith(b"TLRJ"):
        try:
            text = body[4:].decode("utf-8")
        except UnicodeDecodeError:
            return False, None
        return True, (text or None)
    return False, None


class ReplySink(Protocol):
    """Where a submitted job's or rule's outcome is reported."""

    def send_ok(self) -> None: ...

    def send_error(self, message: str) -> None: ...


class SocketReplySink:
    """Reply to a client connected over the unix socket (headless mode)."""

    def __init__(self, session: Any, sock: socket.socket) -> None:
        self._session = session
        self._sock = sock

    def send_ok(self) -> None:
        self._send(b"ok")

    def send_error(self, message: str) -> None:
        self._send(f"err {message}".encode())

    def _send(self, message: bytes) -> None:
        try:
            framing.send_frame(self._sock, message)
        except OSError:
            self._session.clients.pop(self._sock.fileno(), None)
            try:
                self._sock.close()
            except OSError:
                pass


class QueueReplySink:
    """Reply to an in-process caller: the TUI thread waiting on the embedded splice."""

    def __init__(self) -> None:
        self._queue: "queue.Queue[tuple[bool, str]]" = queue.Queue(maxsize=1)

    def send_ok(self) -> None:
        self._queue.put((True, "ok"))

    def send_error(self, message: str) -> None:
        self._queue.put((False, message))

    def wait(self, timeout: float) -> tuple[bool, str]:
        """Block for the splice thread's answer. Raises queue.Empty on timeout."""
        return self._queue.get(timeout=timeout)


@dataclass
class Job:
    """One framed payload waiting to ride the next client segment."""

    sink: Any
    buf: bytes
    off: int = 0


def open_server() -> socket.socket:
    """Listen for framed payloads from sfs.py send --phone (headless mode only)."""
    if os.path.exists(SOCK_PATH):
        os.unlink(SOCK_PATH)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(SOCK_PATH)
    os.chmod(SOCK_PATH, 0o660)
    owner = os.environ.get("SUDO_USER")
    if owner:
        import pwd

        user = pwd.getpwnam(owner)
        os.chown(SOCK_PATH, user.pw_uid, user.pw_gid)
    sock.listen(4)
    sock.setblocking(False)
    return sock


def read_jobs(session: Any, sock: socket.socket) -> None:
    """Pull complete frames off one headless client into the splice queue or a rule change."""
    state = session.clients.setdefault(sock.fileno(), {"sock": sock, "buf": b""})
    try:
        chunk = sock.recv(65535)
    except OSError:
        chunk = b""
    if not chunk:
        session.clients.pop(sock.fileno(), None)
        sock.close()
        return
    buf = bytes(state["buf"]) + chunk
    while len(buf) >= 4:
        size = int.from_bytes(buf[:4], "big")
        if size <= 0 or size > 60000:
            framing.send_error(sock, "bad length")
            return
        if len(buf) < 4 + size:
            break
        body = buf[4 : 4 + size]
        sink = SocketReplySink(session, sock)
        if body.startswith(b"TLRJ") or (len(body) == 9 and body.startswith(b"TLRW")):
            is_rule, rule_value = gm_rule_value(body)
            if not is_rule:
                sink.send_error("rule")
            else:
                try:
                    session.apply_rule(rule_value)
                except (OSError, RuntimeError, ValueError) as exc:
                    sink.send_error(str(exc))
                else:
                    sink.send_ok()
        else:
            session.submit_job(sink, body)
        buf = buf[4 + size :]
    state["buf"] = buf


def install_sigterm_handler() -> None:
    """Make SIGTERM raise SystemExit, so `kill` (not just Ctrl+C) still runs cleanup finally blocks."""

    def _handler(_signum: int, _frame: Any) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handler)


# --- self-test ---------------------------------------------------------


def _test_splice_jobs() -> None:
    """A queued job rides the next client segment with room, and the sender gets its ok."""
    from .core import Session
    from .tcp import _ip_tcp, tcp_parts

    left, right = socket.socketpair()
    try:
        session = Session()
        sink = SocketReplySink(session, right)
        session.submit_job(sink, b"XYZ")
        base = _ip_tcp("10.88.0.2", "203.0.113.10", 40000, 10029, 1000, 50, 0x18, b"abcdefghij")
        if session.on_packet(base, True) is not None:
            raise SystemExit("session self-test failed: first segment was rewritten")
        nxt = _ip_tcp("10.88.0.2", "203.0.113.10", 40000, 10029, 1010, 50, 0x18, b"0123456789")
        spliced = session.on_packet(nxt, True)
        parts = tcp_parts(spliced or b"")
        if parts is None or parts[0] != 1010 or parts[4] != b"0123456789XYZ":
            raise SystemExit(f"session self-test failed: splice: {parts}")
        ack_pkt = _ip_tcp("203.0.113.10", "10.88.0.2", 10029, 40000, 50, 1023, 0x10, b"")
        fixed = session.on_packet(ack_pkt, False)
        fixed_parts = tcp_parts(fixed or b"")
        if fixed_parts is None or fixed_parts[1] != 1020:
            raise SystemExit(f"session self-test failed: phone ack: {fixed_parts}")
        note = left.recv(16)
        if note[4:] != b"ok":
            raise SystemExit(f"session self-test failed: job reply: {note!r}")
        syn_session = Session()
        syn_session.submit_job(SocketReplySink(syn_session, right), b"XYZ")
        syn = _ip_tcp("10.88.0.2", "203.0.113.10", 40001, 10029, 1000, 0, 0x02, b"")
        if syn_session.on_packet(syn, True) is not None:
            raise SystemExit("session self-test failed: SYN was rewritten")
        first = _ip_tcp("10.88.0.2", "203.0.113.10", 40001, 10029, 1001, 50, 0x18, b"abcdefghij")
        spliced = syn_session.on_packet(first, True)
        parts = tcp_parts(spliced or b"")
        if parts is None or parts[0] != 1001 or parts[4] != b"abcdefghijXYZ":
            raise SystemExit(f"session self-test failed: SYN cursor missed the first data: {parts}")
        if left.recv(16)[4:] != b"ok":
            raise SystemExit("session self-test failed: SYN path did not answer the job")
    finally:
        left.close()
        right.close()


def self_test() -> None:
    """Run ipc.py's own sub-test."""
    _test_splice_jobs()
