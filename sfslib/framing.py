"""One length-prefixed framing for the /tmp/tl-sfs-session.sock protocol.

Replaces three reimplementations of "read/write a 4-byte big-endian length
plus payload" (the TUI's push_rule, the session daemon's read_jobs/reply, and
sfs-send.py's transmit_phone/recv_exact) that also disagreed on how a reply
is read: some call sites distinguished an "ok" reply from an "err ..." one,
others just printed whatever came back. send_frame/recv_frame below are the
raw framing; send_ok/send_error/recv_reply add that ok/err convention once,
for the three places that use it (arming a rule, pushing a packet to splice).
"""

from __future__ import annotations

import socket

MAX_REPLY = 4000


def send_frame(sock: socket.socket, payload: bytes) -> None:
    """Write one length-prefixed frame."""
    sock.sendall(len(payload).to_bytes(4, "big") + payload)


def recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly size bytes or raise if the peer closes early."""
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise ConnectionError("socket closed while reading a frame")
        chunks += part
    return bytes(chunks)


def recv_frame(sock: socket.socket, max_size: int = 60_000, timeout: float | None = None) -> bytes:
    """Read one length-prefixed frame, rejecting a length outside (0, max_size]."""
    if timeout is not None:
        sock.settimeout(timeout)
    size = int.from_bytes(recv_exact(sock, 4), "big")
    if size <= 0 or size > max_size:
        raise ValueError(f"bad frame length: {size}")
    return recv_exact(sock, size)


def send_ok(sock: socket.socket) -> None:
    """Reply that a request succeeded."""
    send_frame(sock, b"ok")


def send_error(sock: socket.socket, message: str) -> None:
    """Reply that a request failed, with a short human-readable reason."""
    send_frame(sock, f"err {message}".encode())


def recv_reply(sock: socket.socket, timeout: float | None = None) -> str:
    """Read one ok/err reply frame. Returns the text on "ok", raises OSError on "err ...".

    Every reply on this socket is one of these two shapes; a reply that is
    neither is treated as a protocol error rather than printed verbatim.
    """
    body = recv_frame(sock, max_size=MAX_REPLY, timeout=timeout)
    text = body.decode("utf-8", "replace")
    if body == b"ok":
        return text
    if body.startswith(b"err"):
        return_text = text[4:].strip() if text.startswith("err ") else text[3:].strip()
        raise OSError(return_text or "the peer rejected the request")
    raise OSError(f"unexpected reply: {text!r}")


def self_test() -> None:
    """send_frame/recv_frame round-trip, and recv_reply tells ok from err."""
    left, right = socket.socketpair()
    try:
        send_frame(left, b"hello")
        if recv_frame(right) != b"hello":
            raise SystemExit("framing self-test failed: round-trip")
        send_ok(left)
        if recv_reply(right) != "ok":
            raise SystemExit("framing self-test failed: ok reply")
        send_error(left, "bad rule")
        try:
            recv_reply(right)
        except OSError as exc:
            if str(exc) != "bad rule":
                raise SystemExit(f"framing self-test failed: error text: {exc}") from None
        else:
            raise SystemExit("framing self-test failed: err reply did not raise")
        send_frame(left, b"garbage")
        try:
            recv_reply(right)
        except OSError:
            pass
        else:
            raise SystemExit("framing self-test failed: unknown reply was accepted")
    finally:
        left.close()
        right.close()
    print("framing self-test ok")
