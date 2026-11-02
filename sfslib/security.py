"""AF_UNIX peer credential check, shared by the splice daemon and its clients.

/tmp/tl-sfs-session.sock is world-connectable so an unprivileged sfs.py can
reach a root splice daemon; another local user could otherwise connect and
feed a forged rule frame or packet. SO_PEERCRED reads the kernel-verified uid
of the socket's peer, which the peer itself cannot spoof. Not available
outside Linux, so the check is skipped there (no AF_UNIX credential passing
to fall back to) and every peer is accepted.
"""

from __future__ import annotations

import os
import socket
import struct


def peer_uid_ok(sock: socket.socket) -> bool:
    """True when the connecting AF_UNIX peer runs as us (or the check is unavailable)."""
    if not hasattr(socket, "SO_PEERCRED"):
        return True
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid == os.geteuid()


def check_peer_uid(sock: socket.socket) -> None:
    """Raise PermissionError when the connecting peer is not us."""
    if not peer_uid_ok(sock):
        raise PermissionError(f"socket peer uid does not match ours ({os.geteuid()}); refusing")


def self_test() -> None:
    """A loopback AF_UNIX pair always runs as the same uid."""
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        if not peer_uid_ok(left) or not peer_uid_ok(right):
            raise SystemExit("security self-test failed: loopback peer was rejected")
        check_peer_uid(left)
    finally:
        left.close()
        right.close()
    print("security self-test ok")
