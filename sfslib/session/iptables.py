"""FORWARD rules for the game ports, and the conntrack sysctl the splice needs."""

from __future__ import annotations

import os
import subprocess

NET = "10.88.0.0/24"
PORTS = (9000, 9001)  # example -- set to your target's game TCP ports
QUEUE = 1
MARK = "mobile-sfs-session"
LIBERAL = "/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal"


def iptables(args: list[str]) -> None:
    """Run iptables. A failed check is ignored by the caller."""
    subprocess.run(["iptables", *args], check=False, capture_output=True)


def rules() -> list[list[str]]:
    """FORWARD matches for the game ports, in both directions."""
    found: list[list[str]] = []
    for port in PORTS:
        found.append(
            ["-s", NET, "-p", "tcp", "--dport", str(port), "-m", "comment", "--comment", MARK,
             "-j", "NFQUEUE", "--queue-num", str(QUEUE), "--queue-bypass"]
        )
        found.append(
            ["-d", NET, "-p", "tcp", "--sport", str(port), "-m", "comment", "--comment", MARK,
             "-j", "NFQUEUE", "--queue-num", str(QUEUE), "--queue-bypass"]
        )
    return found


def add_rules() -> None:
    """Queue game TCP ahead of the tunnel's other FORWARD rules."""
    for rule in rules():
        if subprocess.run(["iptables", "-C", "FORWARD", *rule], capture_output=True).returncode != 0:
            subprocess.run(["iptables", "-I", "FORWARD", "1", *rule], check=True)


def del_rules() -> None:
    """Remove every rule this tool ever inserted, found by its MARK comment.

    Does not depend on any in-memory count: used both by the normal
    teardown and by `sfs.py session --cleanup`, which may run in a fresh
    process after a previous one died without reaching its finally block.
    """
    for rule in rules():
        while subprocess.run(["iptables", "-C", "FORWARD", *rule], capture_output=True).returncode == 0:
            subprocess.run(["iptables", "-D", "FORWARD", *rule], check=False)


def set_liberal(enable: bool, previous: str | None) -> str | None:
    """Accept ACKs that cover bytes the phone itself did not send. Restore on exit."""
    if not os.path.exists(LIBERAL):
        return previous
    if enable:
        previous = open(LIBERAL, encoding="ascii").read().strip()
        open(LIBERAL, "w", encoding="ascii").write("1\n")
        return previous
    if previous is not None:
        open(LIBERAL, "w", encoding="ascii").write(previous + "\n")
    return previous


def cleanup_network() -> str:
    """Idempotent recovery from a process that died before its finally ran.

    Does not rely on any in-memory state (there may be none; this can run
    in a fresh process): del_rules() finds the iptables rules by the MARK
    comment this tool always sets, not by anything this process remembers.
    The conntrack sysctl is simply put back at its common default (0), since
    nothing on this host is expected to set it besides this tool.
    """
    import shutil

    from .ipc import SOCK_PATH

    if os.geteuid() != 0:
        raise PermissionError("root is required to clean up iptables rules")
    if shutil.which("iptables") is None:
        raise RuntimeError("iptables is not available on this host")
    del_rules()
    if os.path.exists(LIBERAL):
        open(LIBERAL, "w", encoding="ascii").write("0\n")
    removed_socket = os.path.exists(SOCK_PATH)
    if removed_socket:
        os.unlink(SOCK_PATH)
    return (
        "removed any mobile-sfs-session iptables rules, reset nf_conntrack_tcp_be_liberal to 0"
        + (", removed the leftover socket file" if removed_socket else "")
    )
