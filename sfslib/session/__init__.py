"""Splice bytes into the phone's existing game TCP session.

The phone's connection already crosses this machine. Packets are adjusted
in FORWARD so the server sees extra payload and the phone keeps its own
sequence numbers. A TLRW or TLRJ control frame can arm a same-width rewrite
of server-to-phone frames. Nothing is hooked until a Session's network
resources are set up, and the rule stays off until a frame arrives.

Split from the original monolithic session.py into one file per concern:

- tcp.py       sequence-shift math, checksums, and raw TCP/IPv4 rewriting
               (Flow, Patch, rewrite_tcp, tcp_parts, flow_key, ...).
- netlink.py   NFQUEUE netlink wire format: config/verdict messages and
               handle_netlink, the glue between the kernel queue and
               Session.collect().
- iptables.py  the FORWARD rules and the conntrack sysctl (cleanup_network
               lives here too, since it is really an iptables operation).
- ipc.py       the headless unix socket (SOCK_PATH): framed jobs/rules in,
               "ok"/"err ..." out. Also the TLRW/TLRJ rule frame encoding.
- core.py      Session itself (the NFQUEUE event loop), transmit_embedded
               and NetworkResources.

Two ways to run the same Session:

- embedded: a background thread inside the TUI process (tools/sfs.py, key
  `s`). No unix socket is opened for this case: the TUI thread talks to the
  in-memory Session directly (submit_job/apply_rule), because both live in
  the same process. This is the normal interactive path.
- headless: `tools/sfs.py session`, a standalone process for scripting. Same
  Session and the same NFQUEUE event loop, but it also serves the unix
  socket at SOCK_PATH so a separate `sfs.py send --phone` (run from another
  terminal, or when no TUI with an embedded splice is open) can reach it.

Either way the low-level packet rewriting (on_packet, the s2c rewrite
walker) is identical; only how a caller submits a packet or a rule change
differs (a direct method call vs. a framed message on the socket).
"""

from __future__ import annotations

import argparse
import os
import sys

from .core import NetworkResources, Session, transmit_embedded
from .ipc import (
    MTU,
    SOCK_PATH,
    Job,
    QueueReplySink,
    ReplySink,
    SocketReplySink,
    gm_rule_frame,
    gm_rule_text,
    gm_rule_value,
    install_sigterm_handler,
    open_server,
    read_jobs,
)
from .iptables import LIBERAL, MARK, NET, PORTS, QUEUE, add_rules, cleanup_network, del_rules, iptables, rules, set_liberal
from .netlink import (
    bind_queue,
    check_ack,
    config_message,
    handle_netlink,
    nla,
    nlmsg,
    open_netlink,
    parse_packet,
    verdict_message,
)
from .tcp import Flow, GmChannel, Patch, checksum, delta_before, flow_key, rewrite_tcp, seq_before, seq_le, tcp_parts, to_phone_ack

__all__ = [
    "LIBERAL",
    "MARK",
    "MTU",
    "NET",
    "PORTS",
    "QUEUE",
    "SOCK_PATH",
    "Flow",
    "GmChannel",
    "Job",
    "NetworkResources",
    "Patch",
    "QueueReplySink",
    "ReplySink",
    "Session",
    "SocketReplySink",
    "add_rules",
    "bind_queue",
    "checksum",
    "check_ack",
    "cleanup_network",
    "config_message",
    "del_rules",
    "delta_before",
    "flow_key",
    "gm_rule_frame",
    "gm_rule_text",
    "gm_rule_value",
    "handle_netlink",
    "install_sigterm_handler",
    "iptables",
    "main",
    "nla",
    "nlmsg",
    "open_netlink",
    "open_server",
    "parse_packet",
    "read_jobs",
    "rewrite_tcp",
    "rules",
    "self_test",
    "seq_before",
    "seq_le",
    "set_liberal",
    "tcp_parts",
    "to_phone_ack",
    "transmit_embedded",
    "verdict_message",
]


def self_test() -> None:
    """Check the sequence shift, the splice logic and the gm rule, without touching the network."""
    from . import core, ipc, tcp

    tcp.self_test()
    ipc.self_test()
    core.self_test()
    print("session self-test ok")


def main() -> None:
    """Run the splice, or only the local self-test (kept for a direct `python3 -m sfslib.session`)."""
    parser = argparse.ArgumentParser(description="Splice sfs.py send payloads into the phone game session.")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="idempotently remove this tool's iptables rules and reset nf_conntrack_tcp_be_liberal, "
        "without starting the splice (recovers from a process that was killed -9)",
    )
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if args.cleanup:
        try:
            print(cleanup_network(), flush=True)
        except (PermissionError, RuntimeError) as exc:
            raise SystemExit(f"sfs.py session --cleanup: {exc}") from exc
        return
    install_sigterm_handler()
    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", "--", sys.executable, *sys.argv])
    session = Session()
    resources = NetworkResources()
    try:
        try:
            resources.setup()
        except (PermissionError, RuntimeError) as exc:
            raise SystemExit(f"sfs.py session: {exc}") from exc
        session.netlink = resources.netlink
        session.run_headless()
    except KeyboardInterrupt:
        print("down", flush=True)
    finally:
        resources.teardown()


if __name__ == "__main__":
    main()
