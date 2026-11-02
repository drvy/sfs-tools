"""SmartFox stream decoding, compact formatting, and the s2c rewrite engine.

Split from the original monolithic protocol.py into one file per concern:

- decode.py        header hunting, StreamDecoder, packet_view, and the raw
                    IPv4/TCP helpers (ipv4_packets, tcp_pieces, Flow).
- rewrite_rules.py  the rule grammar: RewriteRules, parse_rewrite and its
                    parsing helpers.
- gm_walker.py      GmWalker, the one piece that actually rewrites a wire
                    stream (used only by the splice session).
- format.py         compact single-line formatting (format_message and the
                    fmt_*/show/summarize helpers).
- capture.py        emit/sniff: copy SmartFox TCP off a tunnel interface.

Does not modify packets by itself; GmWalker is the one exception, used only
by the splice session.
"""

from __future__ import annotations

import sys

from .capture import emit, sniff
from .decode import (
    ACTIONS,
    CONTROLLERS,
    MAX_HUNT,
    MAX_PACKET,
    Flow,
    StreamDecoder,
    ipv4_packets,
    packet_view,
    tcp_pieces,
    xor_length,
)
from .format import (
    fmt_al_points,
    fmt_block_request,
    fmt_block_response,
    fmt_generic,
    fmt_list,
    fmt_march_push,
    fmt_notice,
    fmt_one_march,
    fmt_player,
    fmt_value,
    format_message,
    is_blob,
    is_player,
    join_extra,
    show,
    summarize,
)
from .gm_walker import GmWalker
from .rewrite_rules import RewriteRules, parse_rewrite, split_direction

__all__ = [
    "ACTIONS",
    "CONTROLLERS",
    "MAX_HUNT",
    "MAX_PACKET",
    "Flow",
    "GmWalker",
    "RewriteRules",
    "StreamDecoder",
    "emit",
    "fmt_al_points",
    "fmt_block_request",
    "fmt_block_response",
    "fmt_generic",
    "fmt_list",
    "fmt_march_push",
    "fmt_notice",
    "fmt_one_march",
    "fmt_player",
    "fmt_value",
    "format_message",
    "ipv4_packets",
    "is_blob",
    "is_player",
    "join_extra",
    "main",
    "packet_view",
    "parse_rewrite",
    "self_test",
    "show",
    "sniff",
    "split_direction",
    "summarize",
    "tcp_pieces",
    "xor_length",
]


def self_test() -> None:
    """Run every protocol sub-module's test, in increasing order of what they depend on."""
    from . import decode, format, gm_walker, rewrite_rules

    decode.self_test()
    format.self_test()
    gm_walker.self_test()
    print("protocol self-test ok")


def main() -> None:
    """`sfs.py view`: the older text viewer, live off a tunnel interface."""
    import argparse

    parser = argparse.ArgumentParser(description="Show SmartFox traffic from a tunnel copy.")
    parser.add_argument("--iface", default="tun0")
    parser.add_argument("--pings", action="store_true", help="also print PingPong")
    parser.add_argument("--json", action="store_true", help="print the full object on one line")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    sniff(args.iface, args.pings, args.json)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
