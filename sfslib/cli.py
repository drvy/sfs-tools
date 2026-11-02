"""Subcommand dispatch for tools/sfs.py: the one script an operator runs.

    sfs.py                 capture TUI (needs root; the splice itself is
                            started from inside it with the `s` key)
    sfs.py session [...]   headless splice daemon, for scripting
    sfs.py session --cleanup   idempotent recovery after a killed daemon
    sfs.py send ...        compact-line sender (--host or --phone)
    sfs.py dump FILE ...   read an SFSLOG1 capture
    sfs.py view ...        the older live text viewer
    sfs.py --self-test     run every sfslib module's self-test
"""

from __future__ import annotations

import sys

from . import sendcli, session, tui


def main() -> None:
    """Dispatch the screen, the dump reader, the splice daemon, or send/view."""
    argv = sys.argv[1:]
    if not argv:
        tui.run_tui(argv)
        return
    if argv[0] == "--self-test":
        tui.self_test()
        return
    if argv[0] in ("-h", "--help"):
        print(tui.HELP, end="")
        return
    if argv[0] == "dump":
        tui.run_dump(argv[1:])
        return
    if argv[0] == "view":
        sys.argv = ["sfs.py view", *argv[1:]]
        from . import protocol

        protocol.main()
        return
    if argv[0] == "send":
        sys.argv = ["sfs.py send", *argv[1:]]
        sendcli.main()
        return
    if argv[0] == "session":
        sys.argv = ["sfs.py session", *argv[1:]]
        session.main()
        return
    if argv[0] == "tui":
        tui.run_tui(argv[1:])
        return
    if argv[0].startswith("-"):
        tui.run_tui(argv)
        return
    raise SystemExit(f"unknown command: {argv[0]}\n{tui.HELP}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
