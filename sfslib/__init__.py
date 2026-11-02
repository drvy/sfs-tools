"""SmartFox (Top Lords) capture/splice/replay toolkit, used by tools/sfs.py.

Submodules, one responsibility each:

- codec      SFS value encode/decode (ints, strings, blobs, arrays, objects).
- framing    the 4-byte length-prefixed framing on /tmp/tl-sfs-session.sock.
- security   AF_UNIX peer credential check (SO_PEERCRED).
- protocol   stream decoding, compact formatting, and the s2c rewrite engine.
- session    the splice: NFQUEUE/iptables, embedded thread or headless daemon.
- sendcli    compact-line parsing and the `send` subcommand.
- presets    saved rewrite-rule presets (tools/sfs-rules.json, "@name").
- log        the SFSLOG1 binary capture format.
- tui        the curses capture screen (`sfs.py` with no subcommand).
- cli        subcommand dispatch for tools/sfs.py.

Nothing here is a pip package; tools/sfs.py is the only thing meant to be run
directly. Import submodules explicitly (`from sfslib import codec`) rather
than relying on this file to re-export them.
"""
