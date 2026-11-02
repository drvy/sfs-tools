#!/usr/bin/env python3
"""Capture SmartFox frames, keep each one whole, and resend a chosen frame.

Thin entry point: the implementation lives in tools/sfslib (a real package,
next to this script so Python finds it on sys.path[0] without extra setup).
See `sfs.py --help` or sfslib/cli.py for the subcommands.
"""

from __future__ import annotations

import sys

from sfslib import cli

if __name__ == "__main__":
    try:
        cli.main()
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
