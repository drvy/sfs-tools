"""`sfs.py dump`: list an SFSLOG1 capture, or extract one whole frame."""

from __future__ import annotations

import json
import time
from pathlib import Path

from .. import log, protocol
from .packet_actions import detail_object


def _summary_line(saved: log.Saved) -> str:
    """One compact line for an index. The stored frame stays untouched."""
    when = time.strftime("%H:%M:%S", time.localtime(saved.when_ms / 1000))
    found = protocol.StreamDecoder().feed(saved.wire)
    if len(found) != 1:
        return f"{when}  {saved.direction}  undecoded  {saved.src} -> {saved.dst}"
    return protocol.format_message(saved.direction, found[0], when=when)


def run_dump(argv: list[str]) -> None:
    """List a binary capture, or write one whole frame back out."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="sfs.py dump", description="Read an SFSLOG1 capture without trimming any frame."
    )
    parser.add_argument("file")
    parser.add_argument("--get", type=int, help="frame N, starting at 0")
    parser.add_argument("--out", help="write that frame's original bytes")
    parser.add_argument("--json", action="store_true", help="print the whole decoded object")
    args = parser.parse_args(argv)
    path = Path(args.file)
    if args.get is None:
        print("index    bytes  summary (bytes is the whole frame; --get N --out FILE extracts it)", flush=True)
        for index, saved in enumerate(log.iter_records(path)):
            print(f"{index:4}  {len(saved.wire):7}  {_summary_line(saved)}", flush=True)
        return
    if args.get < 0:
        raise SystemExit("--get starts at 0")
    if not args.out and not args.json:
        raise SystemExit("pass --out FILE for the bytes, or --json for the decoded object")
    saved = None
    found = log.iter_records(path)
    try:
        for number, item in enumerate(found):
            if number == args.get:
                saved = item
                break
    finally:
        found.close()
    if saved is None:
        raise SystemExit(f"no frame {args.get}")
    if args.out:
        Path(args.out).write_bytes(saved.wire)
    if args.json:
        decoded = protocol.StreamDecoder(keep_blobs=True).feed(saved.wire)
        if len(decoded) != 1:
            raise SystemExit("could not decode the frame")
        obj = detail_object(decoded[0])
        obj["dir"] = saved.direction
        obj["src"] = saved.src
        obj["dst"] = saved.dst
        obj["when_ms"] = saved.when_ms
        print(json.dumps(obj, ensure_ascii=False, indent=2))
