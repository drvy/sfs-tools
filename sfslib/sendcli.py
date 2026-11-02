"""Parse one compact sfs line and send it as a client CallExtension.

Connects only when told to (--host or --phone); parsing and encoding alone
never touch the network.
"""

from __future__ import annotations

import json
import re
import socket
import sys
from typing import Any

from . import codec, framing, protocol, session

TIME_RE = re.compile(r"^\d{2}:\d{2}:\d{2}$")
INT_RE = re.compile(r"-?\d+$")
FLOAT_RE = re.compile(r"-?\d+\.\d+$")


def tokenize(line: str) -> list[str]:
    """Split a compact line. Quotes and brackets stay inside one token."""
    tokens: list[str] = []
    index = 0
    size = len(line)
    while index < size:
        while index < size and line[index].isspace():
            index += 1
        if index >= size:
            break
        if line[index] == "#":
            end = index + 1
            while end < size and line[end].isdigit():
                end += 1
            tokens.append(line[index:end])
            index = end
            continue
        start = index
        quote: str | None = None
        depth = 0
        while index < size:
            char = line[index]
            if quote:
                if char == "\\":
                    index += 2
                    continue
                if char == quote:
                    quote = None
                index += 1
                continue
            if char in "\"'":
                quote = char
                index += 1
                continue
            if char in "[{":
                depth += 1
            elif char in "]}":
                depth = max(0, depth - 1)
            elif char.isspace() and depth == 0:
                break
            index += 1
        tokens.append(line[start:index])
    return tokens


def split_commas(body: str) -> list[str]:
    """Split a list body on commas that are not inside quotes or nests."""
    items: list[str] = []
    chunk: list[str] = []
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(body):
        char = body[index]
        if quote:
            chunk.append(char)
            if char == "\\" and index + 1 < len(body):
                chunk.append(body[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if char in "\"'":
            quote = char
            chunk.append(char)
        elif char in "[{":
            depth += 1
            chunk.append(char)
        elif char in "]}":
            depth = max(0, depth - 1)
            chunk.append(char)
        elif char == "," and depth == 0:
            items.append("".join(chunk).strip())
            chunk = []
        else:
            chunk.append(char)
        index += 1
    tail = "".join(chunk).strip()
    if tail:
        items.append(tail)
    return items


def parse_value(text: str) -> Any:
    """Turn one compact value into a bool, number, string, list or object."""
    if text == "true":
        return True
    if text == "false":
        return False
    if text == "null":
        return None
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return json.loads(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [parse_value(item) for item in split_commas(inner)]
    if text.startswith("{") and text.endswith("}"):
        return parse_object(text[1:-1].strip())
    if INT_RE.fullmatch(text):
        return int(text)
    if FLOAT_RE.fullmatch(text):
        return float(text)
    return text


def parse_object(body: str) -> dict[str, Any]:
    """Parse `{key=value ...}` using the same tokens as a line."""
    obj: dict[str, Any] = {}
    if not body:
        return obj
    for token in tokenize(body):
        if "=" not in token:
            raise ValueError(f"not a field: {token}")
        key, raw = token.split("=", 1)
        obj[key] = parse_value(raw)
    return obj


def parse_line(line: str) -> tuple[str, dict[str, Any], int]:
    """Read a compact sfs-view line into command, params and room."""
    tokens = tokenize(line.strip())
    if tokens and TIME_RE.fullmatch(tokens[0]):
        tokens = tokens[1:]
    if tokens and tokens[0] in ("->", "<-"):
        tokens = tokens[1:]
    if not tokens:
        raise ValueError("missing command")
    command = tokens[0]
    params: dict[str, Any] = {}
    room = -1
    for token in tokens[1:]:
        if token.startswith("#") and token[1:].isdigit():
            params["_id"] = int(token[1:])
            continue
        if re.fullmatch(r"\d+ms", token):
            params["_time"] = int(token[:-2])
            continue
        if "=" not in token:
            raise ValueError(f"not a field: {token}")
        key, raw = token.split("=", 1)
        if key == "room":
            room = int(raw)
            continue
        params[key] = parse_value(raw)
    return command, params, room


def encode_call(command: str, params: dict[str, Any], room: int, server_id: int) -> bytes:
    """Frame one extension call the way NetPacket writes a client packet."""
    inner = (
        codec.encode_utf("c")
        + bytes([8])
        + codec.encode_utf(command)
        + codec.encode_utf("r")
        + bytes([4])
        + room.to_bytes(4, "big", signed=True)
        + codec.encode_utf("p")
        + bytes([18])
        + codec.encode_fields(params)
    )
    outer = bytes([18]) + (3).to_bytes(2, "big", signed=True)
    outer += codec.encode_utf("c") + bytes([2, 1])
    outer += codec.encode_utf("a") + bytes([3]) + (13).to_bytes(2, "big", signed=True)
    outer += codec.encode_utf("p") + bytes([18]) + (3).to_bytes(2, "big", signed=True) + inner
    if len(outer) > 65535:
        raise ValueError("packet longer than 65535 bytes")
    header = 0x80 | 0x40 | 0x04
    return bytes([header]) + server_id.to_bytes(2, "big") + len(outer).to_bytes(2, "big") + codec.xor_length(outer)


def transmit_phone(packets: list[bytes], timeout: float) -> None:
    """Give each packet to a running headless splice (`sfs.py session`). Prints each reply."""
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(session.SOCK_PATH)
    except OSError as exc:
        raise SystemExit(
            f"no headless session is listening on {session.SOCK_PATH}: {exc}. "
            "Run `sfs.py session`, or use the TUI with its splice active (key s)."
        ) from exc
    try:
        for packet in packets:
            framing.send_frame(sock, packet)
            message = framing.recv_reply(sock, timeout)
            print(message, flush=True)
    finally:
        sock.close()


def transmit(host: str, port: int, packets: list[bytes], timeout: float) -> None:
    """Write the packets and print each decoded reply."""
    decoder = protocol.StreamDecoder()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        for packet in packets:
            sock.sendall(packet)
        sock.settimeout(timeout)
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            for record in decoder.feed(chunk):
                print(protocol.format_message("s2c", record), flush=True)


def _test_raw_file() -> None:
    """--raw-file reads a file's bytes and reports them without parsing, and rejects a combined message."""
    import contextlib
    import io
    import tempfile
    from pathlib import Path

    payload = b"\x01\x02\x03\x04raw-frame-bytes"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "frame.bin"
        path.write_bytes(payload)
        old_argv = sys.argv
        sys.argv = ["sfs.py send", "--raw-file", str(path), "--dry-run"]
        out_buf, err_buf = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                main()
        finally:
            sys.argv = old_argv
        out = out_buf.getvalue()
        if str(len(payload)) not in out or payload[:4].hex() not in out:
            raise SystemExit(f"sendcli self-test failed: --raw-file dry-run output: {out!r}")
        sys.argv = ["sfs.py send", "--raw-file", str(path), "a-compact-line"]
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                main()
        except SystemExit as exc:
            if exc.code in (None, 0):
                raise SystemExit("sendcli self-test failed: --raw-file plus a message did not error")
        else:
            raise SystemExit("sendcli self-test failed: --raw-file plus a message was accepted")
        finally:
            sys.argv = old_argv


def self_test() -> None:
    """Round-trip the compact example through the shared codec and decoder."""
    line = "push.alliance.city.position.update  result=true server=29"
    command, params, room = parse_line(line)
    if command != "push.alliance.city.position.update" or params != {"result": True, "server": 29}:
        raise SystemExit(f"sendcli self-test failed: parse: {command} {params}")
    packet = encode_call(command, params, room, 29)
    if packet[0] != 0xC4 or packet[1:3] != b"\x00\x1d":
        raise SystemExit(f"sendcli self-test failed: header: {packet[:3].hex()}")
    found = protocol.StreamDecoder().feed(packet)
    if len(found) != 1 or found[0].get("cmd") != command or found[0].get("params") != params:
        raise SystemExit(f"sendcli self-test failed: round-trip: {found}")
    copied = "20:04:16  ->  get.user.info.multi  #136  uids=[\"1000000000000001\"]"
    command, params, _room = parse_line(copied)
    if params.get("_id") != 136 or params.get("uids") != ["1000000000000001"]:
        raise SystemExit(f"sendcli self-test failed: quoted uid: {params}")
    _command, wide, _room = parse_line("al.rank  allianceId=abc uid=1000000000000001")
    encoded = encode_call("al.rank", wide, -1, 29)
    decoded = protocol.StreamDecoder().feed(encoded)[0]["params"]
    if decoded.get("uid") != 1000000000000001 or not isinstance(decoded.get("uid"), int):
        raise SystemExit(f"sendcli self-test failed: long: {decoded}")
    _test_raw_file()
    print("sendcli self-test ok")


def main() -> None:
    """Parse compact lines and send them when a host or the phone splice is given."""
    import argparse

    parser = argparse.ArgumentParser(description="Send an sfs-view line as a SmartFox extension call.")
    parser.add_argument("message", nargs="*", help="compact line, for example: cmd  result=true server=29")
    parser.add_argument(
        "--raw-file",
        help="send this file's raw bytes as one complete frame (same format sfs.py dump --get --out writes), "
        "bypassing parse_line/encode_call entirely. Not combined with a compact line.",
    )
    parser.add_argument("--host", help="game TCP host. Without this (or --phone), nothing is sent")
    parser.add_argument("--phone", action="store_true", help="splice into the phone session (sfs.py session, or the TUI's own splice)")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--sid", type=int, default=1, help="forward server id in the packet header")
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument("--dry-run", action="store_true", help="print the line and do not connect")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if args.raw_file:
        if args.message:
            parser.error("--raw-file cannot be combined with a compact line")
        with open(args.raw_file, "rb") as handle:
            raw = handle.read()
        if args.dry_run or not (args.host or args.phone):
            print(f"dry-run: {len(raw)} bytes, starts {raw[:32].hex()}", flush=True)
            if not args.dry_run:
                print("dry-run: pass --phone or --host to send", file=sys.stderr)
            return
        if args.phone:
            transmit_phone([raw], args.timeout)
            return
        transmit(args.host, args.port, [raw], args.timeout)
        return
    lines = list(args.message)
    if not lines and not sys.stdin.isatty():
        lines = [line.strip() for line in sys.stdin if line.strip()]
    if not lines:
        parser.error("give an sfs-view line")
    packets: list[bytes] = []
    for line in lines:
        command, params, room = parse_line(line)
        record = {
            "cmd": command,
            "action": "CallExtension",
            "ctrl": "extension",
            "room": room,
            "params": params,
        }
        print(protocol.format_message("c2s", record), flush=True)
        packets.append(encode_call(command, params, room, args.sid))
    if args.dry_run or not (args.host or args.phone):
        if not args.host and not args.phone:
            print("dry-run: pass --phone or --host to send", file=sys.stderr)
        return
    if args.phone:
        transmit_phone(packets, args.timeout)
        return
    transmit(args.host, args.port, packets, args.timeout)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
