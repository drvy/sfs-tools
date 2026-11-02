"""Turning a captured frame into bytes on the wire: encode/decode, send, confirm text."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import socket
from typing import Any

from .. import framing, protocol, security, sendcli
from .. import session as session_mod
from .model import Model

JSON_PANE_MAX = 1_500_000
PHONE_LIMIT = 60_000


def detail_object(record: dict[str, Any]) -> dict[str, Any]:
    """Decoded fields for display. The wire itself stays out of the JSON."""
    clean = {key: value for key, value in record.items() if not str(key).startswith("_")}
    clean["sid"] = record.get("_sid")
    clean["header"] = record.get("_header")
    clean["wire_len"] = len(record.get("_wire") or b"")
    return clean


def encode_document(doc: Any) -> bytes:
    """Rebuild one client CallExtension from an edited JSON object."""
    if not isinstance(doc, dict):
        raise ValueError("the document must be an object")
    extra = set(doc) - {"cmd", "room", "sid", "params"}
    if extra:
        raise ValueError("keys not sent: " + ", ".join(sorted(extra)))
    command = doc.get("cmd")
    if not isinstance(command, str) or not command:
        raise ValueError("cmd must be a string")
    room = doc.get("room", -1)
    sid = doc.get("sid", 29)
    params = doc.get("params", {})
    if isinstance(room, bool) or not isinstance(room, int):
        raise ValueError("room must be an integer")
    if isinstance(sid, bool) or not isinstance(sid, int):
        raise ValueError("sid must be an integer")
    if not isinstance(params, dict):
        raise ValueError("params must be an object")
    return sendcli.encode_call(command, params, room, sid)


def document_for(record: dict[str, Any], default_sid: int) -> dict[str, Any]:
    """Full decoded object for the editor, blobs included."""
    wire = record.get("_wire")
    if not isinstance(wire, (bytes, bytearray)) or not wire:
        raise ValueError("this frame has no stored bytes")
    found = protocol.StreamDecoder(keep_blobs=True).feed(bytes(wire))
    if len(found) != 1:
        raise ValueError("could not decode the whole frame")
    item = found[0]
    command = item.get("cmd")
    if not isinstance(command, str) or not command:
        raise ValueError("not a CallExtension; r resends the original bytes")
    params = item.get("params")
    if not isinstance(params, dict):
        raise ValueError("params is not an object; r resends the original bytes")
    room = item.get("room")
    if isinstance(room, bool) or not isinstance(room, int):
        room = -1
    sid = item.get("_sid")
    if isinstance(sid, bool) or not isinstance(sid, int):
        sid = default_sid
    return {"cmd": command, "room": room, "sid": sid, "params": params}


def json_text_for(record: dict[str, Any]) -> str:
    """Pretty JSON of one frame, or a pointer when that text would be huge."""
    wire = record.get("_wire") or b""
    if not isinstance(wire, (bytes, bytearray)) or not wire:
        return "this frame has no stored bytes"
    if len(wire) > 512_000:
        return (
            f"Frame of {len(wire)} bytes.\n"
            "Hex shows all of them. e opens it on screen if it fits.\n"
            "The binary file has the original frame."
        )
    found = protocol.StreamDecoder(keep_blobs=True).feed(bytes(wire))
    if len(found) != 1:
        return "could not decode the frame"
    text = json.dumps(detail_object(found[0]), ensure_ascii=False, indent=2)
    if len(text) > JSON_PANE_MAX:
        return (
            f"Decoded JSON: {len(text)} characters.\n"
            "Hex shows every byte. e opens it on screen if it fits."
        )
    return text


def target_name(args: argparse.Namespace, model: Model) -> str:
    """Where a confirmed send will go."""
    if args.host:
        return f"{args.host}:{args.port}"
    if model.splice.active:
        return "the embedded splice"
    return "the headless splice socket"


def too_big_for_phone(args: argparse.Namespace, payload: bytes) -> str | None:
    """Refuse a splice that the session tool would reject."""
    if args.host or len(payload) <= PHONE_LIMIT:
        return None
    return f"the splice accepts up to {PHONE_LIMIT} bytes (this one has {len(payload)}); nothing was sent"


def deliver(model: Model, args: argparse.Namespace, payload: bytes) -> str:
    """Send one frame. The caller has already asked for a yes."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        if args.host:
            sendcli.transmit(args.host, args.port, [payload], args.timeout)
        elif model.splice.active:
            print(session_mod.transmit_embedded(model.splice.session, [payload], args.timeout))
        else:
            sendcli.transmit_phone([payload], args.timeout)
    text = buffer.getvalue().strip()
    return text or "sent"


def raw_prompt(row: dict[str, Any], args: argparse.Namespace, model: Model) -> str:
    """Confirm text for an exact resend of the captured frame."""
    wire = row["_wire"]
    header = row.get("_header")
    header_text = f"{header:02x}" if isinstance(header, int) else "?"
    way = "client -> server" if row.get("_dir") == "c2s" else "server -> client"
    text = (
        f"Resend {len(wire)} original bytes ({way}, header {header_text}) "
        f"via {target_name(args, model)}?"
    )
    if row.get("_dir") != "c2s" and not args.host:
        text += " The splice inserts them toward the server, not toward the phone."
    return text + " y/n"


def edit_prompt(doc: dict[str, Any], payload: bytes, args: argparse.Namespace, model: Model) -> str:
    """Confirm text for a rebuilt extension call."""
    return (
        f"Send a rebuilt CallExtension of {len(payload)} bytes "
        f"(cmd={doc.get('cmd')}, sid={doc.get('sid')}) via {target_name(args, model)}? "
        "These are not the original bytes. y/n"
    )


def splice_ready(model: Model, args: argparse.Namespace) -> str | None:
    """Return a reason to stop when a send would have nowhere to go."""
    import os

    if args.host:
        return None
    if model.splice.active:
        return None
    if os.path.exists(session_mod.SOCK_PATH):
        return None
    return "no splice is active: press s here, or run `sfs.py session` elsewhere; nothing was sent"


def push_rule(model: Model, timeout: float, value: str | None) -> None:
    """Arm or clear the rewrite rule, embedded (direct call) or via the headless socket."""
    if model.splice.active:
        model.splice.session.apply_rule(value)
        return
    frame = session_mod.gm_rule_text(value)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(session_mod.SOCK_PATH)
        security.check_peer_uid(sock)
        framing.send_frame(sock, frame)
        framing.recv_reply(sock, timeout)
    except OSError as exc:
        raise OSError(f"the splice did not accept the rule: {exc}") from exc
    finally:
        sock.close()


# --- self-test ---------------------------------------------------------


def _test_wire_roundtrip() -> tuple[bytes, dict[str, Any], dict[str, Any], dict[str, Any], str, str]:
    """A frame keeps its exact bytes through the summary, the JSON pane and the editor document."""
    blob = "ab" * 40
    long_text = "ñ" * 80
    packet = sendcli.encode_call(
        "get.user.info.multi",
        {"blob": {"$bytes": blob}, "name": long_text, "_id": 7},
        -1,
        29,
    )
    short = protocol.StreamDecoder().feed(packet)[0]
    if short.get("_wire") != packet or short.get("_sid") != 29:
        raise SystemExit("_test_wire_roundtrip: wire was not the whole frame")
    if short["params"]["blob"] != {"$bytes": 40}:
        raise SystemExit(f"_test_wire_roundtrip: summary blob changed: {short['params']['blob']}")
    if short["params"]["name"] != long_text:
        raise SystemExit("_test_wire_roundtrip: string was cut in decode")
    full = protocol.StreamDecoder(keep_blobs=True).feed(packet)[0]
    if full["params"]["blob"]["$bytes"] != blob or full["params"]["name"] != long_text:
        raise SystemExit("_test_wire_roundtrip: full decode was cut")
    text = json_text_for(short)
    if long_text not in text or f'"wire_len": {len(packet)}' not in text:
        raise SystemExit("_test_wire_roundtrip: json pane cut the frame")
    doc = document_for(short, 29)
    if doc["params"]["name"] != long_text or doc["params"]["blob"]["$bytes"] != blob:
        raise SystemExit("_test_wire_roundtrip: editor document cut the frame")
    return packet, short, full, doc, blob, long_text


def _test_binary_log(packet: bytes, full: dict[str, Any], long_text: str, blob: str) -> None:
    """The on-disk log keeps every frame whole, via sfslib.log."""
    from pathlib import Path

    from .. import log

    path = Path("/tmp/tl-sfs-tui-selftest.bin")
    try:
        path.unlink(missing_ok=True)
        handle = log.open_log(path)
        try:
            handle.write(log.pack_record(1_700_000_000_000, "c2s", "10.88.0.2:1111", "1.2.3.4:10029", packet))
        finally:
            handle.close()
        saved = list(log.iter_records(path))
        if len(saved) != 1 or saved[0].wire != packet or saved[0].direction != "c2s":
            raise SystemExit("_test_binary_log: binary log dropped bytes")
        if log.extract_record(path, 0) != packet:
            raise SystemExit("_test_binary_log: extract was not the whole frame")
        edited = encode_document({"cmd": "get.user.info.multi", "room": -1, "sid": 29, "params": full["params"]})
        again = protocol.StreamDecoder(keep_blobs=True).feed(edited)[0]
        if again["params"]["name"] != long_text or again["params"]["blob"]["$bytes"] != blob:
            raise SystemExit("_test_binary_log: edit round-trip cut the frame")
        try:
            encode_document({"cmd": "x", "room": -1, "sid": 29, "params": {"blob": {"$bytes": 4}}})
        except ValueError:
            pass
        else:
            raise SystemExit("_test_binary_log: truncated blob was encoded")
    finally:
        path.unlink(missing_ok=True)
