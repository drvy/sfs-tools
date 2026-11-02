"""The curses event loop, the background capture thread, and run_tui's argparse glue."""

from __future__ import annotations

import argparse
import curses
import locale
import os
import threading
import time
from pathlib import Path
from typing import Any

from .. import log, protocol
from .. import session as session_mod
from .handlers import gm_flags_text, handle_filter, handle_list
from .handlers import handle_detail as _handle_detail
from .handlers import handle_reply as _handle_reply
from .handlers_edit import handle_confirm, handle_edit, handle_gm
from .model import Model, match_rewrite, remember, snapshot, stop_embedded_splice, visible_rows
from .render import draw, setup_colors

SAVE_FAILURE_LIMIT = 5


def default_save() -> Path:
    """Daily binary log next to the other captures."""
    root = Path(__file__).resolve().parents[3]
    return log.default_save_path(root)


def ui_loop(stdscr: Any, model: Model, args: argparse.Namespace, thread: threading.Thread) -> None:
    """Redraw on a short tick so new frames show up without a key.

    snapshot()+visible_rows()+draw() are skipped when model.version has not
    moved since the last redraw and no key came in on this tick: with a
    quiet capture, most of the ~10 ticks/second would otherwise repaint an
    identical screen. Any keypress still forces a redraw on the next tick,
    since it may have changed mode/filter/notice without touching version.
    """
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    stdscr.timeout(100)
    stdscr.keypad(True)
    colors = setup_colors()
    filtering = False
    filter_buf = ""
    filter_previous = ""
    last_version = -1
    force_redraw = True
    saved = dropped = 0
    error = ""
    rows: list[dict[str, Any]] = []
    while True:
        if not thread.is_alive() and not model.capture_dead:
            with model.lock:
                model.capture_dead = True
            force_redraw = True
        with model.lock:
            version = model.version
        if force_redraw or version != last_version:
            packets, saved, dropped, error = snapshot(model)
            rows = visible_rows(model, packets)
            if model.follow and model.mode == "list" and not filtering and rows:
                model.sel = len(rows) - 1
            if rows and model.mode == "list":
                model.sel = max(0, min(model.sel, len(rows) - 1))
            try:
                stdscr.leaveok(False)
                curses.curs_set(1 if model.mode == "edit" or filtering else 0)
            except curses.error:
                pass
            draw(stdscr, model, args, rows, saved, dropped, error, colors, filtering, filter_buf)
            last_version = version
            force_redraw = False
        key = stdscr.getch()
        if key == -1:
            continue
        if key == curses.KEY_RESIZE:
            force_redraw = True
            continue
        force_redraw = True
        if model.mode == "confirm":
            handle_confirm(key, stdscr, model, args, saved, dropped, error, colors, rows)
            continue
        if model.mode == "gm":
            handle_gm(key, model, args)
            continue
        if model.mode == "edit":
            handle_edit(key, model, args, max(1, stdscr.getmaxyx()[0] - 6))
            continue
        if filtering:
            filter_buf, filter_previous, filtering = handle_filter(key, model, filter_buf, filter_previous)
            try:
                curses.curs_set(1 if filtering else 0)
            except curses.error:
                pass
            continue
        if model.mode == "detail":
            _handle_detail(key, stdscr, model, args, rows)
            continue
        if model.mode == "reply":
            _handle_reply(key, model, max(1, stdscr.getmaxyx()[0] - 6))
            continue
        action = handle_list(key, stdscr, model, args, rows)
        if action == "quit":
            return
        if action == "filter":
            filtering = True
            filter_previous = model.filter
            filter_buf = model.filter
            try:
                curses.curs_set(1)
            except curses.error:
                pass


def capture_loop(model: Model, args: argparse.Namespace, log_fh: Any, log_lock: threading.Lock, stop: threading.Event) -> None:
    """Read the tunnel and append every reassembled frame."""

    def on_record(direction: str, endpoints: str, record: dict[str, Any]) -> None:
        when = time.strftime("%H:%M:%S")
        record["_dir"] = direction
        record["_flow"] = endpoints
        record["_when"] = when
        try:
            record["_line"] = protocol.format_message(direction, record, when=when)
        except Exception as exc:
            # Keep the failure visible instead of a bare "?": a silently
            # swallowed exception here would hide a decoder bug on every
            # frame it chokes on. parse_errors also surfaces in the header.
            record["_line"] = f"{when}  {direction}  ? [{type(exc).__name__}: {exc!r}]"
            with model.lock:
                model.parse_errors += 1
        note = gm_flags_text(record)
        if note and "gmFlag=" not in record.get("_line", ""):
            record["_line"] += "  " + note
        wire_for_match = record.get("_wire")
        if model.splice.active and isinstance(wire_for_match, (bytes, bytearray)):
            rewritten = match_rewrite(model.splice, bytes(wire_for_match))
            if rewritten:
                record["_rewritten"] = rewritten
        remember(model, record)
        with model.lock:
            if model.error.startswith("capture:"):
                model.error = ""
        wire = record.get("_wire")
        if not model.save or not isinstance(wire, (bytes, bytearray)) or not wire:
            return
        src, _, dst = endpoints.partition(" -> ")
        try:
            blob = log.pack_record(int(time.time() * 1000), direction, src, dst, bytes(wire))
            with log_lock:
                log_fh.write(blob)
            with model.lock:
                record["_file_index"] = model.saved
                model.saved += 1
                model.save_failures = 0
        except Exception as exc:
            with model.lock:
                model.save_failures += 1
                model.error = f"could not save: {exc}"
                # Stop trying after a run of failures (e.g. a full disk) and
                # say so persistently. The operator has to restart sfs.py to
                # try again; silently retrying forever would just repeat the
                # same failure for every future frame.
                if model.save_failures >= SAVE_FAILURE_LIMIT and model.save:
                    model.save = False
                    model.save_disabled_notice = (
                        f"saving stopped after {SAVE_FAILURE_LIMIT} consecutive write failures "
                        f"({exc}); restart sfs.py to save again"
                    )

    while not stop.is_set():
        try:
            protocol.sniff(args.iface, True, False, on_record, stop)
        except OSError as exc:
            with model.lock:
                model.error = f"capture: {exc}. retrying"
                model.version += 1
            stop.wait(1)
            continue
        except Exception as exc:
            with model.lock:
                model.error = f"capture: {exc}"
                model.version += 1
            return


def run_tui(argv: list[str]) -> None:
    """Start the screen. Root is required because the capture reads a raw socket."""
    parser = argparse.ArgumentParser(prog="sfs.py", description="Capture SmartFox traffic and resend a chosen frame.")
    parser.add_argument("--iface", default="tun0")
    parser.add_argument("--save", default=str(default_save()))
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--host", help="on a confirmed send, open TCP here instead of a splice.")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--sid", type=int, default=1, help="server id when rebuilding a call")
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument(
        "--mem", type=int, default=2000, help="frames kept on screen; 0 never forgets. The file keeps all of them."
    )
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        raise SystemExit("root is required to read the tunnel: sudo python3 tools/sfs.py")
    session_mod.install_sigterm_handler()
    model = Model(args.mem)
    model.save = not args.no_save
    log_lock = threading.Lock()
    log_fh = None if args.no_save else log.open_log(Path(args.save))
    stop = threading.Event()
    thread = threading.Thread(
        target=capture_loop,
        args=(model, args, log_fh, log_lock, stop),
        name="sfs-capture",
        daemon=True,
    )
    thread.start()
    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        pass
    os.environ.setdefault("ESCDELAY", "25")
    try:
        curses.wrapper(lambda stdscr: ui_loop(stdscr, model, args, thread))
    finally:
        stop.set()
        thread.join(timeout=2)
        if log_fh is not None:
            with log_lock:
                log_fh.close()
        if model.splice.active:
            stop_embedded_splice(model.splice)
