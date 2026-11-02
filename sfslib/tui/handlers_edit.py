"""The gm rule, raw resend and inline-edit confirmation flow.

Kept apart from handlers.py (list/detail/reply/filter) because together they
would make one file too big to read in one pass.
"""

from __future__ import annotations

import curses
import json
from typing import Any

from .. import presets, protocol
from .edit_buffer import edit_backspace, edit_delete, edit_insert, edit_take_byte
from .handlers import pop_transient_mode, push_transient_mode
from .model import Model, start_embedded_splice, stop_embedded_splice
from .packet_actions import (
    deliver,
    document_for,
    edit_prompt,
    encode_document,
    push_rule,
    raw_prompt,
    splice_ready,
    too_big_for_phone,
)

RULE_LIMIT = 180


def begin_gm(model: Model, args: Any) -> None:
    """Ask for a rewrite rule. Does not start a splice."""
    if splice_ready(model, args):
        model.notice = "no splice is active: press s here, or run `sfs.py session` elsewhere; nothing was armed"
        return
    push_transient_mode(model, "gm")
    model.gm_buf = model.gm_value or "s2c:gmFlag=1"


def begin_disarm(model: Model, args: Any) -> None:
    """Ask before clearing the rewrite rule."""
    if model.gm_value is None and model.mode != "gm":
        model.notice = "no rule set"
        return
    if splice_ready(model, args):
        model.gm_value = None
        model.notice = "rule forgotten on screen; no splice is active"
        return
    model.job = "disarm"
    model.pending = b""
    model.prompt = "Clear the splice rule? y/n"
    push_transient_mode(model, "confirm")


def begin_splice_toggle(model: Model) -> None:
    """Ask before starting or stopping the embedded splice."""
    if model.splice.active:
        model.job = "splice-stop"
        model.prompt = "Stop the embedded splice (drops its NFQUEUE/iptables rules)? y/n"
    else:
        model.job = "splice-start"
        model.prompt = "Start the embedded splice here (needs root; adds NFQUEUE/iptables rules)? y/n"
    model.pending = b""
    push_transient_mode(model, "confirm")


def handle_gm(key: int, model: Model, args: Any) -> None:
    """Edit the rule text. enter asks to arm it, off asks to clear it."""
    if key in (27, ord("q")):
        pop_transient_mode(model)
        model.notice = "cancelled"
        return
    if key in (10, 13, curses.KEY_ENTER):
        text = model.gm_buf.strip()
        if text == "off":
            begin_disarm(model, args)
            return
        try:
            resolved = presets.resolve_rule_text(text)
            _toward_server, rest = protocol.split_direction(resolved)
            protocol.parse_rewrite(rest)
        except ValueError as exc:
            model.notice = str(exc)
            return
        model.job = "arm"
        model.pending_rule = text
        model.pending = b"\x00"
        model.prompt = (
            f"Rule {text}. s2c:/c2s: picks the direction; the regex matches the whole field name. "
            "Text and s/// only with the same number of bytes; cmd=name scopes by exact command. Next SYN. y/n"
        )
        model.mode = "confirm"
        return
    if key in (curses.KEY_BACKSPACE, 127, 8):
        model.gm_buf = model.gm_buf[:-1]
        return
    if 32 <= key < 127:
        if len(model.gm_buf) < RULE_LIMIT:
            model.gm_buf += chr(key)
        else:
            model.notice = f"rule buffer limit reached ({RULE_LIMIT} characters)"


def ask_send(model: Model, payload: bytes, prompt: str) -> None:
    """Stage one payload until the operator answers y or n."""
    model.job = "wire"
    model.pending = payload
    model.prompt = prompt
    push_transient_mode(model, "confirm")


def begin_raw_send(
    model: Model,
    args: Any,
    row: dict[str, Any] | None,
) -> None:
    """Ask before putting the captured bytes back on the wire."""
    if row is None or not isinstance(row.get("_wire"), (bytes, bytearray)):
        model.notice = "no frame"
        return
    blocked = splice_ready(model, args)
    if blocked:
        model.notice = blocked
        return
    payload = bytes(row["_wire"])
    limited = too_big_for_phone(args, payload)
    if limited:
        model.notice = limited
        return
    ask_send(model, payload, raw_prompt(row, args, model))


def begin_edit(
    model: Model,
    args: Any,
    row: dict[str, Any] | None,
) -> None:
    """Open the CallExtension JSON on this screen. Does not run an external editor."""
    from .edit_buffer import open_edit

    if row is None:
        model.notice = "no frame"
        return
    blocked = splice_ready(model, args)
    if blocked:
        model.notice = blocked
        return
    try:
        doc = document_for(row, args.sid)
    except ValueError as exc:
        model.notice = str(exc)
        return
    original = json.dumps(doc, ensure_ascii=False, indent=2)
    notice = open_edit(model, original, model.mode)
    model.notice = notice or ""


def finish_edit(model: Model, args: Any) -> None:
    """Validate the buffer and ask before sending. Bad JSON stays on screen."""
    text = "\n".join(model.edit_lines)
    if text.strip() == model.edit_original.strip():
        pop_transient_mode(model)
        model.notice = "no changes; r resends the original bytes"
        model.edit_utf = b""
        return
    try:
        edited = json.loads(text)
        payload = encode_document(edited)
    except (json.JSONDecodeError, ValueError) as exc:
        model.notice = f"not sent: {exc}"
        return
    if not isinstance(edited, dict):
        model.notice = "not sent: the document must be an object"
        return
    limited = too_big_for_phone(args, payload)
    if limited:
        model.notice = limited
        return
    pop_transient_mode(model)
    model.notice = ""
    model.edit_utf = b""
    ask_send(model, payload, edit_prompt(edited, payload, args, model))


def handle_edit(
    key: int,
    model: Model,
    args: Any,
    page: int,
) -> None:
    """Edit the JSON buffer. ctrl+x asks to send, esc leaves it."""
    if not model.edit_lines:
        model.edit_lines = [""]
    if key == 24:
        finish_edit(model, args)
        return
    if key == 27:
        pop_transient_mode(model)
        model.notice = "cancelled"
        model.edit_utf = b""
        return
    row = max(0, min(model.edit_row, len(model.edit_lines) - 1))
    model.edit_row = row
    if key < 32 or key > 255:
        model.edit_utf = b""
    if key == curses.KEY_UP:
        if row > 0:
            model.edit_row = row - 1
            model.edit_col = min(model.edit_col, len(model.edit_lines[model.edit_row]))
        return
    if key == curses.KEY_DOWN:
        if row + 1 < len(model.edit_lines):
            model.edit_row = row + 1
            model.edit_col = min(model.edit_col, len(model.edit_lines[model.edit_row]))
        return
    if key == curses.KEY_PPAGE:
        model.edit_row = max(0, row - max(1, page))
        model.edit_col = min(model.edit_col, len(model.edit_lines[model.edit_row]))
        return
    if key == curses.KEY_NPAGE:
        model.edit_row = min(len(model.edit_lines) - 1, row + max(1, page))
        model.edit_col = min(model.edit_col, len(model.edit_lines[model.edit_row]))
        return
    if key == curses.KEY_HOME:
        model.edit_col = 0
        return
    if key == curses.KEY_END:
        model.edit_col = len(model.edit_lines[row])
        return
    if key == curses.KEY_LEFT:
        if model.edit_col > 0:
            model.edit_col -= 1
        elif row > 0:
            model.edit_row = row - 1
            model.edit_col = len(model.edit_lines[model.edit_row])
        return
    if key == curses.KEY_RIGHT:
        if model.edit_col < len(model.edit_lines[row]):
            model.edit_col += 1
        elif row + 1 < len(model.edit_lines):
            model.edit_row = row + 1
            model.edit_col = 0
        return
    if key in (curses.KEY_BACKSPACE, 127, 8):
        model.edit_row, model.edit_col = edit_backspace(model.edit_lines, row, model.edit_col)
        return
    if key == curses.KEY_DC:
        model.edit_row, model.edit_col = edit_delete(model.edit_lines, row, model.edit_col)
        return
    if key in (10, 13, curses.KEY_ENTER):
        model.edit_row, model.edit_col = edit_insert(model.edit_lines, row, model.edit_col, "\n")
        return
    if key == 9:
        model.edit_row, model.edit_col = edit_insert(model.edit_lines, row, model.edit_col, "  ")
        return
    pending, text = edit_take_byte(model.edit_utf, key)
    model.edit_utf = pending
    if text and text >= " ":
        model.edit_row, model.edit_col = edit_insert(model.edit_lines, row, model.edit_col, text)


def confirm_yes(
    stdscr: Any,
    model: Model,
    args: Any,
    saved: int,
    dropped: int,
    error: str,
    colors: bool,
    rows: list[dict[str, Any]],
) -> None:
    """Act on the staged job after the operator pressed y."""
    from .render import draw

    payload = model.pending
    job = model.job
    target = model.pending_rule
    previous = model.prev_mode
    model.pending = None
    model.job = ""
    model.prompt = ""
    model.mode = previous
    if job == "splice-start":
        error_text = start_embedded_splice(model.splice)
        model.notice = error_text or "embedded splice active"
        return
    if job == "splice-stop":
        stop_embedded_splice(model.splice)
        model.notice = "embedded splice stopped"
        return
    if job == "arm":
        try:
            push_rule(model, args.timeout, target)
        except OSError as exc:
            model.notice = str(exc)
            return
        model.gm_value = target
        model.notice = f"rule armed: {target}. Enter again for the next handshake."
        return
    if job == "disarm":
        try:
            push_rule(model, args.timeout, None)
        except OSError as exc:
            model.notice = str(exc)
            return
        model.gm_value = None
        model.notice = "rule cleared"
        return
    if not payload:
        model.notice = "cancelled"
        return
    model.notice = "sending..."
    draw(stdscr, model, args, rows, saved, dropped, error, colors, False, model.filter)
    try:
        text = deliver(model, args, payload)
    except (OSError, SystemExit, TimeoutError, ConnectionError, ValueError) as exc:
        model.notice = f"not sent: {exc}"
        return
    lines = text.splitlines() or ["sent"]
    model.reply_lines = lines
    if len(lines) > 1:
        model.prev_mode = previous
        model.mode = "reply"
        model.scroll = 0
        model.notice = lines[0]
        return
    model.notice = lines[0]


def handle_confirm(
    key: int,
    stdscr: Any,
    model: Model,
    args: Any,
    saved: int,
    dropped: int,
    error: str,
    colors: bool,
    rows: list[dict[str, Any]],
) -> None:
    """Accept y, and treat everything else as cancel."""
    if key in (ord("y"), ord("Y")):
        confirm_yes(stdscr, model, args, saved, dropped, error, colors, rows)
        return
    if key in (ord("n"), ord("N"), 27, ord("q"), curses.KEY_ENTER, 10, 13):
        model.pending = None
        model.job = ""
        model.prompt = ""
        model.mode = model.prev_mode
        model.notice = "cancelled"


# --- self-test ---------------------------------------------------------


def _test_rule_entry() -> Model:
    """The rule buffer validates text, asks before arming, and has a capped, announced length."""
    import argparse

    screen = Model(10)
    screen.mode = "gm"
    screen.prev_mode = "list"
    screen.gm_buf = 's2c:gmFlag=1; name="ab"'
    handle_gm(10, screen, argparse.Namespace())
    if screen.mode != "confirm" or screen.job != "arm" or screen.pending_rule != screen.gm_buf.strip():
        raise SystemExit("_test_rule_entry: rule prompt failed")
    screen.mode = "gm"
    screen.gm_buf = "name=zz"
    handle_gm(10, screen, argparse.Namespace())
    if screen.mode != "gm" or "s2c:" not in screen.notice:
        raise SystemExit("_test_rule_entry: a rule without a direction prefix was armed")
    screen.gm_buf = "s2c:name=zz"
    handle_gm(10, screen, argparse.Namespace())
    if screen.mode != "gm" or "not an int" not in screen.notice:
        raise SystemExit("_test_rule_entry: bad rule was armed")
    screen.gm_buf = "a" * RULE_LIMIT
    handle_gm(ord("b"), screen, argparse.Namespace())
    if len(screen.gm_buf) != RULE_LIMIT:
        raise SystemExit("_test_rule_entry: rule buffer grew past the limit")
    if "limit reached" not in screen.notice:
        raise SystemExit("_test_rule_entry: hitting the rule limit stayed silent")
    return screen
