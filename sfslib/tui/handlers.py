"""List/detail/reply/filter key handling, transient-mode bookkeeping, and gmFlag summaries.

The gm/edit/raw-send confirmation flow (begin_gm, begin_edit, confirm_yes, ...)
is big enough on its own that it lives in handlers_edit.py instead; see that
file's docstring.
"""

from __future__ import annotations

import curses
from typing import Any

from .model import Model

TRANSIENT_MODES = ("confirm", "gm", "edit")


def push_transient_mode(model: Model, new_mode: str, current: str | None = None) -> None:
    """Enter a transient mode (confirm, gm, edit), remembering where to return.

    If we are already inside a transient mode, prev_mode already holds the
    real origin, so it is left alone instead of being overwritten with that
    transient mode's own name — otherwise cancelling a mode stacked on top
    of another (e.g. confirm opened from gm) would bounce back to the
    intermediate mode instead of the screen the operator started from.
    """
    if current is None:
        current = model.mode
    if current not in TRANSIENT_MODES:
        model.prev_mode = current
    model.mode = new_mode


def pop_transient_mode(model: Model, fallback: str = "list") -> str:
    """Leave a transient mode, returning to prev_mode (or fallback if that is itself transient)."""
    mode = model.prev_mode if model.prev_mode not in TRANSIENT_MODES else fallback
    model.mode = mode
    return mode


def open_detail(model: Model, row: dict[str, Any]) -> None:
    """Pin one frame and show its bytes."""
    model.pin = row
    model.mode = "detail"
    model.scroll = 0
    model.view_kind = "hex"
    model.follow = False
    model.json_for = None
    model.json_lines = None


def move_selection(model: Model, rows: list[dict[str, Any]], delta: int) -> None:
    """Move the highlight and stop sticking to the tail."""
    if not rows:
        return
    model.follow = False
    model.sel = max(0, min(len(rows) - 1, model.sel + delta))


def selected(model: Model, rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the highlighted frame, or the one open in the detail view."""
    if model.mode in ("detail", "reply") or model.prev_mode == "detail" and model.mode == "confirm":
        return model.pin
    if not rows:
        return None
    model.sel = max(0, min(model.sel, len(rows) - 1))
    return rows[model.sel]


def gm_flags_text(record: dict[str, Any]) -> str:
    """Summarize integer gmFlag fields. Other names, including payment ones, stay out."""
    values: list[int] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, item in node.items():
                if key == "gmFlag" and type(item) is int:
                    values.append(item)
                elif not str(key).startswith("_"):
                    walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(record.get("params"))
    if not values:
        return ""
    uniq: list[int] = []
    for item in values:
        if item not in uniq:
            uniq.append(item)
    shown = uniq[:4]
    text = ",".join(str(item) for item in shown)
    if len(values) == 1:
        return f"gmFlag={text}"
    # Clarify the counts only when they would otherwise be ambiguous: either
    # some values repeat, or the list above was truncated to 4 entries.
    if len(values) != len(uniq) or len(uniq) > len(shown):
        return f"gmFlag={text} ({len(uniq)} unique, {len(values)} occurrences)"
    return f"gmFlag={text}"


def handle_list(
    key: int,
    stdscr: Any,
    model: Model,
    args: Any,
    rows: list[dict[str, Any]],
) -> str | None:
    """Keys for the summary list. Return filter to start typing a filter."""
    from .handlers_edit import begin_disarm, begin_edit, begin_gm, begin_raw_send, begin_splice_toggle

    height = max(1, stdscr.getmaxyx()[0] - 6)
    if key in (ord("q"),):
        return "quit"
    if key in (curses.KEY_UP, ord("k")):
        move_selection(model, rows, -1)
    elif key in (curses.KEY_DOWN, ord("j")):
        move_selection(model, rows, 1)
    elif key == curses.KEY_PPAGE:
        move_selection(model, rows, -height)
    elif key == curses.KEY_NPAGE:
        move_selection(model, rows, height)
    elif key == curses.KEY_HOME:
        model.follow = False
        model.sel = 0
    elif key == curses.KEY_END:
        model.follow = False
        model.sel = max(0, len(rows) - 1)
    elif key in (10, 13, curses.KEY_ENTER):
        row = selected(model, rows)
        if row is not None:
            open_detail(model, row)
    elif key in (ord("r"), ord("R")):
        begin_raw_send(model, args, selected(model, rows))
    elif key in (ord("e"), ord("E")):
        begin_edit(model, args, selected(model, rows))
    elif key == ord("g"):
        begin_gm(model, args)
    elif key == ord("G"):
        begin_disarm(model, args)
    elif key == ord("s"):
        begin_splice_toggle(model)
    elif key in (ord("f"), ord("F")):
        model.follow = not model.follow
    elif key in (ord("p"), ord("P")):
        model.show_pings = not model.show_pings
    elif key == ord("/"):
        return "filter"
    return None


def handle_detail(
    key: int,
    stdscr: Any,
    model: Model,
    args: Any,
    rows: list[dict[str, Any]],
) -> None:
    """Keys for the open frame."""
    from .handlers_edit import begin_disarm, begin_edit, begin_gm, begin_raw_send, begin_splice_toggle

    page = max(1, stdscr.getmaxyx()[0] - 8)
    if key in (ord("q"), 27):
        model.mode = "list"
        if model.pin is not None:
            ids = [id(row) for row in rows]
            if id(model.pin) in ids:
                model.sel = ids.index(id(model.pin))
        model.follow = False
        return
    if key == ord("\t"):
        model.view_kind = "json" if model.view_kind == "hex" else "hex"
        model.scroll = 0
    elif key in (curses.KEY_UP, ord("k")):
        model.scroll = max(0, model.scroll - 1)
    elif key in (curses.KEY_DOWN, ord("j")):
        model.scroll += 1
    elif key == curses.KEY_PPAGE:
        model.scroll = max(0, model.scroll - page)
    elif key == curses.KEY_NPAGE:
        model.scroll += page
    elif key == curses.KEY_HOME:
        model.scroll = 0
    elif key in (ord("r"), ord("R")):
        begin_raw_send(model, args, model.pin)
    elif key in (ord("e"), ord("E")):
        begin_edit(model, args, model.pin)
    elif key == ord("g"):
        begin_gm(model, args)
    elif key == ord("G"):
        begin_disarm(model, args)
    elif key == ord("s"):
        begin_splice_toggle(model)


def handle_reply(key: int, model: Model, page: int) -> None:
    """Scroll the text that came back from a send."""
    if key in (ord("q"), 27):
        model.mode = model.prev_mode if model.prev_mode != "reply" else "list"
        return
    if key in (curses.KEY_UP, ord("k")):
        model.scroll = max(0, model.scroll - 1)
    elif key in (curses.KEY_DOWN, ord("j")):
        model.scroll += 1
    elif key == curses.KEY_PPAGE:
        model.scroll = max(0, model.scroll - page)
    elif key == curses.KEY_NPAGE:
        model.scroll += page


def handle_filter(key: int, model: Model, buf: str, previous: str) -> tuple[str, str, bool]:
    """Edit the filter. Esc restores the previous one."""
    if key in (10, 13, curses.KEY_ENTER):
        model.filter = buf
        return buf, previous, False
    if key == 27:
        model.filter = previous
        return previous, previous, False
    if key in (curses.KEY_BACKSPACE, 127, 8):
        buf = buf[:-1]
        model.filter = buf
        return buf, previous, True
    if 32 <= key < 127:
        buf += chr(key)
        model.filter = buf
    return buf, previous, True


# --- self-test ---------------------------------------------------------


def _test_gm_note() -> None:
    """gm_flags_text summarizes gmFlag and never leaks another field."""
    if gm_flags_text({"params": {"user": {"gmFlag": 0, "gmGold": 5}}}) != "gmFlag=0":
        raise SystemExit("_test_gm_note: gm note failed")
    if "gmGold" in gm_flags_text({"params": {"user": {"gmGold": 5}}}):
        raise SystemExit("_test_gm_note: gm note leaked a payment field")
    many = gm_flags_text({"params": {"a": {"gmFlag": 1}, "b": {"gmFlag": 1}, "c": {"gmFlag": 2}}})
    if "2 unique, 3 occurrences" not in many:
        raise SystemExit(f"_test_gm_note: occurrence count was not clarified: {many}")
