"""Drawing: the status line, the packet list, the detail pane and the inline editor."""

from __future__ import annotations

import argparse
import curses
import locale
import os
from typing import Any

from .edit_buffer import edit_mark
from .model import Model
from .packet_actions import json_text_for


def clip_add(win: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    """Draw one line without writing the bottom-right cell."""
    height, width = win.getmaxyx()
    if y < 0 or y >= height or x >= width:
        return
    room = width - x - 1
    if room <= 0:
        return
    try:
        win.addnstr(y, x, text, room, attr)
    except curses.error:
        return


def wrap_lines(lines: list[str], width: int) -> list[str]:
    """Fold long lines so a blob can be scrolled instead of clipped."""
    if width < 8:
        return lines
    folded: list[str] = []
    for line in lines:
        while len(line) > width:
            folded.append(line[:width])
            line = line[width:]
        folded.append(line)
    return folded


def hex_rows(wire: bytes, start_row: int, count: int) -> list[tuple[str, str]]:
    """Format one page of the whole frame as (offset, hex+ascii) pairs."""
    lines = []
    start = max(0, start_row) * 16
    for _ in range(count):
        chunk = wire[start : start + 16]
        if not chunk:
            break
        hexpart = " ".join(f"{byte:02x}" for byte in chunk)
        text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append((f"{start:08x}", f"  {hexpart:<48}{text}"))
        start += 16
    return lines


def setup_colors() -> bool:
    """Direction colors, the edit cursor, a critical-banner red, and a splice-active green."""
    if not curses.has_colors():
        return False
    try:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_GREEN, -1)
        curses.init_pair(2, curses.COLOR_CYAN, -1)
        curses.init_pair(3, curses.COLOR_BLACK, curses.COLOR_YELLOW)
        curses.init_pair(4, curses.COLOR_WHITE, curses.COLOR_RED)
        curses.init_pair(5, curses.COLOR_GREEN, -1)
        curses.init_pair(6, curses.COLOR_MAGENTA, -1)
    except curses.error:
        return False
    return True


def row_attr(row: dict[str, Any], selected: bool, colors: bool) -> int:
    """Color by direction and reverse the selected row."""
    attr = 0
    if colors:
        attr = curses.color_pair(1 if row.get("_dir") == "c2s" else 2)
    if selected:
        attr |= curses.A_REVERSE
    return attr


def splice_attr(active: bool, colors: bool) -> int:
    """Green when the splice is active, dim otherwise."""
    if active:
        return curses.color_pair(5) | curses.A_BOLD if colors else curses.A_BOLD
    return curses.A_DIM


def ensure_json(model: Model, pin: dict[str, Any], width: int) -> None:
    """Decode the pinned frame once, then fold it to the current width."""
    if model.json_for is pin and model.json_width == width and model.json_lines is not None:
        return
    if model.json_for is not pin:
        model.json_text = json_text_for(pin)
        model.json_for = pin
    model.json_lines = wrap_lines(model.json_text.splitlines() or [""], max(8, width - 1))
    model.json_width = width


def status_line(model: Model, saved: int, dropped: int, args: argparse.Namespace, colors: bool = False) -> list[tuple[str, int]]:
    """Segmented status, each piece its own (text, attr) run instead of one concatenated string."""
    follow = "following" if model.follow else "paused"
    file_text = "off" if not model.save else str(saved)
    pieces: list[tuple[str, int]] = [(f"cap:{follow}", 0), (f" file:{file_text}", 0)]
    if dropped:
        pieces.append((f" ui-dropped:{dropped}", curses.A_BOLD))
    if model.parse_errors:
        pieces.append((f" parse-err:{model.parse_errors}", curses.A_BOLD))
    if args.host:
        pieces.append((f" | target:{args.host}:{args.port}", 0))
    else:
        pieces.append((" | splice:", 0))
        pieces.append((model.splice.status(), splice_attr(model.splice.active, colors)))
    if model.filter:
        pieces.append((f" | filter:/{model.filter}", 0))
    if model.gm_value:
        pieces.append((f" | rule:{model.gm_value}", curses.A_BOLD))
    return pieces


def draw_pieces(stdscr: Any, y: int, pieces: list[tuple[str, int]]) -> None:
    """Draw a status line built of independently attributed runs."""
    height, width = stdscr.getmaxyx()
    if y < 0 or y >= height:
        return
    x = 0
    for text, attr in pieces:
        if x >= width - 1:
            break
        room = width - 1 - x
        try:
            stdscr.addnstr(y, x, text, room, attr)
        except curses.error:
            pass
        x += len(text)


def draw(
    stdscr: Any,
    model: Model,
    args: argparse.Namespace,
    rows: list[dict[str, Any]],
    saved: int,
    dropped: int,
    error: str,
    colors: bool,
    filtering: bool,
    filter_buf: str,
) -> None:
    """Paint the list or the open frame."""
    stdscr.erase()
    height, width = stdscr.getmaxyx()
    if height < 8 or width < 40:
        clip_add(stdscr, 0, 0, "terminal too small")
        stdscr.refresh()
        return
    clip_add(stdscr, 0, 0, f"sfs {args.iface}  ui={len(rows)}", curses.A_BOLD)
    draw_pieces(stdscr, 1, status_line(model, saved, dropped, args, colors))
    row = 2
    critical = model.capture_dead or model.save_disabled_notice
    if model.capture_dead:
        text = f"CAPTURE THREAD DIED: {error or 'unknown error'}. Restart sfs.py to capture again."
        clip_add(stdscr, row, 0, text.ljust(width - 1), curses.color_pair(4) | curses.A_BOLD if colors else curses.A_REVERSE)
        row += 1
    if model.save_disabled_notice:
        clip_add(
            stdscr, row, 0, model.save_disabled_notice.ljust(width - 1),
            curses.color_pair(4) | curses.A_BOLD if colors else curses.A_REVERSE,
        )
        row += 1
    showing_error = bool(error) and not model.capture_dead
    info = error if showing_error else model.notice
    if info and not critical:
        clip_add(stdscr, row, 0, info, curses.A_BOLD if showing_error else 0)
        row += 1
    confirm = model.mode == "confirm"
    footer = 3 if model.mode in ("confirm", "gm") else 2
    body_top = row
    body_height = height - body_top - footer
    if body_height < 1:
        stdscr.refresh()
        return
    view_mode = model.prev_mode if model.mode in ("confirm", "gm") else model.mode
    cursor_at: tuple[int, int] | None = None
    if view_mode == "edit":
        cursor_at = draw_edit(stdscr, model, body_top, body_height, width, colors)
    elif view_mode == "reply":
        draw_lines(stdscr, model.reply_lines, model.scroll, body_top, body_height)
    elif view_mode == "detail":
        draw_detail(stdscr, model, body_top, body_height, width, colors)
    else:
        draw_list(stdscr, model, rows, body_top, body_height, colors, args.iface)
    if model.mode == "edit":
        total = len(model.edit_lines) or 1
        held = model.edit_lines[model.edit_row] if model.edit_lines else ""
        _before, held_cell, _rest = edit_mark(held, model.edit_col)
        held_text = "space" if held_cell == " " else held_cell
        clip_add(
            stdscr,
            height - 2,
            0,
            f"line {model.edit_row + 1}/{total}  col {model.edit_col + 1}  [{held_text}]",
        )
        clip_add(stdscr, height - 1, 0, "ctrl+x sends   esc cancels", curses.A_BOLD)
    elif model.mode == "gm":
        clip_add(
            stdscr,
            height - 3,
            0,
            "s2c:/c2s: prefix required; regex=field name; cmd=name scopes; @preset; s/// same bytes",
        )
        clip_add(stdscr, height - 2, 0, f"rule = {model.gm_buf}", curses.A_BOLD)
        clip_add(stdscr, height - 1, 0, "enter arms   off clears   esc cancels", curses.A_BOLD)
    elif confirm:
        prompt_lines = wrap_lines([model.prompt], width - 1)[:2]
        for offset, line in enumerate(prompt_lines):
            clip_add(stdscr, height - 3 + offset, 0, line, curses.A_BOLD)
        clip_add(stdscr, height - 1, 0, "y sends   n cancels", curses.A_BOLD)
    else:
        if filtering:
            help_line = f"filter: {filter_buf}   enter accepts, esc cancels"
        elif model.mode == "detail":
            help_line = "tab hex/json  j/k scroll  r bytes  e edit  g rule  q back"
        elif model.mode == "reply":
            help_line = "j/k scroll  q back"
        else:
            help_line = "j/k move  enter bytes  r resend  e edit  g rule  G clear  s splice  f follow  p pings  / filter  q quit"
        clip_add(stdscr, height - 2, 0, help_line)
        clip_add(stdscr, height - 1, 0, "the list is a summary; the file stores every frame whole. * = rewritten by an active rule")
    if cursor_at is not None:
        try:
            stdscr.move(cursor_at[0], cursor_at[1])
        except curses.error:
            pass
    stdscr.refresh()


def draw_list(
    stdscr: Any,
    model: Model,
    rows: list[dict[str, Any]],
    top: int,
    height: int,
    colors: bool,
    iface: str,
) -> None:
    """Draw the summary list, with a direction glyph in its own bold column."""
    if not rows:
        if model.filter:
            message = f"nothing matches /{model.filter}"
        else:
            message = f"waiting for frames on {iface} (ports 9000 and 9001)"
        clip_add(stdscr, top, 0, message)
        return
    if model.sel < model.top:
        model.top = model.sel
    elif model.sel >= model.top + height:
        model.top = model.sel - height + 1
    model.top = max(0, model.top)
    for offset in range(height):
        index = model.top + offset
        if index >= len(rows):
            break
        row = rows[index]
        file_index = row.get("_file_index")
        prefix = f"{file_index:5} " if isinstance(file_index, int) else "      "
        selected = index == model.sel
        attr = row_attr(row, selected, colors)
        glyph = "> " if row.get("_dir") == "c2s" else "< "
        glyph_attr = attr | curses.A_BOLD
        clip_add(stdscr, top + offset, 0, glyph, glyph_attr)
        rewritten = row.get("_rewritten")
        mark_attr = (curses.color_pair(6) if colors else 0) | curses.A_BOLD
        clip_add(stdscr, top + offset, 2, "*" if rewritten else " ", mark_attr if rewritten else attr)
        clip_add(stdscr, top + offset, 3, prefix + row.get("_line", "?"), attr)


def draw_detail(stdscr: Any, model: Model, top: int, height: int, width: int, colors: bool) -> None:
    """Draw the pinned frame, either as hex of every byte or as JSON."""
    from .handlers import gm_flags_text

    pin = model.pin
    if pin is None:
        clip_add(stdscr, top, 0, "no frame")
        return
    wire = pin.get("_wire") or b""
    if not isinstance(wire, (bytes, bytearray)):
        wire = b""
    file_index = pin.get("_file_index")
    index_text = f"#{file_index}" if isinstance(file_index, int) else "no index"
    meta = f"{index_text}  {len(wire)} bytes  {pin.get('_flow', '')}"
    rewritten = pin.get("_rewritten")
    if rewritten:
        meta += f"  REWRITTEN({rewritten})"
    clip_add(stdscr, top, 0, pin.get("_line", "?"), curses.A_BOLD)
    clip_add(
        stdscr,
        top + 1,
        0,
        meta,
        ((curses.color_pair(6) if colors else 0) | curses.A_BOLD) if rewritten else curses.A_DIM,
    )
    note = gm_flags_text(pin)
    body = top + 2
    if note:
        clip_add(stdscr, body, 0, note, curses.A_DIM)
        body += 1
    room = height - (body - top)
    if room < 1:
        return
    if model.view_kind == "json":
        ensure_json(model, pin, width)
        lines = model.json_lines or [""]
        limit = max(0, len(lines) - 1)
        model.scroll = max(0, min(model.scroll, limit))
        draw_lines(stdscr, lines, model.scroll, body, room)
        return
    total = (len(wire) + 15) // 16
    model.scroll = max(0, min(model.scroll, max(0, total - 1)))
    for offset, (addr, rest) in enumerate(hex_rows(bytes(wire), model.scroll, room)):
        clip_add(stdscr, body + offset, 0, addr, curses.A_DIM)
        clip_add(stdscr, body + offset, len(addr), rest)


def cursor_screen_test() -> None:
    """Fail if the edit screen does not paint a hash at the cursor."""
    import pty
    import select

    read_fd, write_fd = os.pipe()
    pid, tty_fd = pty.fork()
    if pid == 0:
        os.close(read_fd)
        os.environ["TERM"] = "xterm-256color"
        try:
            locale.setlocale(locale.LC_ALL, "C.UTF-8")
        except locale.Error:
            pass

        def main(stdscr: Any) -> None:
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(3, curses.COLOR_BLACK, curses.COLOR_YELLOW)
            model = Model(1)
            model.edit_lines = ['{"a":1}']
            model.edit_col = 1
            row, col = draw_edit(stdscr, model, 0, 5, 40, True)
            stdscr.refresh()
            os.write(write_fd, bytes([stdscr.inch(row, col) & 0xFF]))

        try:
            curses.wrapper(main)
        except Exception:
            os.write(write_fd, b"?")
        os._exit(0)
    os.close(write_fd)
    found = b""
    while len(found) < 1:
        ready, _w, _e = select.select([read_fd, tty_fd], [], [], 2)
        if not ready:
            break
        if tty_fd in ready:
            try:
                os.read(tty_fd, 4096)
            except OSError:
                pass
        if read_fd in ready:
            chunk = os.read(read_fd, 16)
            if not chunk:
                break
            found += chunk
    os.close(read_fd)
    os.close(tty_fd)
    os.waitpid(pid, 0)
    if found[:1] != b"#":
        raise SystemExit(f"edit cursor was not painted: {found!r}")


def paint_cursor(win: Any, y: int, x: int, colors: bool) -> None:
    """Draw '#' where the edit cursor is. A reversed letter was not visible."""
    attr = curses.A_REVERSE | curses.A_BOLD
    if colors:
        try:
            attr = curses.color_pair(3) | curses.A_BOLD
        except curses.error:
            pass
    try:
        win.addstr(y, x, "#", attr)
    except curses.error:
        return


def draw_edit(stdscr: Any, model: Model, top: int, height: int, width: int, colors: bool) -> tuple[int, int]:
    """Draw the visible JSON lines. The cursor is a block in place of that character."""
    if not model.edit_lines:
        model.edit_lines = [""]
    last = len(model.edit_lines) - 1
    model.edit_row = max(0, min(model.edit_row, last))
    line = model.edit_lines[model.edit_row]
    model.edit_col = max(0, min(model.edit_col, len(line)))
    if model.edit_row < model.edit_top:
        model.edit_top = model.edit_row
    elif model.edit_row >= model.edit_top + height:
        model.edit_top = model.edit_row - height + 1
    room = max(1, width - 1)
    if model.edit_col < model.edit_left:
        model.edit_left = model.edit_col
    elif model.edit_col >= model.edit_left + room:
        model.edit_left = model.edit_col - room + 1
    screen_row = top
    screen_col = 0
    for offset in range(height):
        index = model.edit_top + offset
        if index >= len(model.edit_lines):
            break
        shown = model.edit_lines[index][model.edit_left :]
        if index != model.edit_row:
            clip_add(stdscr, top + offset, 0, shown)
            continue
        before, _cell, rest = edit_mark(shown, model.edit_col - model.edit_left)
        clip_add(stdscr, top + offset, 0, before)
        screen_col = min(len(before), max(0, width - 2))
        screen_row = top + offset
        paint_cursor(stdscr, screen_row, screen_col, colors)
        clip_add(stdscr, top + offset, screen_col + 1, rest)
    return screen_row, screen_col


def draw_lines(stdscr: Any, lines: list[str], scroll: int, top: int, height: int) -> None:
    """Draw a scrolled block of already wrapped lines."""
    for offset in range(height):
        index = scroll + offset
        if index >= len(lines):
            break
        clip_add(stdscr, top + offset, 0, lines[index])


# --- self-test ---------------------------------------------------------


def _test_edit_screen(screen: Model, short: dict[str, Any], doc: dict[str, Any], long_text: str) -> None:
    """Opening, validating, cancelling and confirming an inline edit."""
    import argparse
    import json as _json

    from .edit_buffer import EDIT_LIMIT, open_edit
    from .handlers_edit import begin_edit, finish_edit, handle_edit

    huge = open_edit(screen, "x" * (EDIT_LIMIT + 1), "list")
    if screen.mode == "edit" or not huge or "r resends" not in huge:
        raise SystemExit("_test_edit_screen: huge edit opened")
    edit_args = argparse.Namespace(host="127.0.0.1", port=1, sid=29)
    begin_edit(screen, edit_args, short)
    if screen.mode != "edit" or "get.user.info.multi" not in "\n".join(screen.edit_lines):
        raise SystemExit("_test_edit_screen: inline edit did not open")
    screen.edit_lines = ["{"]
    screen.edit_original = "{}"
    finish_edit(screen, edit_args)
    if screen.mode != "edit" or "not sent" not in screen.notice:
        raise SystemExit("_test_edit_screen: bad json left the editor")
    screen.edit_lines = ["{", "}"]
    screen.edit_original = "{\n}"
    screen.prev_mode = "list"
    finish_edit(screen, edit_args)
    if screen.mode != "list" or "no changes" not in screen.notice:
        raise SystemExit("_test_edit_screen: unchanged edit asked to send")
    changed = dict(doc)
    changed["params"] = dict(doc["params"])
    changed["params"]["name"] = long_text[:-1] + "o"
    screen.mode = "edit"
    screen.prev_mode = "detail"
    screen.edit_original = _json.dumps(doc, ensure_ascii=False, indent=2)
    screen.edit_lines = _json.dumps(changed, ensure_ascii=False, indent=2).split("\n")
    finish_edit(screen, edit_args)
    if screen.mode != "confirm" or screen.prev_mode != "detail" or not screen.pending:
        raise SystemExit("_test_edit_screen: edit did not ask before sending")
    screen.edit_lines = ["hola"]
    screen.edit_row = 0
    screen.edit_col = 4
    screen.edit_utf = b""
    screen.mode = "edit"
    handle_edit(curses.KEY_BACKSPACE, screen, edit_args, 10)
    handle_edit(0xC3, screen, edit_args, 10)
    handle_edit(0xB1, screen, edit_args, 10)
    if screen.edit_lines != ["holñ"] or screen.mode != "edit":
        raise SystemExit(f"_test_edit_screen: key edit failed: {screen.edit_lines}")
    handle_edit(27, screen, edit_args, 10)
    if screen.mode != "detail" or screen.notice != "cancelled":
        raise SystemExit("_test_edit_screen: esc did not leave the editor")
