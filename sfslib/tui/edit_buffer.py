"""Line-buffer editing primitives for the inline JSON editor, plus opening it."""

from __future__ import annotations

from .model import Model

EDIT_LIMIT = 1_000_000


def edit_insert(lines: list[str], row: int, col: int, text: str) -> tuple[int, int]:
    """Insert text at the cursor. A newline splits the line."""
    if not lines:
        lines.append("")
    row = max(0, min(row, len(lines) - 1))
    line = lines[row]
    col = max(0, min(col, len(line)))
    parts = text.split("\n")
    if len(parts) == 1:
        lines[row] = line[:col] + text + line[col:]
        return row, col + len(text)
    head = line[:col] + parts[0]
    tail = parts[-1] + line[col:]
    lines[row : row + 1] = [head, *parts[1:-1], tail]
    return row + len(parts) - 1, len(parts[-1])


def edit_backspace(lines: list[str], row: int, col: int) -> tuple[int, int]:
    """Delete the character before the cursor, joining lines at column 0."""
    if not lines:
        lines.append("")
        return 0, 0
    row = max(0, min(row, len(lines) - 1))
    line = lines[row]
    col = max(0, min(col, len(line)))
    if col > 0:
        lines[row] = line[: col - 1] + line[col:]
        return row, col - 1
    if row == 0:
        return 0, 0
    prev = lines[row - 1]
    lines[row - 1] = prev + line
    del lines[row]
    return row - 1, len(prev)


def edit_delete(lines: list[str], row: int, col: int) -> tuple[int, int]:
    """Delete the character under the cursor, joining with the next line at the end."""
    if not lines:
        lines.append("")
        return 0, 0
    row = max(0, min(row, len(lines) - 1))
    line = lines[row]
    col = max(0, min(col, len(line)))
    if col < len(line):
        lines[row] = line[:col] + line[col + 1 :]
        return row, col
    if row + 1 >= len(lines):
        return row, col
    lines[row] = line + lines[row + 1]
    del lines[row + 1]
    return row, col


def edit_mark(shown: str, rel: int) -> tuple[str, str, str]:
    """Split a visible line into the text before the cursor, the cursor cell and the rest."""
    if rel < 0:
        rel = 0
    if rel > len(shown):
        rel = len(shown)
    cell = shown[rel] if rel < len(shown) else " "
    rest = shown[rel + 1 :] if rel < len(shown) else ""
    return shown[:rel], cell, rest


def edit_take_byte(pending: bytes, key: int) -> tuple[bytes, str | None]:
    """Fold one getch byte into a UTF-8 character. None means the sequence is short."""
    if key < 0 or key > 255:
        return b"", None
    if key < 128:
        return b"", chr(key)
    buf = pending + bytes([key])
    try:
        return b"", buf.decode("utf-8")
    except UnicodeDecodeError as exc:
        if "unexpected end" in exc.reason and len(buf) < 4:
            return buf, None
        return b"", None


def open_edit(model: Model, original: str, origin: str) -> str | None:
    """Load pretty JSON into the inline editor. Too-big text stays closed."""
    from .handlers import push_transient_mode

    if len(original) > EDIT_LIMIT:
        return (
            f"JSON of {len(original)} characters, too big to edit here. "
            "r resends the original bytes"
        )
    model.edit_lines = original.split("\n") or [""]
    model.edit_original = original
    model.edit_row = 0
    model.edit_col = 0
    model.edit_top = 0
    model.edit_left = 0
    model.edit_utf = b""
    push_transient_mode(model, "edit", origin)
    return None


# --- self-test ---------------------------------------------------------


def _test_edit_buffer() -> None:
    """Insert/backspace/delete and UTF-8 byte folding in the inline editor buffer."""
    from .render import cursor_screen_test

    lines = ["ab", "cd"]
    if edit_insert(lines, 0, 1, "X\nY") != (1, 1) or lines != ["aX", "Yb", "cd"]:
        raise SystemExit(f"_test_edit_buffer: insert split failed: {lines}")
    if edit_backspace(lines, 1, 0) != (0, 2) or lines != ["aXYb", "cd"]:
        raise SystemExit(f"_test_edit_buffer: backspace join failed: {lines}")
    if edit_delete(lines, 0, 4) != (0, 4) or lines != ["aXYbcd"]:
        raise SystemExit(f"_test_edit_buffer: delete join failed: {lines}")
    pending, text = edit_take_byte(b"", 0xC3)
    if pending != b"\xc3" or text is not None:
        raise SystemExit("_test_edit_buffer: utf-8 lead was consumed")
    pending, text = edit_take_byte(pending, 0xB1)
    if pending or text != "ñ":
        raise SystemExit(f"_test_edit_buffer: utf-8 char failed: {text!r}")
    if edit_take_byte(b"\xc3", ord("Z")) != (b"", "Z"):
        raise SystemExit("_test_edit_buffer: broken utf-8 ate the next key")
    if edit_mark("hola", 4) != ("hola", " ", "") or edit_mark("hola", 1) != ("h", "o", "la"):
        raise SystemExit("_test_edit_buffer: edit cursor mark failed")
    cursor_screen_test()
