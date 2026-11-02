"""The curses capture screen: sfs.py with no subcommand.

Captures SmartFox frames off a tunnel interface, keeps each one whole in the
SFSLOG1 log, and can resend or edit a chosen frame through a rewrite splice.
The splice can run two ways (see sfslib.session for why): embedded as a
background thread in this same process (key `s`, no socket needed), or as a
separate `sfs.py session` process reached over its unix socket. Both are
accepted by r/e/g; only one embedded splice can run per TUI instance.

Split from the original monolithic tui.py into one file per concern:

- model.py          Model (screen state), SpliceState, and
                     start/stop_embedded_splice.
- packet_actions.py  turning a captured frame into bytes on the wire:
                     encode_document, document_for, json_text_for, deliver,
                     the confirm-text builders, splice_ready, push_rule.
- render.py          everything that paints the screen: draw/draw_list/
                     draw_detail/draw_edit, status_line, hex_rows, colors.
- edit_buffer.py     the inline JSON editor's line-buffer primitives
                     (insert/backspace/delete/UTF-8 folding) and open_edit.
- handlers.py        list/detail/reply/filter key handling, transient-mode
                     bookkeeping (push/pop_transient_mode) and gm_flags_text.
- handlers_edit.py   the gm rule / raw resend / inline-edit confirmation
                     flow (begin_gm, begin_edit, confirm_yes, ...): kept
                     apart from handlers.py because together they were too
                     big for one file.
- loop.py            the curses event loop (ui_loop), the background
                     capture thread (capture_loop) and run_tui's argparse.
- dump.py            `sfs.py dump`: run_dump and _summary_line.

r/e/g work with either an embedded splice (s) or a separate `sfs.py session`
(or another sfs.py whose own splice is embedded) reachable on its socket.
"""

from __future__ import annotations

from .. import codec, framing, log, presets, protocol, security, sendcli
from .. import session as session_mod
from .dump import run_dump
from .edit_buffer import (
    EDIT_LIMIT,
    edit_backspace,
    edit_delete,
    edit_insert,
    edit_mark,
    edit_take_byte,
    open_edit,
)
from .handlers import (
    TRANSIENT_MODES,
    gm_flags_text,
    handle_detail,
    handle_filter,
    handle_list,
    handle_reply,
    move_selection,
    open_detail,
    pop_transient_mode,
    push_transient_mode,
    selected,
)
from .handlers_edit import (
    RULE_LIMIT,
    ask_send,
    begin_disarm,
    begin_edit,
    begin_gm,
    begin_raw_send,
    begin_splice_toggle,
    confirm_yes,
    finish_edit,
    handle_confirm,
    handle_edit,
    handle_gm,
)
from .loop import SAVE_FAILURE_LIMIT, capture_loop, default_save, run_tui, ui_loop
from .model import Model, SpliceState, remember, snapshot, start_embedded_splice, stop_embedded_splice, visible_rows
from .packet_actions import (
    JSON_PANE_MAX,
    PHONE_LIMIT,
    deliver,
    detail_object,
    document_for,
    edit_prompt,
    encode_document,
    json_text_for,
    push_rule,
    raw_prompt,
    splice_ready,
    target_name,
    too_big_for_phone,
)
from .render import (
    clip_add,
    cursor_screen_test,
    draw,
    draw_detail,
    draw_edit,
    draw_list,
    draw_lines,
    draw_pieces,
    ensure_json,
    hex_rows,
    paint_cursor,
    row_attr,
    setup_colors,
    splice_attr,
    status_line,
    wrap_lines,
)

MAX_RECORD = log.MAX_RECORD

HELP = """\
sfs.py              capture screen. Saves every frame whole.
sfs.py session      headless splice for scripting (exposes the unix socket).
sfs.py session --cleanup   remove leftover iptables rules after a crash.
sfs.py dump FILE    index. --get N --out FILE extracts that frame.
sfs.py view ...     the older text viewer
sfs.py send ...     the older one-line sender

j/k move, enter see every byte, r resend those bytes,
e edit the JSON on screen (ctrl+x sends, esc cancels),
g rule, G clear the rule, s start/stop the embedded splice (no other
terminal needed for r/e/g), f follow, p pings, / filter, q quit.
r, e, g and s all ask for confirmation.
g rewrites fields, same width only. A rule text must start with "s2c:" or
"c2s:" to pick a direction; the two directions are armed independently
(arming one does not clear the other). The regex matches the whole field
name. Text and s/// only when they occupy the same number of bytes. A
"cmd=name" clause (exact match, no regex) limits the rest of that rule's
text to frames whose decoded CallExtension command equals name.
"@preset" expands to a rule saved in tools/sfs-rules.json (see sfslib.presets).
Example: s2c:gmFlag=1   c2s:coin=999999;cmd=lw.save.pve.feature   @flag1
A frame the active rule actually rewrote shows a magenta * in the list and
"REWRITTEN(s2c|c2s)" in its detail view (embedded splice only).
r/e/g work with either an embedded splice (s) or a separate `sfs.py session`
(or another sfs.py whose own splice is embedded) reachable on its socket.
"""

__all__ = [
    "EDIT_LIMIT",
    "HELP",
    "JSON_PANE_MAX",
    "MAX_RECORD",
    "Model",
    "PHONE_LIMIT",
    "RULE_LIMIT",
    "SAVE_FAILURE_LIMIT",
    "SpliceState",
    "TRANSIENT_MODES",
    "ask_send",
    "begin_disarm",
    "begin_edit",
    "begin_gm",
    "begin_raw_send",
    "begin_splice_toggle",
    "capture_loop",
    "clip_add",
    "confirm_yes",
    "cursor_screen_test",
    "default_save",
    "deliver",
    "detail_object",
    "document_for",
    "draw",
    "draw_detail",
    "draw_edit",
    "draw_list",
    "draw_lines",
    "draw_pieces",
    "edit_backspace",
    "edit_delete",
    "edit_insert",
    "edit_mark",
    "edit_prompt",
    "edit_take_byte",
    "encode_document",
    "ensure_json",
    "finish_edit",
    "gm_flags_text",
    "handle_confirm",
    "handle_detail",
    "handle_edit",
    "handle_filter",
    "handle_gm",
    "handle_list",
    "handle_reply",
    "hex_rows",
    "json_text_for",
    "move_selection",
    "open_detail",
    "open_edit",
    "paint_cursor",
    "pop_transient_mode",
    "push_rule",
    "push_transient_mode",
    "raw_prompt",
    "remember",
    "row_attr",
    "run_dump",
    "run_tui",
    "selected",
    "self_test",
    "setup_colors",
    "snapshot",
    "splice_attr",
    "splice_ready",
    "start_embedded_splice",
    "status_line",
    "stop_embedded_splice",
    "target_name",
    "too_big_for_phone",
    "ui_loop",
    "visible_rows",
    "wrap_lines",
]


def self_test() -> None:
    """Check that a stored frame is the original bytes, not the summary.

    Split into small _test_* steps so a failure names the part that broke
    instead of leaving the operator to bisect one long function. The steps
    run in the same order as the original monolithic tui.py, threading a
    few values (screen, short, doc, long_text, ...) between files that each
    own one slice of the same end-to-end scenario.
    """
    from . import model
    from .edit_buffer import _test_edit_buffer
    from .handlers import _test_gm_note
    from .handlers_edit import _test_rule_entry
    from .packet_actions import _test_binary_log, _test_wire_roundtrip
    from .render import _test_edit_screen

    codec.self_test()
    framing.self_test()
    security.self_test()
    protocol.self_test()
    presets.self_test()
    sendcli.self_test()
    session_mod.self_test()
    log.self_test()
    _test_gm_note()
    screen = _test_rule_entry()
    _test_edit_buffer()
    packet, short, full, doc, blob, long_text = _test_wire_roundtrip()
    _test_edit_screen(screen, short, doc, long_text)
    _test_binary_log(packet, full, long_text, blob)
    model._test_splice_toggle_ui()
    model._test_rewrite_marking()
    print("self-test ok")
