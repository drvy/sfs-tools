"""Screen state: Model (packets + UI cursor fields) and the embedded splice thread."""

from __future__ import annotations

import threading
import time
from typing import Any

RECENT_REWRITES_MAX = 50
REWRITE_MAX_AGE = 2.0


class SpliceState:
    """The TUI's own embedded splice thread, if one is running.

    Kept separate from Model so the thread/session objects are not copied by
    snapshot(); draw() only reads the small status fields below.
    """

    def __init__(self) -> None:
        from .. import session as session_mod

        self.session: session_mod.Session | None = None
        self.resources: session_mod.NetworkResources | None = None
        self.thread: threading.Thread | None = None
        self.stop: threading.Event | None = None
        self.error = ""
        self.starting = False
        # (edited bytes, "s2c"/"c2s", when): fed by session.on_rewrite from
        # the splice thread, consumed by the capture thread's on_record via
        # match_rewrite. Its own lock: neither thread's lock otherwise covers
        # both of them.
        self.rewrites_lock = threading.Lock()
        self.recent_rewrites: list[tuple[bytes, str, float]] = []

    @property
    def active(self) -> bool:
        return self.session is not None and self.thread is not None and self.thread.is_alive()

    def status(self) -> str:
        if self.active:
            return "on"
        if self.error:
            return "error"
        return "off"

    def record_rewrite(self, edited: bytes, direction: str) -> None:
        """session.on_rewrite callback: remember one recently patched payload."""
        with self.rewrites_lock:
            self.recent_rewrites.append((bytes(edited), direction, time.time()))
            if len(self.recent_rewrites) > RECENT_REWRITES_MAX:
                del self.recent_rewrites[: len(self.recent_rewrites) - RECENT_REWRITES_MAX]


def match_rewrite(splice: SpliceState, wire: bytes) -> str | None:
    """Pop a recent embedded rewrite whose edited bytes equal wire exactly, if not stale."""
    now = time.time()
    with splice.rewrites_lock:
        for index, (edited, direction, when) in enumerate(splice.recent_rewrites):
            if now - when > REWRITE_MAX_AGE:
                continue
            if edited == wire:
                del splice.recent_rewrites[index]
                return direction
    return None


def start_embedded_splice(splice: SpliceState) -> str | None:
    """Set up NFQUEUE/iptables and start the splice thread. Returns an error, or None."""
    from .. import session as session_mod

    if splice.active:
        return None
    resources = session_mod.NetworkResources()
    try:
        resources.setup()
    except (PermissionError, RuntimeError, OSError) as exc:
        splice.error = str(exc)
        return str(exc)
    sess = session_mod.Session()
    sess.netlink = resources.netlink
    sess.on_rewrite = splice.record_rewrite
    stop = threading.Event()
    thread = threading.Thread(target=sess.run_embedded, args=(stop,), name="sfs-splice", daemon=True)
    thread.start()
    splice.session = sess
    splice.resources = resources
    splice.thread = thread
    splice.stop = stop
    splice.error = ""
    return None


def stop_embedded_splice(splice: SpliceState) -> None:
    """Stop the splice thread and tear down its network resources."""
    if splice.stop is not None:
        splice.stop.set()
    if splice.thread is not None:
        splice.thread.join(timeout=2)
    if splice.resources is not None:
        splice.resources.teardown()
    splice.session = None
    splice.resources = None
    splice.thread = None
    splice.stop = None


class Model:
    """Packets the screen can still reach, plus the counters for the log."""

    def __init__(self, cap: int) -> None:
        self.lock = threading.Lock()
        self.packets: list[dict[str, Any]] = []
        self.cap = cap
        self.saved = 0
        self.dropped = 0
        self.error = ""
        self.capture_dead = False
        self.save_failures = 0
        self.save_disabled_notice = ""
        self.parse_errors = 0
        self.version = 0
        self.follow = True
        self.show_pings = False
        self.filter = ""
        self.sel = 0
        self.top = 0
        self.mode = "list"
        self.pin: dict[str, Any] | None = None
        self.scroll = 0
        self.view_kind = "hex"
        self.json_for: dict[str, Any] | None = None
        self.json_text = ""
        self.json_lines: list[str] | None = None
        self.json_width = 0
        self.prompt = ""
        self.pending: bytes | None = None
        self.prev_mode = "list"
        self.notice = ""
        self.reply_lines: list[str] = []
        self.save = True
        self.job = ""
        self.gm_value: str | None = None
        self.gm_buf = ""
        self.pending_rule: str | None = None
        self.edit_lines: list[str] = []
        self.edit_row = 0
        self.edit_col = 0
        self.edit_top = 0
        self.edit_left = 0
        self.edit_original = ""
        self.edit_utf = b""
        self.splice = SpliceState()


def snapshot(model: Model) -> tuple[list[dict[str, Any]], int, int, str]:
    """Copy the list the screen is allowed to draw."""
    with model.lock:
        return list(model.packets), model.saved, model.dropped, model.error


def visible_rows(model: Model, packets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Apply the ping switch and the text filter. The log is not filtered."""
    rows = []
    for item in packets:
        if item.get("action") == "PingPong" and not model.show_pings:
            continue
        if model.filter and model.filter not in item.get("_line", ""):
            continue
        rows.append(item)
    return rows


def remember(model: Model, record: dict[str, Any]) -> None:
    """Keep a frame on the screen, dropping the oldest from memory only."""
    with model.lock:
        model.packets.append(record)
        if model.cap > 0 and len(model.packets) > model.cap:
            overflow = len(model.packets) - model.cap
            del model.packets[:overflow]
            model.dropped += overflow
        model.version += 1


# --- self-test ---------------------------------------------------------


def _test_splice_toggle_ui() -> None:
    """The splice status reaches the status line, and a failed start surfaces its error."""
    import argparse

    from .handlers_edit import begin_splice_toggle
    from .render import status_line

    screen = Model(10)
    if screen.splice.status() != "off":
        raise SystemExit("_test_splice_toggle_ui: initial status was not off")
    screen.splice.error = "boom"
    if screen.splice.status() != "error":
        raise SystemExit("_test_splice_toggle_ui: error status not reported")
    begin_splice_toggle(screen)
    if screen.mode != "confirm" or screen.job != "splice-start":
        raise SystemExit("_test_splice_toggle_ui: start did not ask for confirmation")
    pieces = status_line(screen, 0, 0, argparse.Namespace(host=None, port=0))
    joined = "".join(text for text, _attr in pieces)
    if "splice:error" not in joined:
        raise SystemExit(f"_test_splice_toggle_ui: status line missing splice state: {joined}")


def _test_rewrite_marking() -> None:
    """match_rewrite finds a fresh recorded edit by exact bytes, once, and ignores a stale one."""
    splice = SpliceState()
    splice.record_rewrite(b"edited-bytes", "c2s")
    if match_rewrite(splice, b"not-it") is not None:
        raise SystemExit("_test_rewrite_marking: matched the wrong bytes")
    found = match_rewrite(splice, b"edited-bytes")
    if found != "c2s":
        raise SystemExit(f"_test_rewrite_marking: did not match: {found!r}")
    if match_rewrite(splice, b"edited-bytes") is not None:
        raise SystemExit("_test_rewrite_marking: matched the same bytes twice")
    with splice.rewrites_lock:
        splice.recent_rewrites.append((b"stale", "s2c", time.time() - 10))
    if match_rewrite(splice, b"stale") is not None:
        raise SystemExit("_test_rewrite_marking: matched a stale rewrite")


def self_test() -> None:
    """Run model.py's own sub-test."""
    _test_splice_toggle_ui()
    _test_rewrite_marking()
