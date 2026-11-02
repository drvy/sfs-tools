"""GmWalker: rewrite SmartFox fields in a byte stream without changing the width.

Not a game frame by itself: the one piece of protocol.py that *does* modify
packets, used only by the splice session (sfslib.session).
"""

from __future__ import annotations

import re
import zlib
from typing import Any

from .. import codec
from .decode import MAX_PACKET, StreamDecoder
from .rewrite_rules import RewriteRules, _compile_rules


class GmWalker:
    """Rewrite SmartFox fields in a byte stream, usually without changing the width.

    feed() returns wire replacements for the chunk it was given: almost
    always same-width, except the one resize a connection is allowed (see
    resized/give_up and _stage_resize/_finish_resize below). An int argument
    means gmFlag equals that int. A compressed or LZ4 body is skipped. The
    caller holds the chunk while a value is split across it.
    rewrite_from_end is (bytes already in held chunks, full replacement);
    a resize is never attempted across that split (give_up instead).
    s/// runs only when the whole uncompressed body sits in this chunk, and
    stays same-width only (resize is not implemented for raw regex hits).
    """

    def __init__(self) -> None:
        self.dead = False
        self.saw_compressed = False
        self.saw_short = False
        self.rewrite_from_end: tuple[int, bytes] | None = None
        self.mode = "hunt"
        self._compiled: RewriteRules | None = None
        self._rules_key: Any = object()
        # Resize support (one field, one time, one frame; see _stage_resize
        # and the "last" branch of _byte): once a field changes the wire
        # width of its frame, resized stays True for the rest of this
        # connection's life, and the caller (session/core.py) is expected to
        # stop rewriting after that frame. give_up is set instead when a
        # resize was *attempted* but cannot be done safely (the value or the
        # frame header was split across feed() calls): the caller should
        # abandon rewriting this connection, same as on walker.dead.
        self.resized = False
        self.give_up: str | None = None
        self._feed_call_id = 0
        self._reset_frame()

    def _reset_frame(self) -> None:
        """Drop one frame's parse state. Alignment across frames stays."""
        self.header = 0
        self.sid_left = 0
        self.size_need = 0
        self.size_buf = bytearray()
        self.body_left = 0
        self.body_i = 0
        self.compressed = False
        self.encrypted = False
        self.key = b"\x00\x00\x00\x00"
        self.skip = 0
        self._skip_then: Any = None
        self.stack: list[dict[str, Any]] = []
        self.phase = "type"
        self._next_rule: tuple[str, Any] | None = None
        self._pending_str: bytes | None = None
        self._span_repl: bytes | None = None
        self._in_int = False
        self._int_kind = 0
        self._int_need = 0
        self._int_plain = bytearray()
        self._int_start: int | None = None
        self._int_xor = 0
        self._cross = False
        self._mark_body = False
        self._body_at: int | None = None
        self._body_plain = bytearray()
        self._cmd_candidate: str | None = None
        self._awaiting_cmd = False
        self._cmd_capture_left = 0
        self._cmd_bytes = bytearray()
        # Resize bookkeeping for this one frame.
        self.size_field: tuple[int, int] | None = None
        self._size_field_start: int | None = None
        self._size_field_start_call: int = -1
        self._staged_resize: tuple[int, int, bytes] | None = None
        self._finish_kind = "int"
        self._new_kind = 0
        self._str_len_start: int | None = None
        self._str_len_start_call = -1
        self._str_len_width = 0

    def _use_rules(self, rules: RewriteRules | int | str | None) -> None:
        """Compile rules once per distinct value."""
        if rules == self._rules_key:
            return
        self._compiled = _compile_rules(rules)
        self._rules_key = rules

    def feed(
        self,
        data: bytes,
        rules: RewriteRules | int | str | None = None,
    ) -> tuple[list[tuple[int, int, bytes]], bool]:
        """Return patches into data, and whether this chunk must be held.

        A patch is (offset, old_length, new_bytes): old_length is almost
        always len(new_bytes) (same-width replacement), except for the one
        resize patch a frame may carry (see _stage_resize), where it can
        differ. Apply patches highest-offset-first so an earlier patch's
        offset stays valid even when a later one changes the buffer length.
        """
        self.rewrite_from_end = None
        self.saw_short = False
        self.give_up = None
        self._feed_call_id += 1
        self._chunk_last_index = len(data) - 1
        if self.dead:
            return [], False
        try:
            self._use_rules(rules)
        except ValueError:
            self.dead = True
            return [], False
        if self.mode == "body" and not self._mark_body:
            self._body_at = None
            self._body_plain = bytearray()
        self._patches: list[tuple[int, int, bytes]] = []
        self._cross_have = len(self._int_plain) if self._in_int else 0
        self._cross = self._cross_have > 0
        try:
            for index, raw in enumerate(data):
                self._i = index
                self._byte(raw)
        except ValueError:
            self.dead = True
            self.rewrite_from_end = None
            self._in_int = False
            return [], False
        return self._patches, self._in_int

    def _byte(self, raw: int) -> None:
        """Consume one wire byte."""
        if self.mode == "hunt":
            if raw & 0x80:
                self._reset_frame()
                self.header = raw
                if raw & 0x04:
                    self.mode = "sid"
                    self.sid_left = 2
                else:
                    self.mode = "size"
                    self.size_need = 4 if raw & 0x08 else 2
                    self._size_field_start = self._i + 1
                    self._size_field_start_call = self._feed_call_id
            return
        if self.mode == "sid":
            self.sid_left -= 1
            if self.sid_left == 0:
                self.mode = "size"
                self.size_need = 4 if self.header & 0x08 else 2
                self.size_buf.clear()
                self._size_field_start = self._i + 1
                self._size_field_start_call = self._feed_call_id
            return
        if self.mode == "size":
            self.size_buf.append(raw)
            if len(self.size_buf) < self.size_need:
                return
            size = int.from_bytes(self.size_buf, "big")
            if size < 3 or size > MAX_PACKET:
                raise ValueError("bad size")
            if self._size_field_start_call == self._feed_call_id:
                self.size_field = (self._size_field_start, self.size_need)
            else:
                self.size_field = None
            self.body_left = size
            self.compressed = bool(self.header & 0x30)
            self.encrypted = bool(self.header & 0x40)
            self.key = size.to_bytes(4, "little")
            self.body_i = 0
            self.mode = "body"
            self.phase = "type"
            self._body_at = None
            self._body_plain = bytearray()
            self._mark_body = not self.compressed
            if self.compressed:
                self.saw_compressed = True
            return
        self.body_left -= 1
        last = self.body_left == 0
        if self.compressed:
            if last:
                self._mark_body = False
                self.mode = "hunt"
            return
        plain = raw ^ self.key[self.body_i % 4] if self.encrypted else raw
        self._xor_i = self.body_i
        self.body_i += 1
        if self._mark_body:
            self._body_plain = bytearray()
            has_raw = self._compiled is not None and bool(self._compiled.raws)
            self._body_at = self._i if has_raw else None
            self._mark_body = False
        if self._body_at is not None:
            self._body_plain.append(plain)
        self._sfs(plain)
        if last:
            if self.skip or self._in_int or self.stack or self.phase != "end":
                raise ValueError("truncated frame")
            if self._body_at is not None:
                self._apply_raw()
            self._body_at = None
            self.mode = "hunt"
            if self._staged_resize is not None:
                self._finish_resize()

    def _sfs(self, plain: int) -> None:
        """Consume one plaintext body byte."""
        if self._cmd_capture_left:
            self._cmd_bytes.append(plain)
            self._cmd_capture_left -= 1
            if self._cmd_capture_left == 0:
                try:
                    self._cmd_candidate = bytes(self._cmd_bytes).decode("utf-8")
                except UnicodeDecodeError:
                    self._cmd_candidate = bytes(self._cmd_bytes).decode("utf-8", "surrogateescape")
                self._cmd_bytes = bytearray()
                self._value_done()
            return
        if self.skip:
            self.skip -= 1
            if self.skip == 0 and self._skip_then is not None:
                done = self._skip_then
                self._skip_then = None
                done()
            return
        if self._in_int:
            self._take_int(plain)
            return
        if self.phase == "end":
            raise ValueError("trailing")
        if self.phase == "meta":
            self._meta(plain)
            return
        if self.phase != "type":
            raise ValueError("phase")
        self._type(plain)

    def _type(self, plain: int) -> None:
        """Dispatch one SmartFox type byte, patching when a rule matches."""
        rule = self._next_rule
        self._next_rule = None
        awaiting_cmd = self._awaiting_cmd
        self._awaiting_cmd = False
        if awaiting_cmd and plain == 8:
            # First "c" key seen this frame, and it is a short-utf string:
            # this is the CallExtension command, not the outer controller
            # byte. Capture it instead of (or besides) treating it as a
            # patchable field; see _match_key for the cmd= scoping this feeds.
            self.stack.append({"k": "cmdcap", "step": "len", "acc": bytearray()})
            self.phase = "meta"
            return
        if rule is not None:
            kind, payload = rule
            if kind == "int" and plain in (4, 5):
                new_kind = self._pick_int_kind(plain, payload)
                if new_kind is not None:
                    width = 4 if plain == 4 else 8
                    new_width = 4 if new_kind == 4 else 8
                    self._in_int = True
                    self._finish_kind = "int"
                    self._int_kind = plain
                    self._new_kind = new_kind
                    self._int_need = width
                    self._int_plain = bytearray()
                    self._int_start = None
                    self._span_repl = payload.to_bytes(new_width, "big", signed=True)
                    return
                self.saw_short = True
            elif kind == "str" and plain in (8, 20):
                self._pending_str = payload
            else:
                self.saw_short = True
        self._dispatch(plain)

    @staticmethod
    def _pick_int_kind(wire_kind: int, value: int) -> int | None:
        """Return the SFS int type (4 or 5) that fits value, preferring to keep wire_kind.

        None means value fits neither int32 nor int64: the field is left
        untouched (saw_short), same as before this method existed.
        """
        if codec.fits_width(wire_kind, value):
            return wire_kind
        other = 5 if wire_kind == 4 else 4
        if codec.fits_width(other, value):
            return other
        return None

    def _match_key(self, raw: bytes) -> None:
        """Remember the first rule that matches this field name.

        A cmd= scoped rule set holds back every field patch (_next_rule stays
        None) until the frame's command name is known and matches: see the
        "c" capture in _type. Fields that come before "c" in the object are
        never rewritten in that case (documented limitation: real
        CallExtension frames put "c" first, so this practically never drops
        a field that should have been patched).
        """
        self._next_rule = None
        rules = self._compiled
        if rules is None:
            return
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            name = raw.decode("utf-8", "surrogateescape")
        if name == "c" and self._cmd_candidate is None:
            self._awaiting_cmd = True
        if rules.cmd is not None and self._cmd_candidate != rules.cmd:
            return
        self._next_rule = rules.field(name)

    def _close_sized(self, length: int) -> None:
        """Patch a string payload (same width, or a resize of the length+content span)."""
        repl = self._pending_str
        self._pending_str = None
        top = self.stack[-1]
        str_kind = top["k"]
        len_start = top.get("len_start")
        len_start_call = top.get("len_start_call", -1)
        self.stack.pop()
        if length < 0 or length > MAX_PACKET:
            raise ValueError("len")
        if repl is None:
            self._skip_n(length)
            return
        if length == len(repl):
            self._finish_kind = "str"
            if length == 0:
                self._value_done()
                return
            self._in_int = True
            self._int_need = length
            self._int_plain = bytearray()
            self._int_start = None
            self._span_repl = repl
            return
        # Different length: stage a resize of the length prefix + content,
        # one combined span. Width of the length prefix itself never
        # changes (utf stays a 2-byte length, text stays a 4-byte length).
        width = 2 if str_kind == "utf" else 4
        max_len = 0xFFFF if str_kind == "utf" else MAX_PACKET
        if len(repl) > max_len or len_start is None or len_start_call != self._feed_call_id:
            self.saw_short = True
            self._skip_n(length)
            return
        if length == 0:
            new_bytes = len(repl).to_bytes(width, "big", signed=(width == 4)) + repl
            self._stage_resize(len_start, width, new_bytes)
            self._value_done()
            return
        self._finish_kind = "str"
        self._str_len_start = len_start
        self._str_len_width = width
        self._in_int = True
        self._int_need = length
        self._int_plain = bytearray()
        self._int_start = None
        self._span_repl = repl

    def _close_cmd(self, length: int) -> None:
        """Begin capturing the command field's raw bytes; never patched itself."""
        if length < 0 or length > MAX_PACKET:
            raise ValueError("len")
        if length == 0:
            self._cmd_candidate = ""
            self._value_done()
            return
        self._cmd_capture_left = length
        self._cmd_bytes = bytearray()

    def _xor_body(self, plain: bytes, body_index: int) -> bytes:
        """Return wire bytes for a plaintext span at a body offset."""
        if not self.encrypted:
            return plain
        return bytes(byte ^ self.key[(body_index + index) % 4] for index, byte in enumerate(plain))

    def _apply_raw(self) -> None:
        """Patch same-length s/// hits. A field patch keeps its bytes."""
        rules = self._compiled
        if rules is None or not rules.raws or self._body_at is None:
            return
        plain = bytes(self._body_plain)
        occupied = [(off, off + old_len) for off, old_len, _raw in self._patches]
        for pattern, repl in rules.raws:
            for match in pattern.finditer(plain):
                try:
                    out = match.expand(repl)
                except re.error:
                    self.saw_short = True
                    continue
                if len(out) != match.end() - match.start():
                    self.saw_short = True
                    continue
                if out == match.group(0):
                    continue
                off = self._body_at + match.start()
                span = (off, off + len(out))
                if any(span[0] < end and start < span[1] for start, end in occupied):
                    continue
                self._patches.append((off, len(out), self._xor_body(out, match.start())))
                occupied.append(span)

    def _dispatch(self, kind: int) -> None:
        """Start a non-patched value. The type byte is already consumed."""
        if kind == 0:
            self._value_done()
            return
        if kind in (1, 2):
            self._skip_n(1)
            return
        if kind == 3:
            self._skip_n(2)
            return
        if kind in (4, 6):
            self._skip_n(4)
            return
        if kind in (5, 7):
            self._skip_n(8)
            return
        if kind == 8:
            self.stack.append(
                {"k": "utf", "step": "len", "acc": bytearray(), "len_start": self._i + 1, "len_start_call": self._feed_call_id}
            )
            self.phase = "meta"
            return
        if kind == 20:
            self.stack.append(
                {"k": "text", "step": "len", "acc": bytearray(), "len_start": self._i + 1, "len_start_call": self._feed_call_id}
            )
            self.phase = "meta"
            return
        if kind == 10:
            self.stack.append({"k": "blob", "step": "len", "acc": bytearray()})
            self.phase = "meta"
            return
        if kind == 18:
            self.stack.append({"k": "obj", "step": "count", "left": 0, "acc": bytearray()})
            self.phase = "meta"
            return
        if kind == 17:
            self.stack.append({"k": "sfsarr", "step": "count", "left": 0, "acc": bytearray()})
            self.phase = "meta"
            return
        if kind in (9, 11, 12, 13, 14, 15, 16):
            self.stack.append({"k": "arr", "step": "count", "etype": kind, "left": 0, "acc": bytearray()})
            self.phase = "meta"
            return
        raise ValueError(f"type {kind}")

    def _skip_n(self, count: int) -> None:
        """Skip the next count body bytes, then close the value."""
        if count < 0 or count > MAX_PACKET:
            raise ValueError("skip")
        if count == 0:
            self._value_done()
            return
        self.skip = count
        self._skip_then = self._value_done

    def _after_count(self, top: dict[str, Any]) -> None:
        """Choose the next step after a count field has been read."""
        count = top["left"]
        kind = top["k"]
        if kind == "obj":
            if count == 0:
                self.stack.pop()
                self._value_done()
                return
            top["step"] = "keylen"
            return
        if kind == "sfsarr":
            if count == 0:
                self.stack.pop()
                self._value_done()
                return
            self.phase = "type"
            return
        if kind != "arr":
            raise ValueError("count")
        if count == 0:
            self.stack.pop()
            self._value_done()
            return
        if top["etype"] == 16:
            top["step"] = "ulen"
            return
        width = {9: 1, 11: 2, 12: 4, 13: 8, 14: 4, 15: 8}[top["etype"]]
        self.stack.pop()
        self._skip_n(count * width)

    def _meta(self, plain: int) -> None:
        """Read a length, a key, or an array element that is not a typed value."""
        if not self.stack:
            raise ValueError("meta")
        top = self.stack[-1]
        step = top["step"]
        if step == "ustr":
            top["left_bytes"] -= 1
            if top["left_bytes"] > 0:
                return
            top["left"] -= 1
            if top["left"] > 0:
                top["step"] = "ulen"
                return
            self.stack.pop()
            self._value_done()
            return
        top["acc"].append(plain)
        got = len(top["acc"])
        if step == "count" and got == 2:
            count = int.from_bytes(top["acc"], "big", signed=True)
            top["acc"].clear()
            if count < 0 or count > 100_000:
                raise ValueError("count")
            top["left"] = count
            self._after_count(top)
            return
        if step == "keylen" and got == 2:
            length = int.from_bytes(top["acc"], "big")
            top["acc"].clear()
            if length > 10_000:
                raise ValueError("key")
            if length == 0:
                self._next_rule = None
                top["step"] = "val"
                self.phase = "type"
                return
            top["klen"] = length
            top["step"] = "key"
            return
        if step == "key" and got == top.get("klen"):
            self._match_key(bytes(top["acc"]))
            top["acc"].clear()
            top["step"] = "val"
            self.phase = "type"
            return
        if step == "len" and top["k"] == "utf" and got == 2:
            self._close_sized(int.from_bytes(top["acc"], "big"))
            return
        if step == "len" and top["k"] == "cmdcap" and got == 2:
            length = int.from_bytes(top["acc"], "big")
            self.stack.pop()
            self._close_cmd(length)
            return
        if step == "len" and top["k"] in ("text", "blob") and got == 4:
            length = int.from_bytes(top["acc"], "big", signed=True)
            if length < 0 or length > MAX_PACKET:
                raise ValueError("len")
            if top["k"] == "blob":
                self._pending_str = None
                self.stack.pop()
                self._skip_n(length)
                return
            self._close_sized(length)
            return
        if step == "ulen" and got == 2:
            length = int.from_bytes(top["acc"], "big")
            top["acc"].clear()
            if length == 0:
                top["left"] -= 1
                if top["left"] > 0:
                    return
                self.stack.pop()
                self._value_done()
                return
            top["step"] = "ustr"
            top["left_bytes"] = length

    def _take_int(self, plain: int) -> None:
        """Collect one byte of a same-width value and patch it when it completes."""
        if not self._int_plain:
            self._int_start = self._i
            self._int_xor = self._xor_i
        self._int_plain.append(plain)
        if len(self._int_plain) < self._int_need:
            return
        self._finish_int()

    def _finish_int(self) -> None:
        """Replace a finished span, same width if possible, else stage a resize."""
        self._in_int = False
        crossed = self._cross
        self._cross = False
        current = bytes(self._int_plain)
        new = self._span_repl
        self._span_repl = None
        if new is None or new == current:
            self._value_done()
            return
        if len(new) == len(current):
            wire = self._xor_body(new, self._int_xor)
            if crossed or self._int_start is None:
                self.rewrite_from_end = (self._cross_have, wire)
            else:
                self._patches.append((self._int_start, len(current), wire))
            self._value_done()
            return
        # Different length: a resize. Never attempted across a feed()
        # boundary (the earlier bytes already went out unrewritten).
        if crossed or self._int_start is None:
            self.give_up = "a value needing a different wire width was split across TCP segments"
            self._value_done()
            return
        if self._finish_kind == "int":
            prefix_off = self._int_start - 1  # the type byte (4 or 5) sits right before the value
            old_len = 1 + len(current)
            new_bytes = bytes([self._new_kind]) + new
        else:  # "str": content span only, the length prefix is patched separately
            prefix_off = self._str_len_start
            old_len = self._str_len_width + len(current)
            new_bytes = len(new).to_bytes(self._str_len_width, "big", signed=(self._str_len_width == 4)) + new
        if prefix_off is None:
            self.saw_short = True
        else:
            self._stage_resize(prefix_off, old_len, new_bytes)
        self._value_done()

    def _stage_resize(self, offset: int, old_len: int, new_bytes: bytes) -> None:
        """Hold a variable-width patch until the frame finishes (see _finish_resize).

        At most one resize is kept per connection: a frame that matches a
        second resizable field (or a second frame later, after _finish_resize
        already set self.resized) just leaves those fields untouched.
        """
        if self.resized or self._staged_resize is not None:
            self.saw_short = True
            return
        self._staged_resize = (offset, old_len, new_bytes)

    def _finish_resize(self) -> None:
        """Commit the one staged resize if this frame was the last thing in the chunk.

        A frame that is not the last one in this feed() call cannot be
        resized: every later SFS frame in the same buffer sits at a fixed
        offset that the walker already finished parsing against, and
        resizing now would desync them. That is an accepted limitation, not
        a bug: the caller gets saw_short and the field is left as received.
        """
        offset, old_len, new_bytes = self._staged_resize
        self._staged_resize = None
        if self._i != self._chunk_last_index:
            self.saw_short = True
            return
        self._patches.append((offset, old_len, new_bytes))
        self.resized = True

    def _value_done(self) -> None:
        """Close the value that just finished and step to the next field."""
        while True:
            if not self.stack:
                self.phase = "end"
                return
            top = self.stack[-1]
            if top["k"] == "obj" and top["step"] == "val":
                top["left"] -= 1
                if top["left"] > 0:
                    top["step"] = "keylen"
                    top["acc"].clear()
                    self.phase = "meta"
                    return
                self.stack.pop()
                continue
            if top["k"] == "sfsarr":
                top["left"] -= 1
                if top["left"] > 0:
                    self.phase = "type"
                    return
                self.stack.pop()
                continue
            raise ValueError("stack")


# --- self-test ---------------------------------------------------------


def _patch_gm(chunks: list[bytes], value: int) -> bytes:
    """Apply GmWalker to chunks, including an int split across them."""
    walker = GmWalker()
    held: list[bytearray] = []
    out: list[bytearray] = []
    for chunk in chunks:
        patches, freezing = walker.feed(chunk, value)
        if walker.dead:
            raise SystemExit("gm walker died")
        buf = bytearray(chunk)
        for off, old_len, raw in sorted(patches, key=lambda item: item[0], reverse=True):
            buf[off : off + old_len] = raw
        if len(buf) != len(chunk):
            if walker.size_field is None:
                raise SystemExit("gm resize with no size_field")
            size_off, size_width = walker.size_field
            delta = len(buf) - len(chunk)
            old_size = int.from_bytes(buf[size_off : size_off + size_width], "big")
            buf[size_off : size_off + size_width] = (old_size + delta).to_bytes(size_width, "big")
        if walker.rewrite_from_end:
            held_n, raw = walker.rewrite_from_end
            if held_n > len(raw):
                raise SystemExit("gm split is larger than the int")
            pos = held_n
            left = held_n
            for part in reversed(held):
                if left <= 0:
                    break
                take = min(left, len(part))
                part[-take:] = raw[pos - take : pos]
                pos -= take
                left -= take
            if left:
                raise SystemExit("gm tail was longer than the held chunks")
            rest = raw[held_n:]
            buf[: len(rest)] = rest
        if freezing:
            held.append(buf)
            continue
        out.extend(held)
        out.append(buf)
        held.clear()
    if held or walker.dead:
        raise SystemExit("gm walker still holding")
    return b"".join(out)


def _gm_flag(wire: bytes) -> tuple[int, int]:
    """Return gmFlag and gmGold from one patched frame."""
    found = StreamDecoder().feed(wire)
    if len(found) != 1:
        raise SystemExit(f"gm frame did not decode: {len(found)}")
    params = found[0].get("params")
    if not isinstance(params, dict):
        raise SystemExit(f"gm params missing: {found[0]!r}")
    user = params.get("user")
    if not isinstance(user, dict):
        raise SystemExit("gm user missing")
    return user.get("gmFlag"), user.get("gmGold")


def _gm_test_frame() -> bytes:
    """A small init-shaped frame with gmFlag 0, gmGold 5 and a few other field types."""
    blob = (4).to_bytes(4, "big", signed=True) + b"\x01\x02\x03\x04"
    nums = (2).to_bytes(2, "big", signed=True) + (9).to_bytes(4, "big", signed=True) + (8).to_bytes(4, "big", signed=True)
    profile = codec.encode_object_raw(
        [
            ("gmFlag", 4, (0).to_bytes(4, "big", signed=True)),
            ("name", 8, codec.encode_utf("a")),
        ]
    )
    user = codec.encode_object_raw(
        [
            ("uid", 8, codec.encode_utf("1000000000000001")),
            ("blob", 10, blob),
            ("nums", 12, nums),
            ("uids", 17, (1).to_bytes(2, "big", signed=True) + profile[3:]),
            ("gmFlag", 4, (0).to_bytes(4, "big", signed=True)),
            ("gmGold", 4, (5).to_bytes(4, "big", signed=True)),
        ]
    )
    data = codec.encode_object_raw([("user", 18, user[4:])])
    inner = codec.encode_object_raw(
        [
            ("c", 8, codec.encode_utf("init")),
            ("r", 4, (-1).to_bytes(4, "big", signed=True)),
            ("p", 18, data[4:]),
        ]
    )
    return codec.encode_object_raw(
        [
            ("c", 2, bytes([1])),
            ("a", 3, (13).to_bytes(2, "big", signed=True)),
            ("p", 18, inner[4:]),
        ]
    )


def _test_gm_walker_basic() -> bytes:
    """Patch gmFlag in place, leave gmGold alone, and reject an unchanged value."""
    frame = _gm_test_frame()
    patched = _patch_gm([frame], 1)
    flag, gold = _gm_flag(patched)
    if flag != 1 or gold != 5:
        raise SystemExit(f"gm patch failed: flag={flag} gold={gold}")
    nested = StreamDecoder().feed(patched)[0]["params"]["user"]["uids"][0]["gmFlag"]
    if nested != 1:
        raise SystemExit(f"nested gmFlag was not patched: {nested}")
    if _patch_gm([frame], 0) != frame:
        raise SystemExit("same gmFlag value was rewritten")
    return frame


def _test_gm_walker_split_and_modes(frame: bytes) -> None:
    """A value split across chunks, XOR'd frames and compressed frames."""
    cut = frame.index(b"gmFlag") + len(b"gmFlag") + 1 + 2
    split = _patch_gm([frame[:cut], frame[cut:]], 1)
    flag, gold = _gm_flag(split)
    if flag != 1 or gold != 5 or len(split) != len(frame):
        raise SystemExit(f"split gm patch failed: {flag} {gold} {len(split)}")
    body = frame[3:]
    masked = codec.xor_length(body)
    xored = bytes([0xC0]) + len(body).to_bytes(2, "big") + masked
    xored_out = _patch_gm([xored], 1)
    if xored_out[3:] == masked:
        raise SystemExit("xor gmFlag was not changed")
    flag, gold = _gm_flag(xored_out)
    if flag != 1 or gold != 5:
        raise SystemExit(f"xor gm patch failed: {flag} {gold}")
    compressed = zlib.compress(body)
    wrapped = bytes([0x80 | 0x20]) + len(compressed).to_bytes(2, "big") + compressed
    walker = GmWalker()
    patches, hold = walker.feed(wrapped, 1)
    if patches or hold or not walker.saw_compressed or walker.dead:
        raise SystemExit("compressed gmFlag was patched")
    after = walker.feed(frame, 1)
    if walker.dead or not after[0]:
        raise SystemExit("walker did not resume after a compressed frame")


def _test_gm_walker_string_rules(frame: bytes) -> None:
    """A string rule, a short replacement, a wrong-type rule and rule priority."""
    named = _patch_gm([frame], 'name="b"')
    flag, gold = _gm_flag(named)
    nested_name = StreamDecoder().feed(named)[0]["params"]["user"]["uids"][0]["name"]
    if flag != 0 or gold != 5 or nested_name != "b":
        raise SystemExit(f"string rule failed: {flag} {gold} {nested_name}")
    # A shorter replacement now resizes the field (length prefix + content as
    # one span) instead of being left as received: this frame is the whole
    # chunk, so it is also the last SFS frame in it and the resize applies.
    shrunk = _patch_gm([frame], 'name=""')
    if len(shrunk) != len(frame) - 1:
        raise SystemExit(f"string resize to empty did not shrink the frame: {len(shrunk)} vs {len(frame)}")
    shrunk_flag, shrunk_gold = _gm_flag(shrunk)
    shrunk_name = StreamDecoder().feed(shrunk)[0]["params"]["user"]["uids"][0]["name"]
    if shrunk_flag != 0 or shrunk_gold != 5 or shrunk_name != "":
        raise SystemExit(f"string resize to empty failed: {shrunk_flag} {shrunk_gold} {shrunk_name!r}")
    wrong = GmWalker()
    patches, hold = wrong.feed(frame, "name=1")
    if patches or hold or not wrong.saw_short or _patch_gm([frame], "name=1") != frame:
        raise SystemExit("string field accepted an int rule")
    narrow_flag, narrow_gold = _gm_flag(_patch_gm([frame], "g.Flag=1"))
    if narrow_flag != 1 or narrow_gold != 5:
        raise SystemExit(f"g.Flag matched too much: {narrow_flag} {narrow_gold}")
    wide_flag, wide_gold = _gm_flag(_patch_gm([frame], "gm.*=9"))
    if wide_flag != 9 or wide_gold != 9:
        raise SystemExit(f"gm.* did not match both ints: {wide_flag} {wide_gold}")
    first_flag, first_gold = _gm_flag(_patch_gm([frame], "gmFlag=2; gm.*=9"))
    if first_flag != 2 or first_gold != 9:
        raise SystemExit(f"first rule did not win: {first_flag} {first_gold}")


def _test_gm_walker_raw_rules(frame: bytes) -> None:
    """s/pat/repl/ rules, including a split across chunks and overlap with a field rule."""
    raw = _patch_gm([frame], "s/init/INIT/")
    raw_flag, raw_gold = _gm_flag(raw)
    if b"init" in raw[3:] or b"INIT" not in raw[3:] or raw_flag != 0 or raw_gold != 5:
        raise SystemExit("raw rule failed")
    short_raw = GmWalker()
    patches, hold = short_raw.feed(frame, "s/in/z/")
    if patches or hold or not short_raw.saw_short or _patch_gm([frame], "s/in/z/") != frame:
        raise SystemExit("short raw was patched")
    init_at = frame.index(b"init") + 2
    if _patch_gm([frame[:init_at], frame[init_at:]], "s/init/INIT/") != frame:
        raise SystemExit("split raw was patched")
    tiny = codec.encode_object_raw([("name", 8, codec.encode_utf("abcd"))])
    cut = tiny.index(b"abcd") + 2
    if codec.decode_object(_patch_gm([tiny[:cut], tiny[cut:]], 'name="WXYZ"')[3:])["name"] != "WXYZ":
        raise SystemExit("split string was not patched")
    # "zz" is shorter than "abcd": the field is both a single field and the
    # whole frame, so the resize applies (not a saw_short case anymore).
    resized_name = _patch_gm([tiny], 'name="zz"')
    if len(resized_name) != len(tiny) - 2 or codec.decode_object(resized_name[3:])["name"] != "zz":
        raise SystemExit("short name resize failed")
    if codec.decode_object(_patch_gm([tiny], 's/abcd/QQQQ/; name="WXYZ"')[3:])["name"] != "WXYZ":
        raise SystemExit("raw overlapped a field patch")
    if codec.decode_object(_patch_gm([tiny], "s/abcd/QQQQ/")[3:])["name"] != "QQQQ":
        raise SystemExit("raw alone failed")
    note = codec.encode_object_raw([("note", 20, (4).to_bytes(4, "big", signed=True) + b"abcd")])
    if codec.decode_object(_patch_gm([note], 'note="WXYZ"')[3:])["note"] != "WXYZ":
        raise SystemExit("text field was not patched")
    resized_note = _patch_gm([note], 'note="no"')
    if len(resized_note) != len(note) - 2 or codec.decode_object(resized_note[3:])["note"] != "no":
        raise SystemExit("short text resize failed")
    masked = codec.xor_length(tiny[3:])
    xored = bytes([0xC0]) + len(tiny[3:]).to_bytes(2, "big") + masked
    if codec.decode_object(codec.xor_length(_patch_gm([xored], 'name="WXYZ"')[3:]))["name"] != "WXYZ":
        raise SystemExit("xor string was not patched")
    if codec.decode_object(codec.xor_length(_patch_gm([xored], "s/abcd/WXYZ/")[3:]))["name"] != "WXYZ":
        raise SystemExit("xor raw was not patched")


def _test_gm_walker_int_resize() -> None:
    """A rule value that does not fit the wire int32 widens the field to int64.

    Single-field frame, so the resized field is also the last thing in the
    buffer: the resize applies, and the frame's own size field (2 bytes
    here, no sid) is updated by the same delta as the body.
    """
    small = codec.encode_object_raw([("gmFlag", 4, (1).to_bytes(4, "big", signed=True))])
    big_value = 5_000_000_000  # does not fit a signed int32
    widened = _patch_gm([small], f"gmFlag={big_value}")
    if len(widened) != len(small) + 4:  # +1 type byte, +4 value bytes (int32 -> int64)
        raise SystemExit(f"int resize did not grow by 5 bytes: {len(widened)} vs {len(small)}")
    decoded = codec.decode_object(widened[3:])
    if decoded.get("gmFlag") != big_value:
        raise SystemExit(f"int resize did not decode back: {decoded}")
    frame_size = int.from_bytes(widened[1:3], "big")
    if frame_size != len(widened) - 3:
        raise SystemExit(f"int resize did not update the frame size field: {frame_size} vs {len(widened) - 3}")
    # A value too large even for int64 is left untouched (no SFS type wider than 5).
    unchanged = GmWalker()
    patches, hold = unchanged.feed(small, "gmFlag=9999999999999999999")  # 19 nines: > int64 max
    if patches or hold or not unchanged.saw_short or unchanged.resized:
        raise SystemExit("an int64-overflowing value was resized")


def _test_fuzz_truncation() -> None:
    """A truncated frame must never raise out of feed(), and never decode as the full one.

    Covers traffic from a server this engagement does not control: every cut
    point of a real multi-field frame is fed on its own, with nothing after
    it, so feed() either returns [] (waiting for more bytes, correct) or must
    not claim a complete decode identical to the untruncated frame's params.
    """
    frame = _gm_test_frame()
    full = StreamDecoder().feed(frame)
    if len(full) != 1:
        raise SystemExit("fuzz self-test: reference frame did not decode")
    reference = full[0].get("params")
    for cut in range(len(frame)):
        decoder = StreamDecoder()
        try:
            found = decoder.feed(frame[:cut])
        except Exception as exc:
            raise SystemExit(
                f"fuzz self-test: feed() raised {type(exc).__name__} at cut={cut}: {exc}"
            ) from exc
        for item in found:
            if item.get("params") == reference:
                raise SystemExit(f"fuzz self-test: truncated prefix (cut={cut}) decoded as the full frame")


def _gm_self_test() -> None:
    """Round out GmWalker coverage: basic patch, split/xor/compressed, string and raw rules, parsing."""
    from .rewrite_rules import _test_rewrite_parsing

    frame = _test_gm_walker_basic()
    _test_gm_walker_split_and_modes(frame)
    _test_gm_walker_string_rules(frame)
    _test_gm_walker_raw_rules(frame)
    _test_gm_walker_int_resize()
    _test_rewrite_parsing(frame)


def self_test() -> None:
    """Run gm_walker.py's own sub-tests, including the fuzz pass."""
    _gm_self_test()
    _test_fuzz_truncation()
