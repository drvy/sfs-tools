"""Rewrite rule grammar: name=int, name="text", s/pat/repl/, joined by semicolons."""

from __future__ import annotations

import re
from typing import Any


class RewriteRules:
    """Compiled same-width replacements. The first matching name wins.

    cmd, when set, scopes every field/raw rule in this text to frames whose
    decoded CallExtension command ("c" string field) equals it exactly.
    """

    def __init__(
        self,
        fields: list[tuple[re.Pattern[str], str, Any]],
        raws: list[tuple[re.Pattern[bytes], bytes]],
        cmd: str | None = None,
    ) -> None:
        self.fields = fields
        self.raws = raws
        self.cmd = cmd

    def field(self, name: str) -> tuple[str, Any] | None:
        """Return the first rule whose regex matches the whole field name."""
        for pattern, kind, payload in self.fields:
            if pattern.fullmatch(name):
                return kind, payload
        return None


def _split_rules(text: str) -> list[str]:
    """Split on semicolons that are outside quotes and s///."""
    out: list[str] = []
    buf: list[str] = []
    index = 0
    limit = len(text)
    quote: str | None = None
    raw = False
    slashes = 0
    while index < limit:
        char = text[index]
        if raw:
            buf.append(char)
            if char == "\\" and index + 1 < limit:
                buf.append(text[index + 1])
                index += 2
                continue
            if char == "/":
                slashes += 1
                if slashes == 3:
                    raw = False
                    index += 1
                    while index < limit and text[index] in " \t":
                        buf.append(text[index])
                        index += 1
                    if index < limit and text[index] != ";":
                        raise ValueError("incomplete s///")
                    continue
            index += 1
            continue
        if quote is not None:
            buf.append(char)
            if char == "\\" and index + 1 < limit:
                buf.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if char == ";":
            piece = "".join(buf).strip()
            if piece:
                out.append(piece)
            buf = []
            index += 1
            continue
        if char in "'\"":
            quote = char
            buf.append(char)
            index += 1
            continue
        if char == "s" and index + 1 < limit and text[index + 1] == "/" and "".join(buf).strip() == "":
            raw = True
            slashes = 0
            buf.append(char)
            index += 1
            continue
        buf.append(char)
        index += 1
    if quote is not None or raw:
        raise ValueError("unterminated rule")
    tail = "".join(buf).strip()
    if tail:
        out.append(tail)
    if not out:
        raise ValueError("empty rule")
    return out


def _parse_quoted(value: str) -> bytes:
    """Return UTF-8 bytes of one quoted rule value."""
    if len(value) < 2 or value[0] not in "'\"":
        raise ValueError("value is not an int or a string")
    quote = value[0]
    index = 1
    chars: list[str] = []
    while index < len(value):
        char = value[index]
        if char == "\\":
            if index + 1 >= len(value):
                raise ValueError("incomplete escape")
            nxt = value[index + 1]
            if nxt == "n":
                chars.append("\n")
            elif nxt in ("\\", "'", '"'):
                chars.append(nxt)
            else:
                raise ValueError("unknown escape")
            index += 2
            continue
        if char == quote:
            if index != len(value) - 1:
                raise ValueError("value is not an int or a string")
            return "".join(chars).encode("utf-8")
        chars.append(char)
        index += 1
    raise ValueError("unterminated rule")


def _split_raw(inner: str) -> tuple[str, str]:
    """Split pat/repl on the first unescaped slash."""
    index = 0
    while index < len(inner):
        if inner[index] == "\\" and index + 1 < len(inner):
            index += 2
            continue
        if inner[index] == "/":
            return inner[:index], inner[index + 1 :]
        index += 1
    raise ValueError("incomplete s///")


def _parse_raw(clause: str) -> tuple[re.Pattern[bytes], bytes]:
    """Compile one s/pat/repl/ rule. \\/ is a literal slash."""
    if not clause.startswith("s/") or not clause.endswith("/"):
        raise ValueError("incomplete s///")
    pattern, repl = _split_raw(clause[2:-1])
    pattern = pattern.replace(r"\/", "/")
    repl = repl.replace(r"\/", "/")
    if pattern == "":
        raise ValueError("empty s///")
    try:
        compiled = re.compile(pattern.encode("utf-8"), re.DOTALL)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    return compiled, repl.encode("utf-8")


def _split_name_value(clause: str) -> tuple[str, str]:
    """Split one name=value clause at the first unquoted '='."""
    equals = None
    quote: str | None = None
    index = 0
    while index < len(clause):
        char = clause[index]
        if quote is not None:
            if char == "\\" and index + 1 < len(clause):
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if char in "'\"":
            quote = char
            index += 1
            continue
        if char == "=":
            equals = index
            break
        index += 1
    if equals is None:
        raise ValueError("missing a value")
    name = clause[:equals].strip()
    value = clause[equals + 1 :].strip()
    if name == "":
        raise ValueError("missing a name")
    return name, value


def _parse_clause(clause: str) -> tuple[str, Any]:
    """Parse one rule into ('int'|'str', payload) or ('raw', (pattern, repl))."""
    if clause.startswith("s/"):
        return "raw", _parse_raw(clause)
    name, value = _split_name_value(clause)
    try:
        pattern = re.compile(name)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    if value[:1] in "'\"":
        return "str", (pattern, _parse_quoted(value))
    if re.fullmatch(r"[+-]?\d+", value) is None:
        raise ValueError("value is not an int or a string")
    digits = value[1:] if value[:1] in "+-" else value
    if len(digits) > 19:
        raise ValueError("integer too large")
    return "int", (pattern, int(value))


def split_direction(text: str) -> tuple[bool, str]:
    """Split a rule text's mandatory "s2c:"/"c2s:" prefix. Returns (toward_server, rest)."""
    prefix, sep, rest = text.partition(":")
    if not sep or prefix not in ("s2c", "c2s"):
        raise ValueError('a text rule must start with "s2c:" or "c2s:"')
    rest = rest.strip()
    if not rest:
        raise ValueError("missing a rule after the direction prefix")
    return prefix == "c2s", rest


def parse_rewrite(text: str) -> RewriteRules:
    """Compile rules: name=int, name=\"text\", s/pat/repl/, cmd=name, joined by semicolons."""
    fields: list[tuple[re.Pattern[str], str, Any]] = []
    raws: list[tuple[re.Pattern[bytes], bytes]] = []
    cmd: str | None = None
    for clause in _split_rules(text.strip()):
        if not clause.startswith("s/"):
            name, value = _split_name_value(clause)
            if name == "cmd":
                if cmd is not None:
                    raise ValueError("more than one cmd= clause")
                cmd = value
                continue
        kind, payload = _parse_clause(clause)
        if kind == "raw":
            raws.append(payload)
            continue
        pattern, value = payload
        fields.append((pattern, kind, value))
    return RewriteRules(fields, raws, cmd)


def _compile_rules(rules: RewriteRules | int | str | None) -> RewriteRules | None:
    """Accept an int as gmFlag=int so older callers keep working."""
    if rules is None or rules == "":
        return None
    if isinstance(rules, RewriteRules):
        return rules
    if isinstance(rules, int) and not isinstance(rules, bool):
        return parse_rewrite(f"gmFlag={rules}")
    if isinstance(rules, str):
        return parse_rewrite(rules)
    raise ValueError("unsupported rule type")


# --- self-test ---------------------------------------------------------


def _test_rewrite_parsing(frame: bytes) -> None:
    """parse_rewrite's grammar: quoting, escapes, regex scope, and rejected rules."""
    from .gm_walker import GmWalker

    rules = parse_rewrite('gmFlag=1; name="a;b"; s/ab\\/c/xy\\/z/')
    if rules.field("gmFlag") != ("int", 1) or rules.field("gmGold") is not None:
        raise SystemExit("name regex was not a full match")
    if rules.field("name") != ("str", b"a;b"):
        raise SystemExit("quoted semicolon was split")
    if not rules.raws or not rules.raws[0][0].search(b"ab/c") or rules.raws[0][1] != b"xy/z":
        raise SystemExit("escaped slash failed")
    if parse_rewrite(r'name="a\nb"').field("name") != ("str", b"a\nb"):
        raise SystemExit("newline escape failed")
    both = parse_rewrite("gm.*=4")
    if both.field("gmFlag") != ("int", 4) or both.field("gmGold") != ("int", 4):
        raise SystemExit("gm.* did not fullmatch both names")
    for bad in ("gmFlag[=1", 'name="ab', "s/ab/z", "s//aa/", "cmd=a;cmd=b"):
        try:
            parse_rewrite(bad)
        except ValueError:
            continue
        raise SystemExit(f"bad rule accepted: {bad}")
    dead = GmWalker()
    if dead.feed(frame, "gmFlag[=1") != ([], False) or not dead.dead:
        raise SystemExit("bad rule stayed live")
    scoped = parse_rewrite("gmFlag=1; cmd=lw.save.pve.feature")
    if scoped.cmd != "lw.save.pve.feature" or scoped.field("gmFlag") != ("int", 1):
        raise SystemExit("cmd= clause was not kept out of fields")
    if parse_rewrite("gmFlag=1").cmd is not None:
        raise SystemExit("a rule without cmd= got a cmd anyway")
