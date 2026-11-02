"""Saved rewrite-rule presets: a small name -> rule-text JSON file next to sfs.py.

File format (tools/sfs-rules.json):

    {"flag1": "s2c:gmFlag=1", "coin": "c2s:coin=999999;cmd=app.demo.command"}

Each value is a full rule text, direction prefix included, exactly as it
would be typed into the TUI's g rule prompt or passed to `sfs.py send`.
"""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "sfs-rules.json"


def load_presets(path: Path | None = None) -> dict[str, str]:
    """Read the presets file as {name: rule_text}. A missing file is {}, not an error."""
    target = path if path is not None else DEFAULT_PATH
    if not target.exists():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"could not read presets from {target}: {exc}") from exc
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
        raise ValueError(f"{target} must be a JSON object of name -> rule text")
    return data


def resolve_rule_text(text: str) -> str:
    """Expand "@name" into a saved preset's rule text. Anything else is returned unchanged."""
    if not text.startswith("@"):
        return text
    name = text[1:]
    presets = load_presets()
    if name not in presets:
        available = ", ".join(sorted(presets)) or "(none saved)"
        raise ValueError(f"no preset named {name!r}; available: {available}")
    return presets[name]


# --- self-test ---------------------------------------------------------


def _test_presets_roundtrip() -> None:
    """load_presets reads a file (or {} when missing), and resolve_rule_text expands/rejects @name."""
    import tempfile

    if resolve_rule_text("s2c:gmFlag=1") != "s2c:gmFlag=1":
        raise SystemExit("presets self-test failed: non-@ text was changed")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sfs-rules.json"
        if load_presets(path) != {}:
            raise SystemExit("presets self-test failed: a missing file did not return {}")
        path.write_text(json.dumps({"flag1": "s2c:gmFlag=1"}), encoding="utf-8")
        if load_presets(path) != {"flag1": "s2c:gmFlag=1"}:
            raise SystemExit("presets self-test failed: a saved preset was not read back")
    try:
        resolve_rule_text("@definitely-not-a-saved-preset")
    except ValueError:
        pass
    else:
        raise SystemExit("presets self-test failed: an unknown preset name was accepted")


def self_test() -> None:
    """Run presets.py's own sub-test."""
    _test_presets_roundtrip()
    print("presets self-test ok")
