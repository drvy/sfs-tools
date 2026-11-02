"""Compact formatting of a decoded SmartFox message into one short line."""

from __future__ import annotations

import json
import time
from typing import Any

from .. import codec
from .decode import StreamDecoder, _test_stream_decoder


def show(text: str) -> str:
    """Quote a string when a space or a delimiter would break the line."""
    if text == "" or any(char.isspace() or char in "={}[]|" for char in text):
        return json.dumps(text, ensure_ascii=False)
    return text


def is_player(value: Any) -> bool:
    """True when an object is a player profile rather than a map blob."""
    return isinstance(value, dict) and "uid" in value and ("name" in value or "power" in value)


def is_blob(value: Any) -> bool:
    """True for a point stored as a byte blob."""
    return isinstance(value, dict) and "$bytes" in value and len(value) == 1


def fmt_one_march(march: dict[str, Any]) -> str:
    """Compact one march as type:monster@pos."""
    kind = march.get("type")
    prefix = f"t{kind}:" if kind is not None else ""
    return f"{prefix}{march.get('monsterId')}@{march.get('targetPos')}"


def fmt_player(player: dict[str, Any]) -> str:
    """Name, uid, power and alliance. The rest stays behind --json."""
    bits: list[str] = []
    name = player.get("name")
    if isinstance(name, str) and name:
        bits.append(show(name))
    if "uid" in player:
        bits.append(f"uid={player['uid']}")
    if "power" in player:
        bits.append(f"power={player['power']}")
    level = player.get("level", player.get("baseLevel", player.get("mainBuildingLevel")))
    if level is not None:
        bits.append(f"lv={level}")
    abbr = player.get("allianceAbbrName") or player.get("allianceAbbr") or player.get("abbr")
    if abbr:
        bits.append(f"al={abbr}")
    server = player.get("serverId", player.get("server", player.get("currentServer")))
    if server is not None:
        bits.append(f"server={server}")
    if player.get("allianceRank") not in (None, 0):
        bits.append(f"rank={player['allianceRank']}")
    flag = player.get("countryflag") or player.get("country")
    if flag:
        bits.append(f"cc={flag}")
    return " ".join(bits)


def fmt_list(key: str, value: list[Any]) -> str:
    """Collapse tile indexes, uuid sets and byte blobs to a count."""
    if not value:
        return "0"
    if all(isinstance(item, int) for item in value):
        if key in ("index", "uuidSet", "memberPoints") or len(value) > 4:
            return str(len(value))
        return "[" + ",".join(str(item) for item in value) + "]"
    if all(isinstance(item, str) for item in value):
        if len(value) > 3:
            return str(len(value))
        return "[" + ",".join(show(item) for item in value) + "]"
    if any(is_blob(item) for item in value) and all(isinstance(item, int) or is_blob(item) for item in value):
        blobs = sum(is_blob(item) for item in value)
        return f"{len(value)} ({blobs} blobs)"
    if all(is_player(item) for item in value):
        shown = " | ".join(fmt_player(item) for item in value[:3])
        extra = len(value) - 3
        return shown + (f" +{extra}" if extra > 0 else "")
    if all(isinstance(item, dict) and ("monsterId" in item or "targetPos" in item) for item in value):
        shown = " ".join(fmt_one_march(item) for item in value[:4])
        extra = len(value) - 4
        return f"{len(value)} {shown}" + (f" +{extra}" if extra > 0 else "")
    return str(len(value))


def fmt_value(key: str, value: Any, depth: int) -> str:
    """Format one field, stopping before nested map dumps."""
    if isinstance(value, dict):
        if is_player(value):
            return fmt_player(value)
        if not value:
            return "{}"
        if depth >= 1 or len(value) > 5:
            return f"{{{len(value)}}}"
        inner = " ".join(f"{item_key}={fmt_value(item_key, item, depth + 1)}" for item_key, item in value.items())
        return "{" + inner + "}"
    if isinstance(value, list):
        return fmt_list(key, value)
    if isinstance(value, str):
        return show(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def fmt_generic(data: dict[str, Any]) -> str:
    """Join leftover fields. Skip bookkeeping the header already shows."""
    parts: list[str] = []
    for key, value in data.items():
        if key in ("_id", "_time"):
            continue
        if key == "needCross" and value is True:
            continue
        if key == "allservers" and str(value) == "1":
            continue
        parts.append(f"{key}={fmt_value(key, value, 0)}")
    return " ".join(parts)


def join_extra(base: str, data: dict[str, Any], used: set[str]) -> str:
    """Append fields a special case did not consume."""
    extra = fmt_generic({key: value for key, value in data.items() if key not in used})
    if extra:
        return f"{base}  {extra}"
    return base


def fmt_block_request(data: dict[str, Any]) -> str:
    """Map request: coordinates and how many tiles, not the index list."""
    used = {
        "x", "y", "serverId", "index", "leftBottom", "rightTop", "bigMap", "worldId",
        "type", "viewLvl", "blockSize", "clearUuidSet", "timeStamp", "_id", "_time",
    }
    tiles = data.get("index") or []
    span = ""
    if "leftBottom" in data or "rightTop" in data:
        span = f" {data.get('leftBottom')}..{data.get('rightTop')}"
    base = f"x={data.get('x')} y={data.get('y')} server={data.get('serverId')} tiles={len(tiles)}{span}"
    return join_extra(base, data, used)


def fmt_block_response(data: dict[str, Any]) -> str:
    """Map response: point counts. Byte blobs stay hidden."""
    used = {"serverPointArr", "timeStamp", "_id", "_time"}
    chunks: list[str] = []
    for block in data.get("serverPointArr") or []:
        if not isinstance(block, dict):
            continue
        points = block.get("points") or []
        blobs = sum(is_blob(point) for point in points)
        chunks.append(
            f"x={block.get('x')} y={block.get('y')} server={block.get('serverId')} "
            f"points={len(points)} blobs={blobs}"
        )
    return join_extra(" | ".join(chunks), data, used)


def fmt_march_push(data: dict[str, Any]) -> str:
    """March push: a few monster ids and a uuid count."""
    used = {"serverMarchArr", "_id", "_time"}
    chunks: list[str] = []
    for server in data.get("serverMarchArr") or []:
        if not isinstance(server, dict):
            continue
        infos = [item for item in server.get("marchInfos") or [] if isinstance(item, dict)]
        shown = " ".join(fmt_one_march(item) for item in infos[:4])
        extra = len(infos) - 4
        bits = [f"server={server.get('serverId')}", f"marches={len(infos)}"]
        if shown:
            bits.append(shown + (f" +{extra}" if extra > 0 else ""))
        bits.append(f"uuids={len(server.get('uuidSet') or [])}")
        chunks.append(" ".join(bits))
    return join_extra(" | ".join(chunks), data, used)


def fmt_al_points(data: dict[str, Any]) -> str:
    """Alliance points: member count and the leader tile."""
    used = {"alMemberPointsArr", "_id", "_time"}
    chunks: list[str] = []
    for item in data.get("alMemberPointsArr") or []:
        if not isinstance(item, dict):
            continue
        members = item.get("memberPoints") or []
        chunks.append(
            f"server={item.get('serverId')} leader={item.get('leaderPoint')} members={len(members)}"
        )
    return join_extra(" | ".join(chunks), data, used)


def fmt_notice(data: dict[str, Any]) -> str:
    """World notice: who, where, and the alliance tag."""
    inner = data.get("params") if isinstance(data.get("params"), dict) else {}
    alliance = inner.get("allianceInfo") if isinstance(inner.get("allianceInfo"), dict) else {}
    bits = [f"id={data.get('id')}"]
    name = inner.get("name")
    if isinstance(name, str) and name:
        bits.append(show(name))
    if "killNum" in inner:
        bits.append(f"kill={inner['killNum']}")
    if "pointId" in inner:
        bits.append(f"point={inner['pointId']}")
    if "serverId" in inner:
        bits.append(f"server={inner['serverId']}")
    if "uid" in inner:
        bits.append(f"uid={inner['uid']}")
    abbr = alliance.get("allianceAbbr") or alliance.get("allianceName")
    if abbr:
        bits.append(f"al={abbr}")
    return join_extra(" ".join(bits), data, {"id", "params", "_id", "_time"})


def summarize(cmd: str, params: Any) -> str:
    """Pick a compact body for the commands that otherwise dump the map."""
    if not isinstance(params, dict):
        return "" if params is None else fmt_value("", params, 0)
    if cmd == "world.get.block" and "serverPointArr" in params:
        return fmt_block_response(params)
    if cmd == "world.get.block" and "x" in params:
        return fmt_block_request(params)
    if cmd == "push.world.march.world.get.new":
        return fmt_march_push(params)
    if cmd == "get.al.points" and "alMemberPointsArr" in params:
        return fmt_al_points(params)
    if cmd == "push.all.notice":
        return fmt_notice(params)
    if is_player(params):
        return fmt_player(params)
    uids = params.get("uids")
    if isinstance(uids, list) and uids and all(is_player(item) for item in uids):
        return join_extra(fmt_list("uids", uids), params, {"uids", "_id", "_time"})
    return fmt_generic(params)


def format_message(direction: str, record: dict[str, Any], when: str | None = None) -> str:
    """One short line: time, direction, command, request id, compact params."""
    stamp = when or time.strftime("%H:%M:%S")
    arrow = "->" if direction == "c2s" else "<-"
    if record.get("encrypted"):
        return f"{stamp}  {arrow}  encrypted  len={record.get('len')}"
    cmd = str(record.get("cmd") or record.get("action") or "?")
    params = record.get("params")
    head = f"{stamp}  {arrow}  {cmd}"
    if isinstance(params, dict) and params.get("_id") is not None:
        head += f"  #{params['_id']}"
    if isinstance(params, dict) and params.get("_time") is not None:
        head += f"  {params['_time']}ms"
    room = record.get("room")
    if room not in (None, -1):
        head += f"  room={room}"
    action = record.get("action")
    if action not in (None, "CallExtension") and action != cmd:
        head += f"  {action}"
    body = summarize(cmd, params)
    if not body:
        return head
    return f"{head}  {body}"


# --- self-test ---------------------------------------------------------


def _test_format_cases() -> None:
    """format_message compacts the commands that would otherwise dump raw maps."""
    packet = _test_stream_decoder()
    wire = bytes([0xC4]) + (29).to_bytes(2, "big") + len(packet[3:]).to_bytes(2, "big") + codec.xor_length(packet[3:])
    client = StreamDecoder().feed(wire)[0]
    shown = format_message("c2s", client, when="12:00:00")
    if not shown.startswith("12:00:00  ->  TryThumbsUp  #7  "):
        raise SystemExit(f"format self-test failed: {shown}")
    if "CallExtension" in shown:
        raise SystemExit(f"format self-test leaked wrapper: {shown}")
    block = format_message(
        "c2s",
        {
            "cmd": "world.get.block",
            "action": "CallExtension",
            "ctrl": "extension",
            "room": -1,
            "params": {
                "_id": 139,
                "bigMap": 0,
                "x": 406,
                "y": 118,
                "serverId": 29,
                "worldId": 0,
                "type": 0,
                "viewLvl": 0,
                "timeStamp": -1,
                "index": list(range(12)),
                "blockSize": 10,
                "leftBottom": 100391,
                "rightTop": 140421,
            },
        },
        when="12:00:01",
    )
    if "tiles=12" not in block or "100391..140421" not in block or "bigMap" in block or "[0,1,2" in block:
        raise SystemExit(f"block format failed: {block}")
    profile = format_message(
        "s2c",
        {
            "cmd": "get.new.user.info",
            "action": "CallExtension",
            "room": None,
            "params": {
                "name": "Rotator",
                "uid": "1",
                "power": 10,
                "level": 3,
                "abbr": "ROT",
                "serverId": 116,
                "photoAlbumStrDes": "1,2,3",
                "_id": 4,
                "_time": 1,
            },
        },
        when="12:00:02",
    )
    if "Rotator" not in profile or "photoAlbum" in profile or "#4" not in profile or "1ms" not in profile:
        raise SystemExit(f"profile format failed: {profile}")
    march = format_message(
        "s2c",
        {
            "cmd": "push.world.march.world.get.new",
            "params": {
                "serverMarchArr": [
                    {
                        "marchInfos": [{"type": 2, "monsterId": 9, "targetPos": 10}] * 6,
                        "uuidSet": [1] * 20,
                        "serverId": 29,
                        "worldId": 0,
                        "marchOptimize": True,
                    }
                ]
            },
        },
        when="12:00:03",
    )
    if "marches=6" not in march or "uuids=20" not in march or "+2" not in march or "marchOptimize" in march:
        raise SystemExit(f"march format failed: {march}")
    points = format_message(
        "s2c",
        {
            "cmd": "world.get.block",
            "params": {
                "_id": 141,
                "_time": 0,
                "timeStamp": 1793473483582,
                "serverPointArr": [
                    {
                        "x": 405,
                        "y": 119,
                        "serverId": 29,
                        "points": [{"$bytes": 3}, {"$bytes": "aa"}],
                        "effectObj": {"list": []},
                        "worldFlags": {"flags": []},
                    }
                ],
            },
        },
        when="12:00:04",
    )
    if "blobs=2" not in points or "aa" in points or "effectObj" in points or "timeStamp" in points:
        raise SystemExit(f"points format failed: {points}")
    body = "{\"b\":{\"content\":{\"dialog\":{\"id\":\"gift_body_is_long_enough\"}}}}"
    mail = format_message(
        "s2c",
        {"cmd": "push.mail", "params": {"contentsLocal": body, "type": 34}},
        when="12:00:05",
    )
    if "gift_body_is_long_enough" not in mail or "…" in mail:
        raise SystemExit(f"mail format truncated: {mail}")


def self_test() -> None:
    """Run format.py's own sub-test."""
    _test_format_cases()
