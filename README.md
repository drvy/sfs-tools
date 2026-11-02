# sfs-tools

Capture, inspect, and rewrite traffic on a mobile game's raw TCP socket when the
game talks a **SmartFoxServer (SFS)**-style binary protocol instead of plain
HTTP. That's the kind of socket that never shows up in Burp or mitmproxy,
because it isn't HTTP(S) at all.

Built during an authorized mobile-game penetration test, against a title whose
client used SmartFoxServer's `CallExtension` object (controller byte `1`,
action `13`) wrapping a JSON-ish command (`c`), room (`r`) and params (`p`).
The same shape shows up across several SFS-based mobile games, so the decoder
and rewrite engine are reusable beyond that one engagement.

**Use only against systems you are authorized to test.** This tool intercepts
and can modify a live game session in transit; running it against a service
you don't have permission to test is unauthorized access in most
jurisdictions.

## What it does

- Splices onto the phone's TCP stream (via `nfqueue`), or follows it with a
  passive TCP reassembler, and logs every reassembled application frame, not
  raw packets, to an append-only binary log (`SFSLOG1` format).
- Strips SFS's length-prefixed, XOR'd framing and renders each frame as a
  compact one-line summary (command, request id, a few relevant fields)
  instead of a raw byte dump.
- Replays a captured frame, or a hand-written one, back onto a live splice or
  a fresh TCP connection.
- Arms a same-width, regex-scoped rule (`c2s:` / `s2c:`) that patches specific
  fields of matching frames in flight, for example flipping a flag only on
  responses to one particular command, without touching compressed or
  differently-sized frames.

One screen (the TUI) combines capture, paging through frames, resend, live
edit (as JSON), and rule management. A headless mode (`session`) runs the
same splice for scripting, with no screen.

See `sfslib/tui/__init__.py` (`HELP`) for the exact command-line surface.

## Screenshots

TUI capturing and paging through live SFS traffic:

![TUI capture](screenshots/tui-capture.png)

A `CallExtension` WebSocket frame inspected in Burp Repeater (a different,
HTTP-upgraded transport the same client also used, next to the raw TCP game
socket this tool targets):

![Burp WebSocket frame](screenshots/burp-websocket-edit.png)

## Requirements

- Linux, Python 3.10+, root (the splice needs `NFQUEUE` + `iptables`).
- `iptables` and a kernel with `nfnetlink_queue` support.
- Nothing outside the standard library: no `pip install` needed for `sfs.py`
  itself.

`android-burp.sh` additionally needs `wg` (WireGuard tools) and `qrencode`,
and is only for getting an Android phone's HTTP(S) traffic into Burp when the
app ignores the Wi-Fi proxy (common with Unity/`UnityWebRequest`); it is
unrelated to the raw-socket capture above.

## Usage

```bash
# One screen: capture, page, resend, edit, rewrite.
sudo python3 sfs.py

# Headless splice, for scripting (same NFQUEUE/iptables setup, no screen).
sudo python3 sfs.py session

# Idempotent cleanup if a splice died before removing its own rules.
sudo python3 sfs.py session --cleanup

# Send one compact line as a client CallExtension, straight to a host:port.
python3 sfs.py send --host 203.0.113.10 --port 9000 'al.rank allianceId=abc uid=1000000000000001'

# Inspect a capture file.
python3 sfs.py dump requests/sfs-20260101.bin
python3 sfs.py dump requests/sfs-20260101.bin --get 42 --out frame-42.bin
```

Inside the TUI: `s` starts/stops the embedded splice, `r` resends the
highlighted frame, `e` edits it as JSON, `g`/`G` arm/clear a rewrite rule,
`j`/`k` move, `enter` pages the bytes, `f` filters, `q` quits. The status bar
shows `splice: on|off|error`.

### Rewrite rule syntax

```
c2s:coin=999999                      # client->server, one field
s2c:gmFlag=1                         # server->client
c2s:coin=999999;cmd=app.demo.command # only on frames whose command matches
s/old/new/                           # text/byte substitution, same width only
```

Several clauses join with `;`. Save frequent ones in `sfs-rules.json`
(`{"name": "rule text"}`) and reference them as `@name`.

### Target-specific constants

Three things are compiled in because this was built against one target and
never needed a flag for them. Edit them for yours:

- `sfslib/session/iptables.py`: `PORTS` (the game's raw TCP port(s)) and
  `QUEUE` (the NFQUEUE number).
- `sfslib/tui/loop.py` / `sfslib/sendcli.py`: `--port` and `--sid` (forward
  server id) defaults.
- `android-burp.sh`: `REDIR_PORTS` (the app's cleartext/HTTPS ports). It
  already reads `IFACE`/`STATE_DIR` from the environment or its own directory,
  not a hardcoded path.

## Capture file format (`SFSLOG1`)

Each reassembled frame is appended whole: magic `SFSLOG1`, a `u32be` body
length, `u64be` unix-ms timestamp, `u8` direction (`1` client, `2` server),
two `u16be` endpoint-string lengths plus the endpoint text, then the frame
bytes, untouched. Nothing is removed or truncated on write; the TUI's live
view is what truncates for the screen.

## Layout

```
sfs.py               thin entry point
sfslib/
  cli.py             subcommand dispatch
  codec.py           SFS object encode/decode, length-XOR framing
  framing.py         stream reassembly over TCP segments
  log.py             SFSLOG1 reader/writer
  presets.py         named rewrite-rule presets (sfs-rules.json)
  security.py        input validation shared by the rewrite engine
  sendcli.py         `sfs.py send`
  protocol/          decode.py, format.py (one-line summaries), capture.py,
                     gm_walker.py, rewrite_rules.py
  session/           the NFQUEUE splice itself: core.py, iptables.py,
                     netlink.py, tcp.py, ipc.py (headless control socket)
  tui/               the interactive screen
android-burp.sh       Android -> Burp without the Wi-Fi proxy (WireGuard + DNAT)
```

## License

MIT, see [LICENSE](LICENSE).
