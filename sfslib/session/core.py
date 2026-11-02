"""Session: the NFQUEUE event loop that splices bytes into the phone's TCP flow.

Two ways to run the same Session (see the package docstring): embedded as a
background thread, or headless over the unix socket (ipc.py).
"""

from __future__ import annotations

import os
import queue
import select
import shutil
import socket
import sys
import threading
from collections import deque
from typing import Any, Callable

from .. import presets, protocol, security
from .ipc import MTU, Job, QueueReplySink, open_server, read_jobs
from .iptables import QUEUE, add_rules, del_rules, set_liberal
from .netlink import handle_netlink, open_netlink, verdict_message
from .tcp import Flow, GmChannel, Patch, delta_before, flow_key, rewrite_tcp, seq_before, tcp_parts, to_phone_ack


class Session:
    """NFQUEUE loop that keeps the phone's sequence and inserts our bytes.

    self.lock guards the state two threads can touch at once in embedded
    mode: the splice thread (processing netlink packets, via collect()) and
    the TUI thread (submit_job/apply_rule, for r/e/g). It is reentrant
    because take(), called from inside collect()'s call chain, also needs
    it. Headless mode is single-threaded (one select loop) so the lock is
    never contended there, just cheap to acquire.
    """

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.flows: dict[tuple[str, int, str, int], Flow] = {}
        self.jobs: deque[Job] = deque()
        self.clients: dict[int, dict[str, Any]] = {}
        self.seq = 1
        # Two independent same-width rewrite slots, one per direction. An
        # armed slot survives the other slot being armed or cleared.
        self.gm_s2c_value: int | None = None
        self.gm_s2c_spec: str | None = None
        self._gm_s2c_cls: Any = None
        self.gm_c2s_value: int | None = None
        self.gm_c2s_spec: str | None = None
        self._gm_c2s_cls: Any = None
        self.pending: list[tuple[int, bytes | None, bool]] = []
        self.liberal_was: str | None = None
        self.netlink: socket.socket | None = None
        self.server: socket.socket | None = None
        # Embedded mode only (tui/model.py wires this up): called with the
        # edited payload and "s2c"/"c2s" right after _gm_rewrite patches a
        # frame, so the TUI can mark the matching captured record.
        self.on_rewrite: Callable[[bytes, str], None] | None = None

    def flow_for(self, key: tuple[str, int, str, int]) -> Flow:
        """Return the shift state for one game flow."""
        flow = self.flows.get(key)
        if flow is None:
            flow = Flow()
            self.flows[key] = flow
        return flow

    def take(self, room: int) -> bytes:
        """Remove up to room bytes from the first waiting job."""
        if room <= 0:
            return b""
        with self.lock:
            if not self.jobs:
                return b""
            job = self.jobs[0]
            chunk = job.buf[job.off : job.off + room]
            job.off += len(chunk)
            done = job.off >= len(job.buf)
            if done:
                self.jobs.popleft()
        if done:
            job.sink.send_ok()
        return chunk

    def submit_job(self, sink: Any, payload: bytes) -> None:
        """Queue one payload to ride the next client segment with room. Thread-safe."""
        with self.lock:
            self.jobs.append(Job(sink, payload))

    def set_gm(self, value: int | str | None, toward_server: bool = False) -> None:
        """Arm or clear one direction's same-width rewrite rule. Does not open a socket.

        An int always arms gmFlag=int on s2c (the legacy TLRW frame's
        meaning, kept as-is; toward_server is ignored for this case). A
        non-empty string must start with "s2c:" or "c2s:": that prefix picks
        the direction and is authoritative over toward_server. None (or an
        empty/whitespace string) clears the direction picked by
        toward_server, without touching the other direction's rule.
        """
        if isinstance(value, int) and not isinstance(value, bool):
            if value < -2147483648 or value > 2147483647:
                raise ValueError("gmFlag does not fit in int32")
            self._arm_gm(False, f"gmFlag={value}", value)
            return
        if isinstance(value, str):
            resolved = presets.resolve_rule_text(value.strip())
            spec = resolved.strip()
            if not spec:
                self._clear_gm(toward_server)
                return
            toward_server, rest = protocol.split_direction(spec)
            protocol.parse_rewrite(rest)
            self._arm_gm(toward_server, rest, None)
            return
        if value is None:
            self._clear_gm(toward_server)
            return
        raise ValueError("unsupported rule type")

    def _arm_gm(self, toward_server: bool, spec: str, value: int | None) -> None:
        """Set one direction's compiled-rule slot. Does not touch flows: _take_syn arms those at the next SYN."""
        if toward_server:
            self._gm_c2s_cls = protocol.GmWalker
            self.gm_c2s_spec = spec
            self.gm_c2s_value = value
        else:
            self._gm_s2c_cls = protocol.GmWalker
            self.gm_s2c_spec = spec
            self.gm_s2c_value = value

    def _clear_gm(self, toward_server: bool) -> None:
        """Clear one direction's rule and release any frames it was holding."""
        if toward_server:
            self._gm_c2s_cls = None
            self.gm_c2s_spec = None
            self.gm_c2s_value = None
        else:
            self._gm_s2c_cls = None
            self.gm_s2c_spec = None
            self.gm_s2c_value = None
        for flow in self.flows.values():
            channel = flow.c2s if toward_server else flow.s2c
            self.pending.extend(self._flush_hold(channel, False, toward_server))
            channel.walker = None
            channel.next_seq = None

    def apply_rule(self, value: int | str | None, toward_server: bool = False) -> None:
        """Arm/clear one direction's rewrite rule and release any frames it frees. Thread-safe.

        The one entry point both read_jobs (headless, a TLRJ/TLRW frame off
        the socket) and the embedded TUI (key g/G, a direct call) use, so a
        rule change always flushes held frames the same way.
        """
        with self.lock:
            self.set_gm(value, toward_server)
            if self.netlink is not None:
                self._send_pending(self.netlink)

    def drain(self) -> list[tuple[int, bytes | None, bool]]:
        """Return verdicts queued by a rule change, then clear that list."""
        pending = self.pending
        self.pending = []
        return pending

    def _send_pending(self, sock: socket.socket) -> None:
        """Verdict segments released by a rule change."""
        for packet_id, payload, accept in self.drain():
            self.seq += 1
            sock.sendto(verdict_message(packet_id, payload, self.seq, accept), (0, 0))

    def _warn(self, channel: GmChannel, text: str) -> None:
        """Print one splice notice per channel."""
        if text in channel.notes:
            return
        channel.notes.add(text)
        print(text, file=sys.stderr)

    def _flush_hold(self, channel: GmChannel, edited: bool, toward_server: bool) -> list[tuple[int, bytes | None, bool]]:
        """Release segments held for a split value in one direction."""
        out = []
        for packet_id, ip_packet, payload, _seq in channel.hold:
            body = bytes(payload) if edited else tcp_parts(ip_packet)[4]
            out.append(self._finish(packet_id, ip_packet, body, toward_server))
        channel.hold.clear()
        return out

    def _finish(self, packet_id: int, packet: bytes, payload: bytes, toward_server: bool) -> tuple[int, bytes | None, bool]:
        """Accept one segment, then apply the existing sequence shift in its own direction.

        Same helper for both directions: for c2s this is also how an edited
        payload rejoins the existing client-insertion bookkeeping
        (next_phone/Patch) in on_packet, same width so nothing shifts.
        """
        original = tcp_parts(packet)
        current = packet
        replacement: bytes | None = None
        if original is not None and payload != original[4]:
            current = rewrite_tcp(packet, None, None, payload)
            replacement = current
        changed = self.on_packet(current, toward_server)
        if changed is not None:
            return packet_id, changed, True
        return packet_id, replacement, True

    def _take_syn(self, packet: bytes, toward_server: bool) -> list[tuple[int, bytes | None, bool]]:
        """Remember a phone SYN so both directions' streams can be patched from here on."""
        parts = tcp_parts(packet)
        key = flow_key(packet, toward_server)
        if parts is None or key is None or not toward_server:
            return []
        header_len = (packet[0] & 0x0F) * 4
        if packet[header_len + 13] & 0x02 == 0:
            return []
        flow = self.flow_for(key)
        extra = self._flush_hold(flow.s2c, False, False)
        extra += self._flush_hold(flow.c2s, False, True)
        flow.s2c = GmChannel(walker=self._gm_s2c_cls() if self._gm_s2c_cls is not None else None)
        flow.c2s = GmChannel(walker=self._gm_c2s_cls() if self._gm_c2s_cls is not None else None)
        return extra

    def collect(self, packet_id: int, packet: bytes, toward_server: bool) -> list[tuple[int, bytes | None, bool]]:
        """Verdicts for one queued packet. An empty list means it is still held."""
        with self.lock:
            if self.gm_s2c_spec is None and self.gm_c2s_spec is None:
                extra: list[tuple[int, bytes | None, bool]] = []
                for flow in self.flows.values():
                    extra.extend(self._flush_hold(flow.s2c, False, False))
                    extra.extend(self._flush_hold(flow.c2s, False, True))
                changed = self.on_packet(packet, toward_server)
                return extra + [(packet_id, changed, True)]
            extra = self._take_syn(packet, toward_server)
            spec = self.gm_c2s_spec if toward_server else self.gm_s2c_spec
            if spec is None:
                changed = self.on_packet(packet, toward_server)
                return extra + [(packet_id, changed, True)]
            key = flow_key(packet, toward_server)
            if key is None:
                return extra + [(packet_id, None, True)]
            flow = self.flow_for(key)
            channel = flow.c2s if toward_server else flow.s2c
            return extra + self._gm_rewrite(channel, packet_id, packet, toward_server)

    def _abandon_rewrite(
        self, channel: GmChannel, packet_id: int, packet: bytes, reason: str, toward_server: bool
    ) -> list[tuple[int, bytes | None, bool]]:
        """Stop rewriting this connection's channel: flush held frames, pass this one through, warn once."""
        out = self._flush_hold(channel, False, toward_server)
        channel.walker = None
        self._warn(channel, f"rule: {reason}")
        changed = self.on_packet(packet, toward_server)
        out.append((packet_id, changed, True))
        return out

    def _gm_rewrite(
        self, channel: GmChannel, packet_id: int, packet: bytes, toward_server: bool
    ) -> list[tuple[int, bytes | None, bool]]:
        """Patch one segment travelling in toward_server's direction, same width.

        Identical logic for both directions (this replaces the old s2c-only
        _s2c_gm): only the channel, the rule text and the on_packet direction
        differ. A c2s rewrite still rides the existing client-insertion
        sequence bookkeeping in on_packet via _finish, same width so it
        never needs its own sequence shift.
        """
        parts = tcp_parts(packet)
        key = flow_key(packet, toward_server)
        if parts is None or key is None:
            return [(packet_id, None, True)]
        seq, _ack, length, _offset, payload = parts
        header_len = (packet[0] & 0x0F) * 4
        flags = packet[header_len + 13]
        if flags & 0x02 and length == 0:
            if channel.walker is not None and channel.next_seq is None:
                channel.next_seq = (seq + 1) & 0xFFFFFFFF
            changed = self.on_packet(packet, toward_server)
            return [(packet_id, changed, True)]
        if channel.walker is None or length == 0:
            changed = self.on_packet(packet, toward_server)
            return [(packet_id, changed, True)]
        if channel.next_seq is None:
            channel.next_seq = seq
        if seq != channel.next_seq:
            if channel.hold and seq == channel.hold[0][3]:
                return [(packet_id, None, False)]
            if seq_before(seq, channel.next_seq):
                changed = self.on_packet(packet, toward_server)
                return [(packet_id, changed, True)]
            return self._abandon_rewrite(channel, packet_id, packet, "sequence broke; not rewriting this connection", toward_server)
        channel.next_seq = (seq + length) & 0xFFFFFFFF
        walker = channel.walker
        spec = self.gm_c2s_spec if toward_server else self.gm_s2c_spec
        patches, freezing = walker.feed(payload, spec)
        if walker.saw_compressed:
            walker.saw_compressed = False
            self._warn(channel, "rule: compressed frame, left untouched")
        if walker.saw_short:
            self._warn(channel, "rule: a field did not match type or size; left as received")
        if walker.dead:
            return self._abandon_rewrite(
                channel, packet_id, packet, "could not parse the frame; not rewriting this connection", toward_server
            )
        if walker.give_up:
            # A value that needed a different wire width was split across
            # feed() calls: see GmWalker._finish_int. Nothing was staged for
            # it, so there is nothing to undo here, just stop trying.
            return self._abandon_rewrite(channel, packet_id, packet, f"rule: {walker.give_up}", toward_server)
        edited = bytearray(payload)
        # Highest offset first: a patch that changes length (at most one,
        # the resize GmWalker may stage once per connection) must not
        # invalidate the offsets of patches still waiting to be applied.
        for off, old_len, raw in sorted(patches, key=lambda item: item[0], reverse=True):
            if off < 0 or off + old_len > len(edited):
                return self._abandon_rewrite(
                    channel, packet_id, packet, "patch out of range; not rewriting this connection", toward_server
                )
            edited[off : off + old_len] = raw
        if walker.rewrite_from_end:
            try:
                _apply_gm_tail(channel.hold, edited, *walker.rewrite_from_end)
            except ValueError:
                return self._abandon_rewrite(
                    channel, packet_id, packet, "value was left split; not rewriting this connection", toward_server
                )
        resized = len(edited) != len(payload)
        if resized:
            if walker.encrypted:
                return self._abandon_rewrite(
                    channel, packet_id, packet, "resized field is in an encrypted frame; not rewriting this connection", toward_server
                )
            if walker.size_field is None:
                return self._abandon_rewrite(
                    channel,
                    packet_id,
                    packet,
                    "resize could not locate the frame's size field; not rewriting this connection",
                    toward_server,
                )
            size_off, size_width = walker.size_field
            delta = len(edited) - len(payload)
            if size_off < 0 or size_off + size_width > len(edited):
                return self._abandon_rewrite(
                    channel, packet_id, packet, "frame size field moved out of range; not rewriting this connection", toward_server
                )
            old_size = int.from_bytes(edited[size_off : size_off + size_width], "big")
            new_size = old_size + delta
            if new_size < 0 or new_size >= (1 << (8 * size_width)):
                return self._abandon_rewrite(
                    channel, packet_id, packet, "resized frame no longer fits its size field; not rewriting this connection", toward_server
                )
            if len(packet) + delta > 1500:
                return self._abandon_rewrite(
                    channel, packet_id, packet, "resized packet would exceed the MTU; not rewriting this connection", toward_server
                )
            edited[size_off : size_off + size_width] = new_size.to_bytes(size_width, "big")
        if freezing:
            if len(channel.hold) >= 8:
                return self._abandon_rewrite(
                    channel, packet_id, packet, "too many split segments; not rewriting this connection", toward_server
                )
            channel.hold.append((packet_id, packet, edited, seq))
            return []
        if self.on_rewrite is not None and bytes(edited) != payload:
            # Known limitation: a value whose patch lands only in an earlier
            # held chunk (not this one) is not reported here.
            self.on_rewrite(bytes(edited), "c2s" if toward_server else "s2c")
        out = self._flush_hold(channel, True, toward_server)
        out.append(self._finish(packet_id, packet, bytes(edited), toward_server))
        if resized:
            # One resize per connection, same-size segments only from here
            # on: a wider/narrower frame needs no TCP sequence shift only
            # because this was the LAST frame this channel ever rewrites.
            channel.walker = None
            self._warn(channel, "rule: frame resized once; not rewriting the rest of this connection")
        return out

    def on_packet(self, packet: bytes, toward_server: bool) -> bytes | None:
        """Rewrite one packet. None means accept it unchanged."""
        key = flow_key(packet, toward_server)
        parts = tcp_parts(packet)
        if key is None or parts is None:
            return None
        seq, ack, length, _offset, payload = parts
        flow = self.flow_for(key)
        if not toward_server:
            if not flow.patches:
                return None
            phone_ack = to_phone_ack(flow, ack)
            if phone_ack == ack:
                return None
            return rewrite_tcp(packet, None, phone_ack, None)
        if flow.next_phone is None:
            header_len = (packet[0] & 0x0F) * 4
            flags = packet[header_len + 13]
            step = length
            if flags & 0x02:
                step += 1
            if flags & 0x01:
                step += 1
            flow.next_phone = (seq + step) & 0xFFFFFFFF
            return None
        if seq == flow.next_phone and length > 0:
            room = MTU - len(packet)
            extra = self.take(max(0, room))
            original = length
            prior = delta_before(flow, seq)
            if extra:
                flow.patches.append(Patch(seq, original, extra))
                payload = payload + extra
            flow.next_phone = (seq + original) & 0xFFFFFFFF
            wire_seq = (seq + prior) & 0xFFFFFFFF
            if wire_seq == seq and not extra:
                return None
            return rewrite_tcp(packet, wire_seq, None, payload if extra else None)
        for patch in flow.patches:
            if seq == patch.phone_seq and length == patch.phone_len:
                prior = delta_before(flow, seq)
                return rewrite_tcp(
                    packet,
                    (seq + prior) & 0xFFFFFFFF,
                    None,
                    payload + patch.extra,
                )
        wire_seq = (seq + delta_before(flow, seq)) & 0xFFFFFFFF
        if wire_seq == seq:
            return None
        return rewrite_tcp(packet, wire_seq, None, None)

    # --- run loops -------------------------------------------------------

    def run_embedded(self, stop: threading.Event) -> None:
        """Netlink-only loop for the TUI's background splice thread.

        No unix socket: the TUI thread calls submit_job/apply_rule directly
        on this same object. self.netlink must already be set (see
        NetworkResources.setup).
        """
        assert self.netlink is not None
        while not stop.is_set():
            try:
                readable, _w, _e = select.select([self.netlink], [], [], 1.0)
            except OSError:
                return
            if self.netlink in readable:
                handle_netlink(self, self.netlink)

    def run_headless(self, stop: threading.Event | None = None) -> None:
        """Netlink + unix socket loop for standalone scripting (`sfs.py session`)."""
        from .ipc import SOCK_PATH

        assert self.netlink is not None
        self.server = open_server()
        print(f"phone session on queue {QUEUE}, socket {SOCK_PATH}", flush=True)
        try:
            while stop is None or not stop.is_set():
                fds = [self.netlink, self.server, *[item["sock"] for item in self.clients.values()]]
                readable, _w, _e = select.select(fds, [], [], 1.0)
                for item in readable:
                    if item is self.netlink:
                        handle_netlink(self, self.netlink)
                    elif item is self.server:
                        client, _addr = self.server.accept()
                        if not security.peer_uid_ok(client):
                            print("refusing a splice client with the wrong uid", file=sys.stderr)
                            client.close()
                            continue
                        client.setblocking(False)
                        self.clients[client.fileno()] = {"sock": client, "buf": b""}
                    else:
                        read_jobs(self, item)
        finally:
            if self.server is not None:
                self.server.close()
                self.server = None
            if os.path.exists(SOCK_PATH):
                os.unlink(SOCK_PATH)


def transmit_embedded(session: Session, packets: list[bytes], timeout: float) -> str:
    """Give each packet to an embedded splice thread and wait for its ok.

    Mirrors sendcli.transmit_phone's contract (one reply line per packet) but
    talks to the in-process Session instead of the unix socket, for when the
    TUI's own splice thread is active rather than a separate `sfs.py session`.
    """
    lines = []
    for packet in packets:
        sink = QueueReplySink()
        session.submit_job(sink, packet)
        try:
            ok, message = sink.wait(timeout)
        except queue.Empty as exc:
            raise TimeoutError("timed out waiting for the embedded splice") from exc
        if not ok:
            raise OSError(message)
        lines.append(message)
    return "\n".join(lines)


def _apply_gm_tail(holds: list[tuple[int, bytes, bytearray, int]], current: bytearray, held_n: int, raw: bytes) -> None:
    """Write a value that started in held segments and ends in current."""
    if held_n < 0 or held_n > len(raw):
        raise ValueError("gm tail")
    pos = held_n
    left = held_n
    for item in reversed(holds):
        if left <= 0:
            break
        buf = item[2]
        take = min(left, len(buf))
        if take:
            buf[-take:] = raw[pos - take : pos]
            pos -= take
            left -= take
    if left:
        raise ValueError("gm tail short")
    rest = raw[held_n:]
    if len(rest) > len(current):
        raise ValueError("gm tail chunk")
    current[: len(rest)] = rest


class NetworkResources:
    """iptables rules, nf_conntrack_tcp_be_liberal and the netlink socket.

    Split from the event loop so embedded (thread) and headless (process)
    modes set these up/tear them down identically, and so a crashed
    process's leftovers can be torn down without ever having set them up
    here (see cleanup_network).
    """

    def __init__(self) -> None:
        self.netlink: socket.socket | None = None
        self.liberal_was: str | None = None
        self.active = False

    def setup(self) -> socket.socket:
        if os.geteuid() != 0:
            raise PermissionError("root is required for the splice (NFQUEUE + iptables)")
        if shutil.which("iptables") is None:
            raise RuntimeError("iptables is not available on this host")
        self.liberal_was = set_liberal(True, None)
        self.netlink = open_netlink()
        add_rules()
        self.active = True
        return self.netlink

    def teardown(self) -> None:
        if not self.active:
            return
        del_rules()
        set_liberal(False, self.liberal_was)
        if self.netlink is not None:
            self.netlink.close()
            self.netlink = None
        self.active = False


# --- self-test ---------------------------------------------------------


def _gm_frame() -> bytes:
    """A small init-shaped frame with gmFlag 0 and gmGold 5."""
    from .. import codec

    user = codec.encode_object_raw(
        [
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


def _test_gm_session() -> None:
    """The rule rewrites gmFlag only after the phone SYN, and never gmGold."""
    from .ipc import gm_rule_frame, read_jobs
    from .tcp import _ip_tcp

    frame = _gm_frame()
    quiet = Session()
    quiet.set_gm(1)
    early = _ip_tcp("203.0.113.10", "10.88.0.2", 10029, 40000, 5001, 1, 0x18, frame)
    missed = quiet.collect(1, early, False)
    if len(missed) != 1 or missed[0][1] is not None:
        raise SystemExit("session self-test failed: gmFlag was patched before the handshake")
    session = Session()
    left, right = socket.socketpair()
    try:
        session.clients[right.fileno()] = {"sock": right, "buf": b""}
        rule = gm_rule_frame(0x01020304)
        left.sendall(len(rule).to_bytes(4, "big") + rule)
        read_jobs(session, right)
        if session.gm_s2c_value != 0x01020304 or session.gm_s2c_spec != "gmFlag=16909060" or session.jobs:
            raise SystemExit("session self-test failed: rule frame was queued as a game packet")
        note = left.recv(16)
        if note[4:] != b"ok":
            raise SystemExit(f"session self-test failed: rule reply: {note!r}")
    finally:
        left.close()
        right.close()
    syn = _ip_tcp("10.88.0.2", "203.0.113.10", 40000, 10029, 1000, 0, 0x02, b"")
    session.collect(2, syn, True)
    synack = _ip_tcp("203.0.113.10", "10.88.0.2", 10029, 40000, 5000, 1001, 0x12, b"")
    session.collect(3, synack, False)
    cut = frame.index(b"gmFlag") + len(b"gmFlag") + 3
    first = _ip_tcp("203.0.113.10", "10.88.0.2", 10029, 40000, 5001, 1001, 0x18, frame[:cut])
    second = _ip_tcp("203.0.113.10", "10.88.0.2", 10029, 40000, 5001 + cut, 1001, 0x18, frame[cut:])
    held = session.collect(4, first, False)
    if held:
        raise SystemExit("session self-test failed: split gmFlag was forwarded early")
    done = session.collect(5, second, False)
    if len(done) != 2:
        raise SystemExit(f"session self-test failed: split gmFlag was not released: {len(done)}")
    parts = []
    for decision, original in zip(done, (first, second)):
        packet = decision[1] if decision[1] is not None else original
        parsed = tcp_parts(packet)
        if parsed is None:
            raise SystemExit("session self-test failed: patched segment was not tcp")
        parts.append(parsed[4])
    merged = b"".join(parts)
    if len(merged) != len(frame):
        raise SystemExit(f"session self-test failed: patched length changed: {len(merged)} {len(frame)}")
    found = protocol.StreamDecoder().feed(merged)
    if len(found) != 1:
        raise SystemExit(f"session self-test failed: patched init did not decode: {len(found)}")
    user = found[0]["params"]["user"]
    if user["gmFlag"] != 0x01020304 or user["gmGold"] != 5:
        raise SystemExit(f"session self-test failed: session gm patch: {user}")
    from .tcp import checksum

    if checksum(done[0][1][:20]) != 0 or checksum(done[1][1][:20]) != 0:
        raise SystemExit("session self-test failed: gm checksum")
    session.set_gm(None)
    if session.gm_s2c_value is not None or session.gm_s2c_spec is not None:
        raise SystemExit("session self-test failed: gm rule did not clear")
    _test_gm_text_rule(frame)
    _test_gm_independent_directions(frame)
    _test_gm_cmd_scope()
    _test_gm_presets(frame)


def _s2c_after_syn(session: Session, frame: bytes) -> bytes:
    """Return the server payload after a phone SYN and one full segment."""
    from .tcp import _ip_tcp

    session.collect(2, _ip_tcp("10.88.0.2", "203.0.113.10", 40000, 10029, 1000, 0, 0x02, b""), True)
    session.collect(3, _ip_tcp("203.0.113.10", "10.88.0.2", 10029, 40000, 5000, 1001, 0x12, b""), False)
    packet = _ip_tcp("203.0.113.10", "10.88.0.2", 10029, 40000, 5001, 1001, 0x18, frame)
    done = session.collect(4, packet, False)
    if len(done) != 1:
        raise SystemExit(f"session self-test failed: rule did not release the frame: {len(done)}")
    body = done[0][1] if done[0][1] is not None else packet
    parsed = tcp_parts(body)
    if parsed is None:
        raise SystemExit("session self-test failed: patched segment was not tcp")
    return parsed[4]


def _test_gm_text_rule(frame: bytes) -> None:
    """A text rule needs a direction prefix, is not a game packet, and g.Flag does not rewrite gmGold."""
    from .ipc import gm_rule_text, read_jobs

    session = Session()
    left, right = socket.socketpair()
    try:
        session.clients[right.fileno()] = {"sock": right, "buf": b""}
        rule = gm_rule_text('s2c:name="ab"')
        left.sendall(len(rule).to_bytes(4, "big") + rule)
        read_jobs(session, right)
        if session.gm_s2c_spec != 'name="ab"' or session.gm_s2c_value is not None or session.jobs:
            raise SystemExit("session self-test failed: text rule was queued as a game packet")
        note = left.recv(16)
        if note[4:] != b"ok":
            raise SystemExit(f"session self-test failed: text rule reply: {note!r}")
        bad = gm_rule_text("s2c:gmFlag[=1")
        left.sendall(len(bad).to_bytes(4, "big") + bad)
        read_jobs(session, right)
        err = left.recv(64)
        if not err[4:].startswith(b"err") or session.gm_s2c_spec != 'name="ab"':
            raise SystemExit(f"session self-test failed: bad text rule was armed: {err!r}")
        unprefixed = gm_rule_text("gmFlag=1")
        left.sendall(len(unprefixed).to_bytes(4, "big") + unprefixed)
        read_jobs(session, right)
        err = left.recv(64)
        if not err[4:].startswith(b"err") or session.gm_s2c_spec != 'name="ab"':
            raise SystemExit(f"session self-test failed: rule text without s2c:/c2s: was accepted: {err!r}")
        clear = gm_rule_text(None)
        left.sendall(len(clear).to_bytes(4, "big") + clear)
        read_jobs(session, right)
        if session.gm_s2c_spec is not None or left.recv(16)[4:] != b"ok":
            raise SystemExit("session self-test failed: text rule did not clear")
    finally:
        left.close()
        right.close()
    armed = Session()
    armed.set_gm("s2c:g.Flag=3")
    merged = _s2c_after_syn(armed, frame)
    if len(merged) != len(frame):
        raise SystemExit("session self-test failed: text rule changed the length")
    user = protocol.StreamDecoder().feed(merged)[0]["params"]["user"]
    if user["gmFlag"] != 3 or user["gmGold"] != 5:
        raise SystemExit(f"session self-test failed: g.Flag session patch: {user}")
    raw = Session()
    raw.set_gm("s2c:s/init/INIT/")
    rewritten = _s2c_after_syn(raw, frame)
    if len(rewritten) != len(frame) or b"init" in rewritten or b"INIT" not in rewritten:
        raise SystemExit("session self-test failed: session raw rule")
    found = protocol.StreamDecoder().feed(rewritten)[0]["params"]["user"]
    if found["gmFlag"] != 0 or found["gmGold"] != 5:
        raise SystemExit(f"session self-test failed: raw rule touched an int: {found}")


def _c2s_after_syn(session: Session, frame: bytes) -> bytes:
    """Return the client payload after a phone SYN and one full c2s segment."""
    from .tcp import _ip_tcp

    syn = _ip_tcp("10.88.0.2", "203.0.113.10", 40000, 10029, 1000, 0, 0x02, b"")
    session.collect(2, syn, True)
    session.collect(3, _ip_tcp("203.0.113.10", "10.88.0.2", 10029, 40000, 5000, 1001, 0x12, b""), False)
    packet = _ip_tcp("10.88.0.2", "203.0.113.10", 40000, 10029, 1001, 1001, 0x18, frame)
    done = session.collect(4, packet, True)
    if len(done) != 1:
        raise SystemExit(f"session self-test failed: c2s rule did not release the frame: {len(done)}")
    body = done[0][1] if done[0][1] is not None else packet
    parsed = tcp_parts(body)
    if parsed is None:
        raise SystemExit("session self-test failed: patched c2s segment was not tcp")
    return parsed[4]


def _test_gm_independent_directions(frame: bytes) -> None:
    """Arming s2c and c2s with the same rule text patches each direction independently."""
    session = Session()
    session.set_gm("s2c:gmFlag=7")
    session.set_gm("c2s:gmFlag=7", toward_server=True)
    if session.gm_s2c_spec != "gmFlag=7" or session.gm_c2s_spec != "gmFlag=7":
        raise SystemExit("session self-test failed: arming c2s cleared s2c (or vice versa)")
    s2c_session = Session()
    s2c_session.set_gm("s2c:gmFlag=7")
    s2c_session.set_gm("c2s:gmFlag=7", toward_server=True)
    s2c_out = _s2c_after_syn(s2c_session, frame)
    user = protocol.StreamDecoder().feed(s2c_out)[0]["params"]["user"]
    if user["gmFlag"] != 7:
        raise SystemExit(f"session self-test failed: s2c rule did not apply while c2s was also armed: {user}")
    c2s_session = Session()
    c2s_session.set_gm("s2c:gmFlag=7")
    c2s_session.set_gm("c2s:gmFlag=7", toward_server=True)
    c2s_out = _c2s_after_syn(c2s_session, frame)
    user = protocol.StreamDecoder().feed(c2s_out)[0]["params"]["user"]
    if user["gmFlag"] != 7:
        raise SystemExit(f"session self-test failed: c2s rule did not apply while s2c was also armed: {user}")
    c2s_session.set_gm(None, toward_server=True)
    if c2s_session.gm_c2s_spec is not None or c2s_session.gm_s2c_spec != "gmFlag=7":
        raise SystemExit("session self-test failed: clearing c2s touched s2c")


def _cmd_frame(command: str, flag: int) -> bytes:
    """A CallExtension-shaped frame with one gmFlag field in params, for cmd scoping tests."""
    from .. import codec

    params = codec.encode_object_raw([("gmFlag", 4, flag.to_bytes(4, "big", signed=True))])
    inner = codec.encode_object_raw(
        [
            ("c", 8, codec.encode_utf(command)),
            ("r", 4, (-1).to_bytes(4, "big", signed=True)),
            ("p", 18, params[4:]),
        ]
    )
    return codec.encode_object_raw(
        [
            ("c", 2, bytes([1])),
            ("a", 3, (13).to_bytes(2, "big", signed=True)),
            ("p", 18, inner[4:]),
        ]
    )


def _test_gm_cmd_scope() -> None:
    """cmd= limits a rule to frames whose decoded command matches exactly."""
    matching = _cmd_frame("lw.save.pve.feature", 0)
    other = _cmd_frame("lw.save.pve.record", 0)
    session = Session()
    session.set_gm("s2c:gmFlag=9; cmd=lw.save.pve.feature")
    hit = protocol.StreamDecoder().feed(_s2c_after_syn(session, matching))[0]["params"]["gmFlag"]
    if hit != 9:
        raise SystemExit(f"session self-test failed: cmd= did not patch a matching command: {hit}")
    session2 = Session()
    session2.set_gm("s2c:gmFlag=9; cmd=lw.save.pve.feature")
    miss = protocol.StreamDecoder().feed(_s2c_after_syn(session2, other))[0]["params"]["gmFlag"]
    if miss != 0:
        raise SystemExit(f"session self-test failed: cmd= patched a non-matching command: {miss}")


def _test_gm_presets(frame: bytes) -> None:
    """load_presets reads a file, resolve_rule_text expands "@name", and set_gm uses it to arm a rule."""
    import json
    import tempfile
    from pathlib import Path

    from .. import presets

    if presets.resolve_rule_text("s2c:gmFlag=1") != "s2c:gmFlag=1":
        raise SystemExit("session self-test failed: resolve_rule_text touched non-@ text")
    try:
        presets.resolve_rule_text("@nope-not-a-real-preset")
    except ValueError:
        pass
    else:
        raise SystemExit("session self-test failed: an unknown preset name was accepted")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sfs-rules.json"
        path.write_text(json.dumps({"flag7": "s2c:gmFlag=7"}), encoding="utf-8")
        if presets.load_presets(path) != {"flag7": "s2c:gmFlag=7"}:
            raise SystemExit("session self-test failed: load_presets did not read the file")
        if presets.load_presets(path / "nope") != {}:
            raise SystemExit("session self-test failed: a missing presets file did not return {}")
        original_load = presets.load_presets
        presets.load_presets = lambda p=None: original_load(path)  # type: ignore[assignment]
        try:
            session = Session()
            session.set_gm("@flag7")
            if session.gm_s2c_spec != "gmFlag=7":
                raise SystemExit(f"session self-test failed: @preset resolved to the wrong spec: {session.gm_s2c_spec}")
            out = _s2c_after_syn(session, frame)
        finally:
            presets.load_presets = original_load
    user = protocol.StreamDecoder().feed(out)[0]["params"]["user"]
    if user["gmFlag"] != 7:
        raise SystemExit(f"session self-test failed: @preset did not arm the saved rule: {user}")


def _test_embedded_transmit() -> None:
    """transmit_embedded delivers a job to the in-memory Session and reports its ok."""
    import time

    session = Session()

    def complete_soon() -> None:
        time.sleep(0.01)
        with session.lock:
            if session.jobs:
                job = session.jobs.popleft()
                job.sink.send_ok()

    worker = threading.Thread(target=complete_soon, daemon=True)
    worker.start()
    result = transmit_embedded(session, [b"abc"], timeout=2)
    worker.join(timeout=2)
    if result != "ok":
        raise SystemExit(f"session self-test failed: transmit_embedded: {result!r}")


def self_test() -> None:
    """Run core.py's own sub-tests: the splice logic and the gm rule."""
    _test_gm_session()
    _test_embedded_transmit()
