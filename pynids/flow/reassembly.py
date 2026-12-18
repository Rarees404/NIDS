"""Per-engine, bounded IP datagram and TCP byte-stream reconstruction."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from itertools import count
import time
from typing import Optional

from ..health import FailureCounts
from ..sniffer import decode_frame


@dataclass
class _Datagram:
    started: float
    parts: dict = field(default_factory=dict)
    header: bytes = b""
    size: int = 0
    end: Optional[int] = None


class IPFragments:
    """Hold only incomplete datagrams. Discard ambiguous overlaps as a unit."""

    def __init__(self, failures: FailureCounts, limit=1024, timeout=30, budget=8 << 20):
        self.failures = failures
        self.limit, self.timeout, self.budget = limit, timeout, budget
        self.pending = OrderedDict()
        self.buffered = self.completed = 0

    def _remove(self, key, reason=None):
        self.buffered -= self.pending.pop(key).size
        if reason:
            self.failures.record("IP fragments " + reason)

    def prune(self, now):
        while self.pending:
            key = next(iter(self.pending))
            if now - self.pending[key].started <= self.timeout:
                break
            self._remove(key, "expired")

    def feed(self, meta: dict) -> Optional[dict]:
        version, ident, proto, offset, more, header = meta["fragment"]
        data = meta["payload_bytes"]
        now = meta.get("timestamp")
        if now is None:
            now = time.time()
        self.prune(now)
        key = (meta.get("interface"), meta.get("vlans"), meta["src_ip"], meta["dst_ip"],
               version, ident, proto)
        if key not in self.pending:
            if len(self.pending) >= self.limit:
                self._remove(next(iter(self.pending)), "evicted")
            self.pending[key] = _Datagram(now)
        item = self.pending[key]
        end = offset + len(data)
        if (not data or end > 65535 or (more and len(data) % 8) or len(header) > 2048
                or (item.end is not None and (end > item.end or (not more and end != item.end)))):
            self._remove(key, "invalid")
            return None
        for start, (part, continues) in item.parts.items():
            if start == offset and part == data and continues == more:
                return None
            if (start < end and start + len(part) > offset) or (not more and start >= end):
                self._remove(key, "conflict")
                return None
        if len(item.parts) >= 128 or self.buffered + len(data) > self.budget:
            self._remove(key, "over budget")
            return None
        if not offset:
            item.header = header
        if not more:
            item.end = end
        item.parts[offset] = data, more
        item.size += len(data)
        self.buffered += len(data)
        if item.end != item.size or not item.header:
            return None

        self._remove(key)
        head = bytearray(item.header)
        length = len(head) + item.size - (40 if version == 6 else 0)
        if length > 65535:
            self.failures.record("IP fragments invalid")
            return None
        pos = 2 if version == 4 else 4
        head[pos:pos + 2] = length.to_bytes(2, "big")
        body = b"".join(item.parts[k][0] for k in sorted(item.parts))
        # Internal decode only. Never write the synthetic header to the recorder.
        packet = decode_frame(bytes(head) + body, "Raw", now)
        if packet.get("fragment") or packet.get("malformed") or not packet.get("protocol"):
            self.failures.record("IP fragments invalid")
            return None
        for name in ("interface", "vlans", "src_mac", "dst_mac", "packet_len"):
            if name in meta:
                packet[name] = meta[name]
        packet["ip_fragments"] = len(item.parts)
        self.completed += 1
        return packet


_MASK = 0xFFFFFFFF
_IDS = count()


@dataclass
class _Direction:
    next_seq: int
    updated: float
    syn: Optional[int] = None
    token: int = field(default_factory=_IDS.__next__)
    # Positions are unwrapped relative to next_seq, including across 2^32.
    waiting: list = field(default_factory=list)
    fin: Optional[int] = None


class TCPStreams:
    """Release consecutive bytes once, in order, independently in each direction."""

    def __init__(self, failures: FailureCounts, limit=8192, timeout=300, budget=16 << 20):
        self.failures = failures
        self.limit, self.timeout, self.budget = limit, timeout, budget
        self.directions = OrderedDict()
        self.buffered = self.reordered = self.retransmits = 0
        self.limits = {"ranges": 0, "distance": 0, "memory": 0}

    def _remove(self, key):
        state = self.directions.pop(key, None)
        if state and state.waiting:
            self.buffered -= sum(len(data) for _, data in state.waiting)
            self.failures.record("TCP gaps abandoned")

    def prune(self, now):
        while self.directions:
            key = next(iter(self.directions))
            if now - self.directions[key].updated <= self.timeout:
                break
            self._remove(key)

    def feed(self, meta: dict) -> dict:
        src = meta.get("src_ip"), meta.get("src_port")
        dst = meta.get("dst_ip"), meta.get("dst_port")
        scope = meta.get("interface"), meta.get("vlans")
        key = scope, src, dst
        flags = meta.get("tcp_flags", 0)
        seq = meta["tcp_seq"]
        data = meta.get("payload_bytes") or b""
        now = meta.get("timestamp")
        if now is None:
            now = time.time()
        syn, fin = bool(flags & 2), bool(flags & 1)
        if flags & 4:
            self._remove(key)
            self._remove((scope, dst, src))
            return meta
        state = self.directions.get(key)
        if state and (now - state.updated > self.timeout or (syn and state.syn != seq)):
            self._remove(key)
            state = None
        if state is None:
            if not syn and not data:
                return meta
            if syn and not flags & 16:
                self._remove((scope, dst, src))
            if len(self.directions) >= self.limit:
                self._remove(next(iter(self.directions)))
            state = _Direction(seq + int(syn), now, syn=seq if syn else None)
            self.directions[key] = state
        self.directions.move_to_end(key)
        state.updated = now
        # A fresh identity isolates application buffers from connection reuse.
        meta["stream_id"] = state.token
        if not data and not fin:
            return meta
        delta = ((seq + int(syn) - state.next_seq + (1 << 31)) & _MASK) - (1 << 31)
        start = state.next_seq + delta
        end = start + len(data)
        if fin:
            state.fin = end
        if delta < 0:
            data = data[-delta:]
            start = state.next_seq
            if not data:
                self.retransmits += 1
                meta["tcp_retransmit"] = True

        # Common case avoids allocating a segment queue.
        if start == state.next_seq and not state.waiting:
            if delta < 0:
                meta["payload_bytes"] = data
                meta["tcp_seq"] = start & _MASK
            state.next_seq += len(data)
        else:
            if data:
                for pos, part in state.waiting:
                    lo, hi = max(start, pos), min(end, pos + len(part))
                    if lo < hi and data[lo-start:hi-start] != part[lo-pos:hi-pos]:
                        self._remove(key)
                        self.failures.record("TCP overlap conflict")
                        meta["payload_bytes"] = b""
                        return meta
                    if pos <= start and end <= pos + len(part):
                        meta["tcp_retransmit"] = True
                        self.retransmits += 1
                        data = b""
                        break
                if data:
                    # Bytes arriving in sequence beyond a hole form one range.
                    # Bound disjoint ranges, not the number of captured frames.
                    tail = state.waiting[0] if state.waiting else None
                    append = tail is not None and tail[0] + len(tail[1]) == start
                    if start > state.next_seq:
                        reason = None
                        if end - state.next_seq > 1 << 20:
                            reason = "distance"
                        elif self.buffered + len(data) > self.budget:
                            reason = "memory"
                        elif not append and len(state.waiting) >= 128:
                            reason = "ranges"
                        if reason:
                            self.limits[reason] += 1
                            self._remove(key)
                            self.failures.record("TCP reassembly over budget")
                            meta["payload_bytes"] = b""
                            return meta
                    if append:
                        tail[1].extend(data)
                    else:
                        state.waiting.append((start, bytearray(data)))
                        state.waiting.sort(key=lambda pair: pair[0], reverse=True)
                    self.buffered += len(data)
            chunks = []
            meta["tcp_seq"] = state.next_seq & _MASK
            while state.waiting and state.waiting[-1][0] <= state.next_seq:
                pos, part = state.waiting.pop()
                self.buffered -= len(part)
                fresh = part[state.next_seq - pos:]
                if fresh:
                    chunks.append(fresh)
                    state.next_seq += len(fresh)
            meta["payload_bytes"] = b"".join(chunks)
            if len(chunks) > 1:
                self.reordered += 1
                meta["tcp_reassembled"] = True
        if state.fin is not None and state.next_seq >= state.fin:
            meta["tcp_flags"] = flags | 1
            self._remove(key)
        elif fin:
            meta["tcp_flags"] = flags & ~1
        return meta
