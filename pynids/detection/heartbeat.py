"""Periodic small exchanges inside an established outbound TCP connection."""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from statistics import median
from typing import Optional

from .base import BaseDetector
from ..alerts.model import Alert, AlertType, Severity
from ..flow.tracker import Flow
from ..protocols.stealth import classify_ip


@dataclass
class _Channel:
    opened: float
    last: float
    pairs: deque
    owner: Optional[str]
    streams: dict = field(default_factory=dict)
    pending: Optional[tuple] = None
    reported: bool = False


class HeartbeatDetector(BaseDetector):
    """Track only timestamps and byte counts. A timer alone is a review signal."""

    name = "tcp_heartbeat"
    RULE = "BEHAVIOR-TCP-HEARTBEAT"
    MAX_GAP = 300
    PAIR_SECONDS = 3

    def __init__(self, min_pairs=8, max_channels=8192):
        self.min_pairs = max(6, min(int(min_pairs), 32))
        self.max_channels = max(1, int(max_channels))
        self._channels = OrderedDict()

    def prune(self, now):
        while self._channels:
            key = next(iter(self._channels))
            if now - self._channels[key].last <= self.MAX_GAP + self.PAIR_SECONDS:
                break
            self._channels.popitem(last=False)

    def analyze(self, meta: dict, layer7: dict, flow: Optional[Flow]):
        if flow is None or flow.protocol != "tcp":
            return
        flags = meta.get("tcp_flags") or 0
        size = len(meta.get("payload_bytes") or b"")
        if not size and not flags & 7:
            return
        key = (meta.get("interface"), meta.get("vlans"), flow.flow_id)
        if flags & 7:  # SYN, FIN or RST starts or ends a session
            self._channels.pop(key, None)
            return
        if meta.get("tcp_retransmit"):
            return
        ctx = layer7.get("context") or {}
        if (not 2 <= size <= 256 or ctx.get("system_process")
                or meta.get("tcp_reassembled") or flow.dst_port in (53, 853)):
            self._channels.pop(key, None)
            return
        client = meta.get("src_ip") == flow.src_ip and meta.get("src_port") == flow.src_port
        if (classify_ip(flow.dst_ip) != "public" or ctx.get("direction") == "local" or
                (classify_ip(flow.src_ip) != "private" and
                 ctx.get("direction") != ("outbound" if client else "inbound"))):
            return

        ts = flow.last_seen
        ch = self._channels.get(key)
        stream = meta.get("stream_id")
        owner = ctx.get("exe") or ctx.get("app")
        if (ch is None or ch.opened != flow.start_time or ch.owner != owner
                or not 0 <= ts - ch.last <= self.MAX_GAP + self.PAIR_SECONDS
                or ch.streams.get(client, stream) != stream):
            # At the shortest interval (15s) the observation needs 13 pairs
            # to cover three minutes, even with a lower configured minimum.
            ch = _Channel(flow.start_time, ts, deque(maxlen=max(13, self.min_pairs)), owner)
            self._channels[key] = ch
            if len(self._channels) > self.max_channels:
                self._channels.popitem(last=False)
        self._channels.move_to_end(key)
        ch.streams[client] = stream
        ch.last = ts
        if ch.reported:
            return
        prev = ch.pending
        if prev is None or prev[0] == client or ts - prev[1] > self.PAIR_SECONDS:
            if prev is not None:
                ch.pairs.clear()
            ch.pending = (client, ts, size)
            return
        ch.pending = None
        # Either peer may start the exchange. Keep byte counts in client order.
        sent, received = (size, prev[2]) if client else (prev[2], size)
        if ch.pairs and prev[1] - ch.pairs[-1][0] < 15:
            ch.pairs.clear()
        ch.pairs.append((prev[1], sent, received))
        if len(ch.pairs) < self.min_pairs or prev[1] - ch.pairs[0][0] < 180:
            return

        while len(ch.pairs) > self.min_pairs and prev[1] - ch.pairs[1][0] >= 180:
            ch.pairs.popleft()
        times, uploads, replies = zip(*ch.pairs)
        gaps = [b - a for a, b in zip(times, times[1:])]
        period = median(gaps)
        if period > self.MAX_GAP or any(abs(g - period) > period * 0.12 for g in gaps):
            return
        for sizes in (uploads, replies):
            if max(sizes) - min(sizes) > max(2, median(sizes) * 0.2):
                return

        ch.reported = True
        # A connection first seen midstream can be an ordinary device's
        # keepalive. Without the handshake we cannot confirm who started it.
        handshake = "S" in flow.history and "h" in flow.history and not flow.initiator_inferred
        host = ctx.get("remote_host")
        verified = bool(host and not ctx.get("remote_host_unverified") and ctx.get("remote_ip") == flow.dst_ip)
        # Normalize the alert to the initiator even when a reply completed the pair.
        context = {"direction": "outbound" if ctx.get("direction") in ("inbound", "outbound")
                   else "transit", "remote_ip": flow.dst_ip}
        if ctx.get("remote_ip") != flow.dst_ip:
            context.update(remote_host=None, remote_host_unverified=False)
        yield Alert(
            AlertType.BEHAVIORAL, Severity.MEDIUM if handshake else Severity.LOW,
            f"{ctx.get('app') or flow.src_ip} exchanged small messages with "
            f"{flow.dst_ip}:{flow.dst_port} about every {period:.1f}s on one TCP connection",
            src_ip=flow.src_ip, src_port=flow.src_port, dst_ip=flow.dst_ip, dst_port=flow.dst_port,
            protocol="tcp", rule_id=self.RULE, tags=["beaconing", "heartbeat", "c2"],
            mitre_technique="T1071", confidence=0.65 if handshake else 0.35, context=context, timestamp=ts,
            evidence={
                "sample_count": len(times), "period_seconds": round(period, 2),
                "intervals_seconds": [round(g, 2) for g in gaps],
                "first_exchange": times[0], "last_exchange": times[-1],
                "sent_bytes": list(uploads), "received_bytes": list(replies),
                "hostname_known": verified,
                "handshake_seen": handshake,
            },
        )
