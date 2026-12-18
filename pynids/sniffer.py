"""
Packet capture layer for PyNIDS.

Provides two capture modes:

- **Live capture** straight from the link-layer listen socket (BPF on
  macOS, ``AF_PACKET`` on Linux).  Frames are read as raw bytes and decoded
  by :func:`decode_frame`, a small ``struct``-based Ethernet/IP/TCP/UDP
  parser, so no Scapy packet objects are built on the hot path.

- **PCAP replay** via Scapy's :class:`~scapy.utils.PcapReader`, reading
  packets sequentially from a PCAP/PCAPNG file.

Both modes produce the same normalised *meta* dictionary consumed by the
engine.

Why not let Scapy dissect?  Besides being ~5× slower, Scapy decodes the
protocols it knows (DNS, mDNS, NTP, NetBIOS/SMB …) into its own layers and
leaves no ``Raw`` payload behind, so the engine's own dissector — DNS
tunnelling, malicious-domain intel, DNS trackers, hostname learning — would
never see those payloads.

Meta dictionary keys
--------------------
``timestamp``      float  — Unix epoch of packet capture time
``protocol``       str    — 'tcp', 'udp', 'icmp', 'icmpv6', 'other'
``src_ip``         str    — Source IP (v4 or v6)
``dst_ip``         str    — Destination IP (v4 or v6)
``src_port``       int    — Source TCP/UDP port (None for ICMP)
``dst_port``       int    — Destination TCP/UDP port (None for ICMP)
``tcp_flags``      int    — Bitmask of TCP flags (0 for non-TCP)
``payload_bytes``  bytes  — Application-layer payload (may be empty)
``ip_ttl``         int    — IP TTL / Hop Limit
``ip_tos``         int    — IP TOS / DSCP byte
``packet_len``     int    — Total captured packet length in bytes
``tcp_seq``        int    — TCP sequence number (TCP only)
``src_mac``        str    — Ethernet source address (Ethernet frames only)
``dst_mac``        str    — Ethernet destination address
``icmp_type``      int    — ICMP / ICMPv6 type (``icmp_code`` likewise)
``ra_lifetime``    int    — Router lifetime of an IPv6 router advertisement
``arp``            dict   — For ARP frames (``protocol`` is ``'arp'``, no IPs or
                            ports): ``op`` ('request' | 'reply'), ``sender_mac``,
                            ``sender_ip``, ``target_mac``, ``target_ip``
``malformed``      bool   — Present (True) when a header was invalid; the
                            packet's other fields are then left empty
"""
from __future__ import annotations

import logging
import queue
import socket
import struct
import sys
import threading
import time
from typing import Any, Callable, Dict, Optional

from .health import FailureCounts

logger = logging.getLogger(__name__)

_U16 = struct.Struct("!H")
_U32 = struct.Struct("!I")
_PORTS = struct.Struct("!HH")
_inet_ntoa = socket.inet_ntoa


def _ntop6(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, raw)


# ---------------------------------------------------------------------------
# Frame decoding
# ---------------------------------------------------------------------------

# Link layers by the Scapy class name a listen socket reports, mapped to the
# fixed header length in front of the IP header (None = Ethernet, parsed).
_LINK_OFFSETS = {
    "Ether": None,
    "Loopback": 4,      # DLT_NULL: 4-byte address family (lo0, utun on macOS)
    "LoopbackOpenBSD": 4,
    "CookedLinux": 16,  # Linux "any" pseudo-interface
    "CookedLinuxV2": 20,
    "IP": 0,
    "IPv6": 0,
    "Raw": 0,           # DLT_RAW
}

_IPV6_EXT_HEADERS = frozenset({0, 43, 60})  # hop-by-hop, routing, destination options
_IPV6_AH = 51
_IPV6_FRAGMENT = 44
_IPV6_MAX_EXT_HEADERS = 16


class _Malformed(ValueError):
    """A header field that no valid packet can carry (e.g. IPv4 IHL < 5)."""


def _empty_meta(ts: float, length: int) -> Dict[str, Any]:
    return {
        "timestamp": ts,
        "protocol": None,
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "tcp_flags": 0,
        "payload_bytes": b"",
        "ip_ttl": None,
        "ip_tos": None,
        "packet_len": length,
    }


def decode_frame(frame: bytes, link: str = "Ether", ts: float = 0.0) -> Dict[str, Any]:
    """
    Decode one captured frame into a *meta* dict.

    Args:
        frame: The raw bytes as captured, starting at the link-layer header.
        link:  Scapy class name of the link layer (``Ether``, ``Loopback`` …).
        ts:    Capture timestamp.

    Non-IP frames (ARP, LLDP …) and truncated packets come back with the
    fields that could not be read left as ``None``.
    """
    meta = _empty_meta(ts, len(frame))
    try:
        offset = _LINK_OFFSETS.get(link, 0)
        if offset is None:  # Ethernet, possibly VLAN-tagged
            offset = 14
            ethertype = _U16.unpack_from(frame, 12)[0]
            while ethertype in (0x8100, 0x88A8, 0x9100):
                if offset > 42:
                    raise _Malformed("excessive VLAN nesting")
                meta["vlans"] = meta.get("vlans", ()) + (_U16.unpack_from(frame, offset)[0] & 4095,)
                ethertype = _U16.unpack_from(frame, offset + 2)[0]
                offset += 4
            meta["dst_mac"] = frame[0:6].hex(":")
            meta["src_mac"] = frame[6:12].hex(":")
            if ethertype == 0x0806:
                _decode_arp(frame, offset, meta)
                return meta
            if ethertype not in (0x0800, 0x86DD):
                return meta
        _decode_ip(frame, offset, meta)
    except _Malformed:
        meta = _empty_meta(ts, len(frame))
        meta["malformed"] = True
    except (struct.error, IndexError, ValueError, OSError):
        pass  # truncated: keep whatever was decoded
    return meta


def _decode_arp(frame: bytes, o: int, meta: Dict[str, Any]) -> None:
    """IPv4-over-Ethernet ARP.  The addresses go under ``meta['arp']``, not into
    ``src_ip`` / ``dst_ip``: an ARP frame is not an IP conversation."""
    htype, ptype = _U16.unpack_from(frame, o)[0], _U16.unpack_from(frame, o + 2)[0]
    if htype != 1 or ptype != 0x0800 or frame[o + 4] != 6 or frame[o + 5] != 4 or len(frame) < o + 28:
        return
    op = _U16.unpack_from(frame, o + 6)[0]
    meta["protocol"] = "arp"
    meta["arp"] = {
        "op": {1: "request", 2: "reply"}.get(op, str(op)),
        "sender_mac": frame[o + 8:o + 14].hex(":"),
        "sender_ip": _inet_ntoa(frame[o + 14:o + 18]),
        "target_mac": frame[o + 18:o + 24].hex(":"),
        "target_ip": _inet_ntoa(frame[o + 24:o + 28]),
    }


def _decode_ip(frame: bytes, o: int, meta: Dict[str, Any]) -> None:
    version = frame[o] >> 4
    if version == 4:
        ihl = (frame[o] & 0x0F) * 4
        if ihl < 20:
            raise _Malformed("IPv4 IHL < 5")
        total = _U16.unpack_from(frame, o + 2)[0]
        fragment = _U16.unpack_from(frame, o + 6)[0]
        meta["ip_tos"] = frame[o + 1]
        meta["ip_ttl"] = frame[o + 8]
        proto = frame[o + 9]
        meta["src_ip"] = _inet_ntoa(frame[o + 12:o + 16])
        meta["dst_ip"] = _inet_ntoa(frame[o + 16:o + 20])
        # The IP total length excludes Ethernet padding; TSO-offloaded
        # outbound packets can report 0, so fall back to the capture.
        end = o + total if total >= ihl else len(frame)
        l4 = o + ihl
        if fragment & 0x3FFF:
            if total < ihl or end > len(frame):
                raise _Malformed("truncated fragment")
            header = bytearray(frame[o:l4])
            header[6:8] = bytes(2)
            meta["fragment"] = (4, _U16.unpack_from(frame, o + 4)[0], proto,
                                (fragment & 0x1FFF) * 8, bool(fragment & 0x2000), bytes(header))
            meta["protocol"] = "other"
            meta["payload_bytes"] = frame[l4:end]
            return
    elif version == 6:
        meta["ip_tos"] = ((frame[o] & 0x0F) << 4) | (frame[o + 1] >> 4)
        payload_len = _U16.unpack_from(frame, o + 4)[0]
        proto = frame[o + 6]
        meta["ip_ttl"] = frame[o + 7]
        meta["src_ip"] = _ntop6(frame[o + 8:o + 24])
        meta["dst_ip"] = _ntop6(frame[o + 24:o + 40])
        l4 = o + 40
        end = l4 + payload_len if payload_len else len(frame)
        next_field = o + 6
        # Walk the extension-header chain; options may follow a fragment header.
        for _ in range(_IPV6_MAX_EXT_HEADERS):
            if proto in _IPV6_EXT_HEADERS:
                next_field = l4
                proto, l4 = frame[l4], l4 + (frame[l4 + 1] + 1) * 8
            elif proto == _IPV6_AH:  # length in 4-octet units, minus 2
                next_field = l4
                proto, l4 = frame[l4], l4 + (frame[l4 + 1] + 2) * 4
            elif proto == _IPV6_FRAGMENT:
                if not payload_len or l4 + 8 > end or end > len(frame):
                    raise _Malformed("truncated fragment")
                fragment = _U16.unpack_from(frame, l4 + 2)[0]
                frag_id = _U32.unpack_from(frame, l4 + 4)[0]
                header = bytearray(frame[o:l4])
                header[next_field - o] = frame[l4]
                next_field = l4
                proto, l4 = frame[l4], l4 + 8
                if fragment & 0xFFF9:
                    meta["fragment"] = (6, frag_id, proto, fragment & 0xFFF8,
                                        bool(fragment & 1), bytes(header))
                    meta["protocol"] = "other"
                    meta["payload_bytes"] = frame[l4:end]
                    return
            else:
                break
        else:
            raise _Malformed("IPv6 extension-header chain too long")
    else:
        return

    if proto == 6:
        meta["protocol"] = "tcp"
        meta["src_port"], meta["dst_port"] = _PORTS.unpack_from(frame, l4)
        meta["tcp_seq"] = _U32.unpack_from(frame, l4 + 4)[0]
        data_offset = (frame[l4 + 12] >> 4) * 4
        if data_offset < 20:
            raise _Malformed("TCP data offset < 5")
        meta["tcp_flags"] = ((frame[l4 + 12] & 0x01) << 8) | frame[l4 + 13]
        meta["payload_bytes"] = frame[l4 + data_offset:end]
    elif proto == 17:
        meta["protocol"] = "udp"
        meta["src_port"], meta["dst_port"] = _PORTS.unpack_from(frame, l4)
        meta["payload_bytes"] = frame[l4 + 8:end]
    elif proto == 1:
        meta["protocol"] = "icmp"
        meta["icmp_type"], meta["icmp_code"] = frame[l4], frame[l4 + 1]
        if frame[l4] in (0, 8):  # echo reply / request carry data
            meta["payload_bytes"] = frame[l4 + 8:end]
    elif proto == 58:
        meta["icmp_type"], meta["icmp_code"] = frame[l4], frame[l4 + 1]
        if frame[l4] == 128:
            meta["protocol"] = "icmpv6"
            meta["payload_bytes"] = frame[l4 + 8:end]
        else:
            # Neighbour discovery and the rest: typed, but not a conversation.
            meta["protocol"] = "other"
            if frame[l4] == 134:  # router advertisement
                meta["ra_lifetime"] = _U16.unpack_from(frame, l4 + 6)[0]
    else:
        meta["protocol"] = "other"


def packet_to_meta(pkt) -> Dict[str, Any]:
    """
    Build a *meta* dict from a Scapy packet (PCAP replay, tests).

    The packet is re-read from its raw bytes so replay sees exactly what
    live capture sees, including payloads Scapy decoded into its own layers.
    """
    return decode_frame(bytes(pkt), type(pkt).__name__, float(getattr(pkt, "time", 0.0)))


# ---------------------------------------------------------------------------
# Live capture
# ---------------------------------------------------------------------------

RawCallback = Callable[[bytes, float, int], None]


class KernelStats:
    """Sample the capture socket itself. Never substitute interface-wide counters."""

    def __init__(self, sock, iface: str, failures: FailureCounts):
        self.sock, self.iface, self.failures = sock, iface, failures
        self.previous = (0, 0)
        self.due = 0.0

    def sample(self, final=False):
        now = time.monotonic()
        if not final and now < self.due:
            return False
        self.due = now + 2
        try:
            if hasattr(self.sock, "bpf_fd") and hasattr(self.sock, "get_stats"):
                # Scapy BPF exposes cumulative unsigned 32-bit BIOCGSTATS.
                current = self.sock.get_stats()
                received, dropped = ((n - old) & 0xFFFFFFFF
                                     for n, old in zip(current, self.previous))
                self.previous = current
                backend = "BPF"
            else:
                # Linux PACKET_STATISTICS resets both counters on every read.
                raw = self.sock.ins
                if raw.family != getattr(socket, "AF_PACKET", 17):
                    raise ValueError("unsupported socket")
                received, dropped = struct.unpack_from("=II", raw.getsockopt(263, 6, 12))
                backend = "AF_PACKET"
            self.failures.kernel_sample(self.iface, backend, received, dropped,
                                        buffer_size=getattr(self.sock, "buffer_size", None))
        except (AttributeError, OSError, TypeError, ValueError, struct.error):
            self.failures.kernel_sample(self.iface, "unavailable")
            self.due = now + 30
        return True


def _linktype(cls: Any) -> int:
    from scapy.config import conf
    return conf.l2types.layer2num.get(cls, 1)


def _listen(conf, iface, expression):
    if sys.platform == "darwin" and getattr(conf.L2listen, "__module__", "") == "scapy.arch.bpf.supersocket":
        from .darwin_bpf import BufferedBPF
        try:
            return BufferedBPF(iface, expression)
        except (OSError, ImportError, AttributeError, KeyError) as exc:
            logger.warning("Buffered BPF unavailable on %s, using Scapy: %s", iface, exc)
    return conf.L2listen(iface=iface, filter=expression)


class _FrameQueue(queue.Queue):
    """Bound bursts by frame count and captured bytes. Queue holds its mutex here."""

    def __init__(self, capacity, byte_limit=32 << 20):
        super().__init__(maxsize=capacity)
        self.byte_limit = byte_limit
        self.buffered = self.peak = 0

    def _put(self, item):
        size = len(item[1])
        if self.buffered + size > self.byte_limit:
            raise queue.Full
        super()._put(item)
        self.buffered += size
        self.peak = max(self.peak, self._qsize())

    def _get(self):
        item = super()._get()
        self.buffered -= len(item[1])
        return item


def sniff_live(
    iface: str,
    engine_callback: Callable[[Dict[str, Any]], None],
    bpf_filter: Optional[str] = None,
    packet_queue_size: int = 32_768,
    raw_callback: Optional[RawCallback] = None,
    stop_event: Optional[threading.Event] = None,
    on_ready: Optional[Callable[[], None]] = None,
    failures: Optional[FailureCounts] = None,
    drain_on_stop: bool = False,
) -> None:
    """
    Capture packets from *iface* and call *engine_callback* for each.

    Blocks until *stop_event* is set (or :class:`KeyboardInterrupt`).  A
    reader thread drains the capture socket into a bounded queue so bursts
    never stall the kernel buffer while the engine is busy; this thread
    decodes frames and runs the engine.

    Args:
        iface:            Network interface name (e.g. ``en0``, ``eth0``).
        engine_callback:  Function called with each packet's meta dict.
        bpf_filter:       Optional BPF capture filter string.
        packet_queue_size: Frame limit, also bounded to 32 MiB per interface.
        raw_callback:     Optional ``(frame, timestamp, linktype)`` hook
                          (used to record PCAPs for later decryption).
        stop_event:       Optional event that ends the capture when set.
        on_ready:         Called once the socket is open and the reader started.
        failures:         Optional session counters for queue and recorder loss.
        drain_on_stop:    Finish processing queued frames after a timed benchmark.

    Raises:
        OSError: if the interface cannot be opened or disappears.
    """
    import scapy.all  # noqa: F401 — registers the platform capture sockets on conf
    from scapy.config import conf

    stop = stop_event or threading.Event()
    done = threading.Event()  # ends the reader even if the engine raised
    sock = _listen(conf, iface, bpf_filter or None)
    pkt_queue = _FrameQueue(packet_queue_size)
    reader_error: list = []
    dropped = 0
    link_names: Dict[Any, str] = {}

    def _reader() -> None:
        nonlocal dropped
        select = type(sock).select
        buffered = getattr(sock, "buffered_frames", None)
        kernel = KernelStats(sock, iface, failures) if failures is not None else None
        try:
            while not (stop.is_set() or done.is_set()):
                if kernel and kernel.sample():
                    failures.queue_sample(iface, pkt_queue.qsize(), pkt_queue.peak)
                if not select([sock], 0.5):
                    continue
                while True:
                    cls, frame, ts = sock.recv_raw()
                    if frame is None:
                        break
                    ts = ts or time.time()
                    if raw_callback is not None:
                        try:
                            raw_callback(frame, ts, _linktype(cls))
                        except Exception as exc:  # noqa: BLE001 — recording must never stop capture
                            if failures is not None:
                                failures.record("PCAP recording")
                            logger.debug("raw_callback failed: %s", exc)
                    link = link_names.get(cls)
                    if link is None:
                        link = link_names[cls] = cls.__name__ if cls else "Raw"
                    try:
                        pkt_queue.put_nowait((link, frame, ts))
                    except queue.Full:
                        dropped += 1
                        if failures is not None:
                            failures.record("capture queue drops")
                        if dropped == 1 or dropped % 1000 == 0:
                            logger.warning("Packet queue full — %d packets dropped so far", dropped)
                    if buffered is None or not buffered():
                        break
        except Exception as exc:  # noqa: BLE001 — surfaced to the caller below
            reader_error.append(exc)
        finally:
            if kernel:
                kernel.sample(final=True)
                failures.queue_sample(iface, pkt_queue.qsize(), pkt_queue.peak)

    reader = threading.Thread(target=_reader, name=f"bpf-{iface}", daemon=True)
    reader.start()
    logger.info("Live capture started on %s (filter: %r)", iface, bpf_filter or "none")

    try:
        if on_ready is not None:
            on_ready()
        while not stop.is_set() or (drain_on_stop and (reader.is_alive() or not pkt_queue.empty())):
            try:
                link, frame, ts = pkt_queue.get(timeout=0.2)
            except queue.Empty:
                if not reader.is_alive():
                    if stop.is_set() and not reader_error:
                        break
                    err = reader_error[0] if reader_error else None
                    raise OSError(f"capture on {iface} stopped unexpectedly: {err}")
                continue
            meta = decode_frame(frame, link, ts)
            meta["interface"] = iface
            engine_callback(meta)
    except KeyboardInterrupt:
        logger.info("Capture interrupted — stopping sniffer")
    finally:
        done.set()
        reader.join(timeout=2)
        try:
            sock.close()
        except Exception:  # noqa: BLE001
            pass
        if dropped:
            logger.warning("Total packets dropped due to full queue: %d", dropped)


# ---------------------------------------------------------------------------
# PCAP replay
# ---------------------------------------------------------------------------

def replay_pcap(
    pcap_path: str,
    engine_callback: Callable[[Dict[str, Any]], None],
) -> int:
    """
    Replay packets from *pcap_path*, calling *engine_callback* for each.

    Args:
        pcap_path:        Path to a PCAP or PCAPNG file.
        engine_callback:  Function called with each packet's meta dict.

    Returns:
        The total number of packets processed.
    """
    from scapy.utils import PcapReader

    count = 0
    reader = PcapReader(pcap_path)
    try:
        for pkt in reader:
            engine_callback(packet_to_meta(pkt))
            count += 1
    finally:
        reader.close()
    logger.info("PCAP replay complete: %d packets from %s", count, pcap_path)
    return count
