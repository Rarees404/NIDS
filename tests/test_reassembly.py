"""Offline byte-stream and datagram reconstruction."""
from __future__ import annotations

import pytest
from scapy.all import DNS, DNSQR, IP, IPv6, IPv6ExtHdrFragment, UDP, fragment

from pynids.engine import DetectionEngine
from pynids.flow.reassembly import IPFragments, TCPStreams
from pynids.health import FailureCounts
from pynids.intel.threat_intel import ThreatIntel
from pynids.sniffer import decode_frame
from tests.conftest import make_meta


def seg(seq, data=b"", flags=0x18, ts=100):
    return dict(make_meta(payload=data, tcp_flags=flags, timestamp=ts), tcp_seq=seq)


def sensor():
    ti = ThreatIntel()
    ti.add_domain("listed.example", "test", "HIGH", "test")
    return DetectionEngine({}, intel=ti)


def datagram(v6=False):
    dns = UDP(sport=58585, dport=53) / DNS(qd=DNSQR(qname="listed.example"))
    if v6:
        ip = IPv6(src="2001:db8::1", dst="2001:db8::2")
        data = bytes(ip / dns)[40:]
        chunks = [ip / IPv6ExtHdrFragment(id=9, nh=17, offset=i//8, m=int(i+16 < len(data))) /
                  data[i:i+16] for i in range(0, len(data), 16)]
    else:
        ip = IP(src="10.0.0.1", dst="10.0.0.2")
        chunks = fragment(ip / dns, fragsize=16)
    return [decode_frame(bytes(f), "Raw", 100.0) for f in chunks]


@pytest.mark.parametrize("v6", [False, True])
def test_fragments_in_reverse_duplicate_and_observers(v6):
    engine = sensor()
    seen = []
    engine.add_packet_observer(lambda meta, l7, ctx: seen.append(l7))
    parts = datagram(v6)
    assert not engine.process_packet(parts[-1])
    for part in reversed(parts[1:]):
        assert not engine.process_packet(part)
    alert, = engine.process_packet(parts[0])
    assert alert.evidence["ip_fragments"] == len(parts)
    assert alert.evidence["query_name"] == "listed.example"
    assert engine.stats["reassembly"]["ip_completed"] == 1
    assert len(seen) == len(parts) + 1 and sum("dns" in layer for layer in seen) == 1
    assert engine.stats["reassembly"]["ip_buffered_bytes"] == 0


def test_conflicting_fragments_discarded_and_state_bounded():
    failures = FailureCounts()
    assembler = IPFragments(failures, limit=1, timeout=1)
    first = datagram()[0]
    assembler.feed(first)
    assembler.feed(dict(first, payload_bytes=b"x" * 16))
    assert assembler.buffered == 0
    assembler.feed(first)
    assembler.feed(dict(first, interface="different"))
    assembler.prune(102)
    assert not assembler.pending
    assert failures.snapshot()["totals"] == {
        "IP fragments conflict": 1, "IP fragments expired": 1, "IP fragments evicted": 1,
    }


def test_wraparound_overlap_fin_and_gap_fill():
    streams = TCPStreams(FailureCounts())
    streams.feed(seg(0xfffffffc, flags=2))
    assert not streams.feed(seg(1, b"ef", flags=17))["payload_bytes"]
    assert streams.feed(seg(0xfffffffd, b"ab"))["payload_bytes"] == b"ab"
    last = streams.feed(seg(0xfffffffe, b"bcde"))
    assert last["payload_bytes"] == b"cdef"
    assert last["tcp_flags"] & 1 and not streams.directions and not streams.buffered


def test_no_cross_interface_or_cross_session_join():
    streams = TCPStreams(FailureCounts())
    streams.feed(seg(10, flags=2))
    streams.feed(seg(13, b"later"))
    assert streams.feed(dict(seg(11, b"ab"), interface="lo"))["payload_bytes"] == b"ab"
    streams.feed(seg(100, flags=2))
    assert streams.feed(seg(101, b"ab"))["payload_bytes"] == b"ab"
    assert not streams.buffered


def test_long_burst_beyond_a_hole_is_one_range_and_duplicates_are_free():
    failures = FailureCounts()
    streams = TCPStreams(failures, budget=256)
    streams.feed(seg(100, flags=2))
    for i in range(256):
        assert not streams.feed(seg(102+i, bytes([i])))["payload_bytes"]
    assert streams.feed(seg(102, b"\x00"))["tcp_retransmit"]
    assert streams.buffered == 256
    assert streams.feed(seg(101, b"h"))["payload_bytes"] == b"h" + bytes(range(256))
    assert streams.buffered == 0 and not failures.snapshot()["totals"]


def test_each_reassembly_limit_has_a_separate_counter():
    streams = TCPStreams(FailureCounts(), budget=128)
    streams.feed(seg(100, flags=2))
    streams.feed(seg(101 + (1 << 20), b"x"))
    streams.feed(seg(100, flags=2))
    streams.feed(seg(102, b"x" * 129))
    streams.budget = 1024
    streams.feed(seg(100, flags=2))
    for i in range(129):
        streams.feed(seg(102 + 2*i, b"x"))
    assert streams.limits == {"ranges": 1, "distance": 1, "memory": 1}
    assert not streams.buffered


def test_tcp_memory_bound_timeout_and_conflict():
    failures = FailureCounts()
    streams = TCPStreams(failures, timeout=5, budget=10)
    streams.feed(seg(10, flags=2))
    streams.feed(seg(13, b"abc"))
    streams.feed(seg(14, b"z"))
    assert not streams.buffered
    streams.feed(seg(10, flags=2))
    streams.feed(seg(13, b"x"*11))
    assert not streams.buffered
    streams.feed(seg(10, flags=2))
    streams.feed(seg(13, b"z"))
    streams.prune(106)
    assert not streams.directions and not streams.buffered
    assert failures.snapshot()["totals"] == {
        "TCP overlap conflict": 1, "TCP reassembly over budget": 1, "TCP gaps abandoned": 2,
    }


def test_reordered_http_uses_contiguous_bytes_once():
    engine = sensor()
    msg = b"GET / HTTP/1.1\r\nHost: listed.example\r\n\r\n"
    engine.process_packet(seg(99, flags=2))
    assert not engine.process_packet(seg(103, msg[3:]))
    assert not engine.process_packet(seg(103, msg[3:]))
    alert, = engine.process_packet(seg(100, msg[:3]))
    assert alert.evidence["reassembled"] and alert.evidence["host"] == "listed.example"
    assert engine.flows()[0]["bytes_out"] == len(msg)
    assert not engine.process_packet(seg(100, msg))
    assert engine.stats["reassembly"]["tcp_retransmits"] == 2


def test_split_tcp_dns_with_two_records():
    engine = sensor()
    def record(name):
        msg = bytes(DNS(qd=DNSQR(qname=name)))
        return len(msg).to_bytes(2, "big") + msg

    payload = record("normal.example") + record("listed.example")
    assert not engine.process_packet(dict(seg(100, payload[:1]), dst_port=53))
    alert, = engine.process_packet(dict(seg(101, payload[1:]), dst_port=53))
    assert alert.evidence["query_name"] == "listed.example"


def test_reordered_tls_with_split_record_header():
    from tests.test_encrypted_sni import client_hello
    hello = client_hello("listed.example")
    msg = b"\x16\x03\x01" + len(hello).to_bytes(2, "big") + hello
    engine = sensor()
    for i, j in [(0, 1), (12, None), (1, 4)]:
        assert not engine.process_packet(dict(seg(100+i, msg[i:j]), dst_port=443))
    alert, = engine.process_packet(dict(seg(104, msg[4:12]), dst_port=443))
    assert alert.evidence["sni"] == "listed.example"
