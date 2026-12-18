"""Guards for the live measurement, labeled replay and storage fault tests."""
import errno
import os
import queue
import re
import sqlite3
import struct
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from benchmarks.iot23 import labels, match, metrics
from benchmarks.live import difference, snapshot
from benchmarks.recovery import batch, check, crash, page_limit
from pynids.alerts.outputs.sqlite_out import SQLiteOutput
from pynids.darwin_bpf import BufferedBPF
from pynids.health import FailureCounts
from pynids.sniffer import _FrameQueue, _listen


def test_frame_queue_enforces_both_limits_and_releases_capacity():
    frames = _FrameQueue(2, byte_limit=5)
    frames.put_nowait(("Ether", b"abcd", 1))
    with pytest.raises(queue.Full):
        frames.put_nowait(("Ether", b"ef", 2))
    assert frames.get_nowait()[1] == b"abcd"
    frames.put_nowait(("Ether", b"a", 3))
    frames.put_nowait(("Ether", b"b", 4))
    with pytest.raises(queue.Full):
        frames.put_nowait(("Ether", b"c", 5))
    assert frames.buffered == 2 and frames.peak == 2


@pytest.mark.parametrize("expression", [
    r"prefix(?:ab|cd)+suffix", r"(one|two)?needle", r"x{0,3}end", r"ab|xyz",
    r"(?i:upper)case", r"^xy.*?end$", r"\x00abc\.", r"(?=first)first",
    r"(?<!abc)name", r"(abc)\1", r"foo(?:bar)?", r"[^x]+", r"\b[a-z]+\b",
])
def test_payload_prefilter_matches_regex_even_across_segments(expression):
    from pynids.detection.signature import _Packet, _compile_leaf

    predicate = _compile_leaf("payload_bytes", "regex", expression)
    for data in (b"", b"PREFIXcdabSUFFIX", b"needle", b"xxend", b"xyz", b"uppercase", b"XYend",
                 b"\x00ABC.", b"first", b"name", b"abcabc", b"foo", bytes(range(256))):
        expected = re.search(expression, data.decode("latin-1"), re.I) is not None
        assert predicate(_Packet({"payload_bytes": data}, {}, None)) == expected
        assert predicate(_Packet({"payload_bytes": data[1:]}, {}, None, window=data)) == expected


def test_large_darwin_batch_uses_record_alignment_without_recursion(monkeypatch):
    sock = object.__new__(BufferedBPF)
    sock.bpf_fd, sock.layer = 12, "Ether"
    sock._pos = sock._end = 0
    sock._data = bytearray(524288)
    frame = b"a"*61
    record = struct.pack("=IIIIH", 11, 500000, len(frame), 80, 18) + frame + b"\0"
    data = record*5000

    def read(fd, buffers):
        assert fd == 12 and len(buffers[0]) == 524288
        buffers[0][:len(data)] = data
        return len(data)

    monkeypatch.setattr(os, "readv", read)
    for _ in range(5000):
        assert sock.recv_raw() == ("Ether", frame, 11.5)
    assert not sock.buffered_frames()
    sock._end += 1
    with pytest.raises(OSError, match="Short BPF"):
        sock.recv_raw()


def test_buffer_fallback_retains_capture_filter(monkeypatch):
    def listen(**options):
        return options

    listen.__module__ = "scapy.arch.bpf.supersocket"
    monkeypatch.setattr("pynids.sniffer.sys.platform", "darwin")
    with patch("pynids.darwin_bpf.BufferedBPF", side_effect=OSError("unsupported")):
        assert _listen(SimpleNamespace(L2listen=listen), "en0", "ip") == {"iface": "en0", "filter": "ip"}


def reading(ts, received, dropped, queue=0, backend="BPF"):
    return {"interfaces": ["en0"], "state": "running", "uptime": ts,
            "capture_states": {"en0": "listening"},
            "failure_counts": {"capture queue drops": queue},
            "kernel": {"en0": dict(backend=backend, received=received, dropped=dropped, sampled_at=ts)}}


def test_loss_is_interval_only_and_idle_is_unknown():
    first = snapshot(reading(10, 100, 8), 11)
    last = snapshot(reading(20, 200, 9, 3), 21)
    assert difference(first, last) == {
        "interfaces": {"en0": dict(received=100, dropped=1, drop_percent=1, seconds=10)},
        "queue_drops": 3,
    }
    idle = snapshot(reading(30, 200, 9, 3), 31)
    assert difference(last, idle)["interfaces"]["en0"]["drop_percent"] is None
    with pytest.raises(ValueError):
        difference(last, first)
    with pytest.raises(ValueError):
        difference(first, snapshot(reading(30, 1, 0), 31))
    with pytest.raises(ValueError):
        snapshot(reading(10, 10, 0), 100)
    with pytest.raises(ValueError):
        snapshot(reading(10, 10, 0, backend="unavailable"), 10)


def test_bidirectional_labels_time_and_ambiguity(tmp_path):
    log = tmp_path / "test.log"
    row = "{} id 192.0.2.1 80 192.0.2.2 49000 tcp - 1 0 0 SF - - 0 - 1 1 1 1 -   {}\n"
    log.write_text(row.format(10, "Malicious C&C") + row.format(12, "benign -") +
                   row.format(12.5, "Malicious C&C"))
    index, skipped = labels(log)
    reply = dict(protocol="tcp", src_ip="192.0.2.2", src_port=49000, dst_ip="192.0.2.1", dst_port=80)
    assert skipped == 0
    assert match(index, dict(reply, timestamp=11)).malicious
    assert not match(index, dict(reply, timestamp=12)).malicious
    assert match(index, dict(reply, timestamp=12.8)) is None
    assert match(index, dict(reply, timestamp=14)) is None
    assert metrics(dict(tp=0, fp=0, tn=5, fn=0))["recall"] is None


def test_sqlite_full_then_replay(tmp_path):
    assert page_limit(tmp_path)["recovered"] == 110


@pytest.mark.parametrize("stage", ["committed", "buffered", "critical", "locked"])
def test_writer_termination(tmp_path, stage):
    result = crash(tmp_path, stage)
    assert result["recovered"] == (100 if stage == "buffered" else 125)


def test_spool_failure_preserves_previous_snapshot_and_retries(tmp_path):
    path = tmp_path / "events.db"
    failures = FailureCounts()
    store = SQLiteOutput(str(path), busy_timeout_ms=1, failures=failures)
    other = sqlite3.connect(path)
    try:
        other.execute("BEGIN IMMEDIATE")
        batch(store, 0, 3)
        store.flush()
        snapshot_file = tmp_path / "events.db.pending"
        previous = snapshot_file.read_bytes()
        files = set(tmp_path.iterdir())
        batch(store, 3, 5)
        with patch("os.fsync", side_effect=OSError(errno.ENOSPC, "volume full")):
            store.flush()
        assert snapshot_file.read_bytes() == previous
        assert set(tmp_path.iterdir()) == files
        assert failures.snapshot()["totals"] == {"SQLite recovery write": 1}
        other.rollback()
        store.flush()
        assert not store.retrying and not snapshot_file.exists()
    finally:
        other.close()
        store.close()
    check(path, 8)
