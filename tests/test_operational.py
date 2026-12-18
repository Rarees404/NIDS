"""Exercise capture statistics, feed availability and database recovery offline."""
import json
import signal
import sqlite3
import struct
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

from pynids.alerts.model import Alert, AlertType, Severity
from pynids.alerts.outputs.sqlite_out import SQLiteOutput
from pynids.health import FailureCounts
from pynids.intel import feeds
from pynids.sniffer import KernelStats


def test_widget_reload_requests_fresh_process_and_normal_stop_does_not():
    from pynids.service.daemon import Daemon

    for signum in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        daemon = object.__new__(Daemon)
        daemon.capture_stop = threading.Event()
        daemon.stop_event = threading.Event()
        daemon._restart_requested = False
        daemon._terminate(signum, None)
        assert daemon.capture_stop.is_set() and daemon.stop_event.is_set()
        assert daemon._restart_requested == (signum == signal.SIGHUP)


def test_linux_counters_reset_on_read_and_survive_reopen():
    counts = FailureCounts()
    sock = SimpleNamespace(ins=SimpleNamespace(family=17, getsockopt=Mock(return_value=struct.pack("II", 20, 2))))
    for _ in range(2):
        kernel = KernelStats(sock, "eth0", counts)
        kernel.sample()
        kernel.sample()
        kernel.sample(final=True)
    stats = counts.kernel_stats()["eth0"]
    assert stats["received"] == 80 and stats["dropped"] == 8
    assert counts.snapshot()["totals"] == {"kernel capture drops": 8}


def test_bpf_counters_cumulative_wrap_and_unavailable():
    sock = SimpleNamespace(bpf_fd=1, get_stats=Mock(side_effect=[
        (0xffffffff, 2), (20, 4), (None, None), (21, 4)]))
    counts = FailureCounts()
    kernel = KernelStats(sock, "en0", counts)
    kernel.sample()
    kernel.sample(final=True)
    row = counts.kernel_stats()["en0"]
    assert row["received"] == 2**32 + 20 and row["dropped"] == 4
    kernel.sample(final=True)
    assert counts.kernel_stats()["en0"]["backend"] == "unavailable"
    kernel.sample(final=True)
    assert counts.kernel_stats()["en0"]["backend"] == "BPF"
    assert counts.snapshot()["totals"] == {"kernel capture drops": 4}


def test_feed_age_failure_and_recovery(tmp_path):
    def status():
        return next(r for r in feeds.feed_status(tmp_path) if r["name"] == "feodo")

    def refresh(body):
        return feeds.update_feeds(tmp_path, ["feodo"], fetch=lambda url, timeout: body)[0]

    assert status()["state"] == "missing"
    assert refresh("192.0.2.1").ok
    path = tmp_path / "feodo.json"
    initial = path.read_bytes()
    assert not refresh("<html>error</html>").ok
    assert path.read_bytes() == initial and status()["refresh_failed"]
    assert status()["state"] == "fresh"
    path.write_text(json.dumps({**json.loads(initial), "fetched": time.time() - 13 * 3600}))
    assert status()["state"] == "stale"
    path.write_text('{"entries": true}')
    assert status()["state"] == "invalid"
    assert refresh("192.0.2.2").ok
    assert not status()["refresh_failed"] and status()["state"] == "fresh"


def test_recover_locked_shutdown_batch_once(tmp_path):
    db = str(tmp_path / "events.db")
    store = SQLiteOutput(db, batch_size=0, busy_timeout_ms=1)
    other = sqlite3.connect(db)
    try:
        other.execute("BEGIN IMMEDIATE")
        for i in range(50):
            store.emit(Alert(AlertType.SIGNATURE, Severity.HIGH, f"test {i}"))
        store.close()
        pending = tmp_path / "events.db.pending"
        assert pending.stat().st_mode & 0o777 == 0o600
        data = pending.read_bytes()
    finally:
        other.close()
    for _ in range(2):
        pending.write_bytes(data)
        restored = SQLiteOutput(db)
        assert len(restored.query()) == 50 and not pending.exists()
        restored.close()


def test_accuracy_dataset():
    from benchmarks.run import accuracy
    result = accuracy()
    assert result["counts"] == {"tp": 6, "tn": 6, "fp": 0, "fn": 0}
    assert all(not case["failures"] for case in result["cases"])


def test_local_dataset_scores_misses_and_false_alarms_separately(tmp_path):
    import pytest
    from scapy.all import Ether, IP, TCP, wrpcap
    from benchmarks.run import accuracy

    manifest = tmp_path / "labels.json"
    labels = []
    for i, port in enumerate((23, 443, 23, 443)):
        name = f"case{i}.pcap"
        wrpcap(str(tmp_path / name), [Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                                      IP(src="10.0.0.5", dst="192.0.2.2") / TCP(dport=port, flags="S")])
        labels.append({"file": name, "expected": "SIG-CRED-002" if i in (0, 3) else None})
    manifest.write_text(json.dumps(labels))
    result = accuracy(dataset=manifest)
    assert result["counts"] == {"tp": 1, "tn": 1, "fp": 1, "fn": 1}
    assert result["precision"] == result["recall"] == 0.5
    manifest.write_text(json.dumps([{"file": "case0.pcap"}]))
    with pytest.raises(ValueError, match="expected"):
        accuracy(dataset=manifest)
