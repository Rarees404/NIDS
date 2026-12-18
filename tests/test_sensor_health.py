"""Regression tests for coverage, event time and loss reporting. No live traffic."""
from __future__ import annotations

import json
import sqlite3
import threading
from unittest.mock import Mock

import pytest
from click.testing import CliRunner
from scapy.all import DNS, DNSQR, Ether, IP, UDP, conf, wrpcap

from pynids.alerts.manager import AlertManager
from pynids.alerts.model import Alert, AlertType, Severity
from pynids.alerts.outputs.sqlite_out import SQLiteOutput
from pynids.cli import main
from pynids.engine import DetectionEngine
from pynids.health import FailureCounts
from pynids.service import daemon
from pynids.sniffer import sniff_live
from tests.conftest import make_meta


RULE = "rules: [{id: one, match: {dst_port: 80}, threshold: {count: 2, seconds: 60}}]"


@pytest.mark.parametrize("bad", [
    "", "rules: [", "rules: {}", "rules: []", "rules: [42]", None,
    "rules: [{id: one, match: {field: dst_port, op: bogus}}]",
    "rules: [{id: one, match: {field: dst_port, op: eq, vale: 80}}]",
    "rules: [{id: one, match: {dst_port: 80}, enabled: 'false'}]",
    "rules: [{id: one, match: {dst_port: 80}}, {id: one, enabled: false}]",
])
def test_bad_reload_preserves_thresholds_and_recovers(tmp_path, bad):
    path = tmp_path / "main.yaml"
    path.write_text(RULE)
    engine = DetectionEngine({}, rules_path=path)
    assert not engine.process_packet(make_meta(timestamp=100))
    if bad is None:
        path.unlink()
    else:
        path.write_text(bad)
    assert not engine.reload_rules()
    assert engine.stats["reload_rejected"] and engine.rules()["problems"]
    assert [a.rule_id for a in engine.process_packet(make_meta(timestamp=101))] == ["one"]
    path.write_text("rules: [{id: two, match: {dst_port: 80}}]")
    assert engine.reload_rules()
    assert not engine.stats["rule_problems"] and not engine.rules()["reload_rejected"]
    assert [a.rule_id for a in engine.process_packet(make_meta(timestamp=102))] == ["two"]


def test_bad_startup_override_preserves_base_and_optional_removal(tmp_path):
    base, local = tmp_path / "base.yaml", tmp_path / "local.yaml"
    base.write_text("rules: [{id: one, when: {dst_port: 80, payload_contains: hello}}]")
    local.write_text("rules: [{id: one, severity: BROKEN}]")
    engine = DetectionEngine({}, rules_path=[base, local])
    assert engine.stats["rule_problems"] == 1
    assert [a.rule_id for a in engine.process_packet(make_meta(payload=b"hello"))] == ["one"]
    local.write_text("rules: [{id: one, enabled: false}]")
    assert engine.reload_rules() and engine.stats["rules"] == 0
    local.unlink()
    assert engine.reload_rules() and engine.stats["rules"] == 1
    assert not engine.rules()["problems"]


def test_pcap_cli_uses_builtin_signatures_and_capture_time(tmp_path, monkeypatch):
    monkeypatch.setenv("PYNIDS_HOME", str(tmp_path))
    path = tmp_path / "sample.pcap"
    packets = []
    for ts in (1000.25, 1001.25, 1120.25):
        pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
               / IP(src="10.0.0.2", dst="10.0.0.1") / UDP(sport=54001, dport=53)
               / DNS(qd=DNSQR(qname="example.xyz")))
        pkt.time = ts
        packets.append(pkt)
    wrpcap(str(path), packets)
    args = ["pcap", "--file", str(path), "--output", "json"]
    runner = CliRunner()
    result = runner.invoke(main, args)
    assert result.exit_code == 0, result.output
    alerts = [json.loads(line) for line in result.stdout.splitlines()]
    assert [a["timestamp"] for a in alerts if a["rule_id"] == "SIG-REC-002"] == [1000.25, 1120.25]
    disabled = runner.invoke(main, args + ["--rules", "none"])
    assert disabled.exit_code == 0 and "SIG-REC-002" not in disabled.stdout
    missing = runner.invoke(main, args + ["--rules", str(tmp_path / "missing.yaml")])
    assert missing.exit_code and "primary rules file missing" in missing.output


def test_correlation_uses_packet_clock_and_handles_late_events(collector):
    manager = AlertManager(correlation_window=15, correlation_threshold=3)
    manager.register_output(collector)
    for rule, ts in [("A", 1), ("B", 2), ("C", 30), ("D", 32), ("E", 31)]:
        manager.add(Alert(AlertType.SIGNATURE, Severity.HIGH, rule, rule_id=rule,
                          src_ip="10.0.0.1", timestamp=ts))
    corr, = collector.of_type(AlertType.CORRELATION)
    assert corr.timestamp == 32
    assert [v["time"] for v in corr.evidence["chain"]] == [30, 31, 32]


def test_distinct_indicators_and_severity_upgrade_reach_outputs(collector):
    manager = AlertManager()
    manager.register_output(collector)
    for indicator, severity in [("a.example", Severity.MEDIUM), ("a.example", Severity.MEDIUM),
                                ("b.example", Severity.MEDIUM), ("b.example", Severity.HIGH)]:
        manager.add(Alert(AlertType.THREAT_INTEL, severity, "listed name", src_ip="10.0.0.2",
                          dst_ip="10.0.0.1", dst_port=53, protocol="udp",
                          evidence={"matched_indicator": indicator}))
    assert collector.count == 3 and collector.alerts[-1].severity == Severity.HIGH


def test_live_queue_overflow_is_visible_before_shutdown(monkeypatch):
    stop, drained = threading.Event(), threading.Event()
    failures = FailureCounts()

    class Socket:
        def __init__(self, **kwargs):
            self.left = 4

        @staticmethod
        def select(sockets, timeout):
            if sockets[0].left:
                return sockets
            drained.set()
            stop.wait(timeout)
            return []

        def recv_raw(self):
            self.left -= 1
            return Ether, bytes(14), None

        def close(self):
            pass

    def inspect(meta):
        stop.set()
        assert meta["timestamp"] > 0
        assert failures.snapshot()["totals"] == {"capture queue drops": 3}

    monkeypatch.setattr(conf, "L2listen", Socket)
    sniff_live("test", inspect, packet_queue_size=1, on_ready=lambda: drained.wait(2),
               stop_event=stop, failures=failures)


def test_storage_overflow_and_retry(tmp_path):
    failures = FailureCounts()
    path = str(tmp_path / "alerts.sqlite")
    store = SQLiteOutput(path, batch_size=0, max_pending=1, failures=failures)
    store._conn.execute("PRAGMA busy_timeout=1")
    other = sqlite3.connect(path)
    try:
        other.execute("BEGIN IMMEDIATE")
        for msg in ("first", "second"):
            store.emit(Alert(AlertType.SIGNATURE, Severity.HIGH, msg))
        assert store.retrying and failures.snapshot()["totals"] == {"SQLite alerts dropped": 1}
        other.rollback()
        store.flush()
        assert not store.retrying and [row["message"] for row in store.query()] == ["second"]
    finally:
        other.close()
        store.close()


def test_daemon_reports_recovery_and_isolates_bad_packet(tmp_path, monkeypatch):
    monkeypatch.setenv("PYNIDS_HOME", str(tmp_path))
    monkeypatch.setattr(daemon, "make_server", Mock())
    d = daemon.Daemon(daemon.DaemonOptions(no_capture=True, extra={
        "host": {"lan_inventory": False}, "lookups": {"mode": "manual"},
    }))
    d.state = "running"
    d.interfaces = ["test"]
    stop = d.capture_stop
    monkeypatch.setattr(stop, "wait", lambda timeout: stop.set() if len(calls) >= 2 else None)
    calls = []
    warnings = []

    def capture(on_ready, engine_callback, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("test disconnect")
        warnings.append(d.status()["warnings"])
        on_ready()
        warnings.append(d.status()["warnings"])
        engine_callback(None)
        engine_callback(make_meta())
        stop.set()

    monkeypatch.setattr(daemon, "sniff_live", capture)
    try:
        d._capture("test", False, stop)
        status = d.status()
        assert warnings == [["Capture on test is retrying."], []]
        assert status["capture_states"] == {"test": "listening"}
        assert status["packets"] == 2 and len(calls) == 2
        assert status["failure_counts"] == {"packet inspection": 1}
        assert status["warnings"] and len(status["capture_errors"]) == 1
    finally:
        d.alerts.close()


def test_recent_warning_expires_without_losing_totals(monkeypatch):
    clock = Mock(return_value=100)
    monkeypatch.setattr("pynids.health.time.monotonic", clock)
    failures = FailureCounts()
    failures.record("capture queue drops", 3)
    assert failures.snapshot()["recent"] == ["capture queue drops"]
    clock.return_value = 159
    failures.record("capture queue drops", 2)
    assert failures.snapshot()["recent_counts"] == {"capture queue drops": 5}
    clock.return_value = 161
    assert failures.snapshot()["recent_counts"] == {"capture queue drops": 2}
    clock.return_value = 220
    assert failures.snapshot() == {"recent": [], "recent_counts": {}, "totals": {"capture queue drops": 5}}


def test_detector_and_output_failures_do_not_hide_good_alerts(tmp_path, collector):
    path = tmp_path / "rules.yaml"
    path.write_text("rules: [{id: one, match: {dst_port: 80}}]")
    engine = DetectionEngine({}, rules_path=path)
    detector = Mock()
    detector.name = "test"
    detector.analyze.side_effect = ValueError()
    engine.add_detector(detector)
    output = Mock()
    output.emit.side_effect = OSError()
    engine.alert_manager.register_output(output)
    engine.alert_manager.register_output(collector)
    engine.process_packet(make_meta())
    assert collector.count == 1
    assert engine.stats["failures"]["totals"] == {"detector test": 1, "output Mock": 1}
