"""Regression cases for periodic connections and the evidence shown to operators."""
import json
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from pynids.alerts.guide import CHECK, HARMLESS, describe
from pynids.alerts.manager import AlertManager
from pynids.alerts.model import Alert, AlertType, Severity
from pynids.detection.behavioral import BeaconingDetector
from pynids.detection.heartbeat import HeartbeatDetector
from pynids.detection.hostrisk import C2Correlator
from pynids.detection.stealth import BeaconDetector, WebSocketDetector
from pynids.engine import DetectionEngine
from pynids.service.live import LiveState
from tests.conftest import make_meta


CLIENT, SERVER = "10.0.0.5", "45.33.32.156"


def packet(ts, reply=False, size=32, seq=0, flags=0x18):
    endpoints = (SERVER, CLIENT, 443, 52000) if reply else (CLIENT, SERVER, 52000, 443)
    return dict(make_meta(*endpoints, payload=b"X" * size, tcp_flags=flags, timestamp=ts),
                tcp_seq=seq, interface="en0")


def exchanges(count=8, period=40, handshake=True, server_first=False, size=32):
    if handshake:
        yield packet(998, False, 0, 100, 2)
        yield packet(999, True, 0, 200, 0x12)
    for i in range(count):
        for j, reply in enumerate((server_first, not server_first)):
            yield packet(1000 + i * period + j * 0.1, reply, size, (201 if reply else 101) + i * size)


def detect(packets, cfg=None, **options):
    engine = DetectionEngine(cfg or {}, **options)
    result = [a for p in packets for a in engine.process_packet(p) if a.rule_id == HeartbeatDetector.RULE]
    assert not engine.stats["failures"]["totals"]
    return result


@pytest.mark.parametrize("server_first", [False, True])
def test_one_connection_both_exchange_orders(server_first):
    alert, = detect(exchanges(20, server_first=server_first))
    assert alert.severity == Severity.MEDIUM
    assert (alert.src_ip, alert.dst_ip, alert.dst_port) == (CLIENT, SERVER, 443)
    assert alert.evidence["intervals_seconds"] == [40] * 7
    assert alert.evidence["sent_bytes"] == [32] * 8
    assert alert.evidence["handshake_seen"] is True
    assert "XXXX" not in json.dumps(alert.to_dict())
    assert describe(alert.to_dict())["verdict"] == CHECK


def test_midstream_is_informational_and_thresholds_work():
    alert, = detect(exchanges(handshake=False))
    assert alert.severity == Severity.LOW
    assert describe(alert.to_dict())["verdict"] == HARMLESS
    assert not detect(exchanges(), {"behavioral": {"heartbeat_min_pairs": 0}})
    assert not detect(exchanges(), {"behavioral": {"heartbeat_min_pairs": 9}})
    assert not detect(exchanges(12, 15))
    assert detect(exchanges(13, 15))[0].evidence["sample_count"] == 13


def test_incomplete_or_irregular_exchanges():
    assert not detect(p for p in exchanges() if p["src_ip"] == CLIENT)
    assert not detect(exchanges(size=0))
    assert not detect(exchanges(size=400))
    frames = list(exchanges())
    frames[6]["timestamp"] += 12
    frames[7]["timestamp"] += 12
    assert not detect(frames)
    frames = list(exchanges())
    frames[8]["interface"] = frames[9]["interface"] = "en1"
    assert not detect(frames)
    frames = list(exchanges())
    frames.insert(8, packet(1099, False, 0, 197, 4))
    assert not detect(frames)


def test_retransmits_do_not_add_pairs():
    frames = list(exchanges(7))
    frames.extend(dict(p, timestamp=p["timestamp"] + 40) for p in frames[-2:])
    assert not detect(frames)


def test_owner_change_and_channel_limits():
    class Enricher:
        def packet_context(self, meta, layer7):
            return {"exe": "/one" if meta["timestamp"] < 1110 else "/two"}

    assert not detect(exchanges(), enricher=Enricher())
    detector = HeartbeatDetector(max_channels=2)
    for i in range(3):
        flow = SimpleNamespace(protocol="tcp", flow_id=str(i), src_ip=CLIENT, src_port=52000,
                               dst_ip=SERVER, dst_port=443, start_time=1000, last_seen=1000+i)
        list(detector.analyze(packet(1000+i), {}, flow))
    assert len(detector._channels) == 2
    detector.prune(1500)
    assert not detector._channels


@pytest.mark.parametrize("field", ["app", "protocol", "interface", "vlans"])
def test_connection_series_separate_by_owner_and_transport(field):
    detector = BeaconingDetector(min_connections=6)
    for i in range(6):
        meta = packet(1000 + i * 40)
        ctx = {"app": "first"}
        if i % 2:
            if field == "app":
                ctx["app"] = "second"
            else:
                meta[field] = {"protocol": "udp", "interface": "en1", "vlans": (10,)}[field]
        assert not list(detector.analyze(meta, {"context": ctx}, None))


def event(rule=HeartbeatDetector.RULE, app="Test", client=CLIENT, when=1000, severity=Severity.MEDIUM,
          intel=False, tags=None):
    if tags is None:
        tags = ["beaconing", "heartbeat"] if rule == HeartbeatDetector.RULE else []
    return Alert(AlertType.THREAT_INTEL if intel else AlertType.BEHAVIORAL, severity, "Test",
                 src_ip=client, dst_ip=SERVER, dst_port=443, protocol="tcp", timestamp=when,
                 rule_id=rule, context={"app": app, "remote_ip": SERVER}, tags=tags,
                 evidence={"period_seconds": 40, "hostname_known": False})


def test_independent_evidence_and_supporting_alerts():
    results = []
    corr = C2Correlator(results.append)
    timer = event()
    corr.emit(timer)
    corr.emit(event("HOST-NEW-PROGRAM"))
    corr.emit(event("HOST-PROCESS-RISK", app="Other"))
    corr.emit(event("HOST-PROCESS-RISK", client="10.0.0.6"))
    assert not results
    risk = event("HOST-PROCESS-RISK", when=1001)
    corr.emit(risk)
    corr.emit(timer)
    likely, = results
    assert likely.severity == Severity.CRITICAL
    assert likely.timestamp == 1001
    assert likely.dst_port == 443
    assert {timer.alert_id, risk.alert_id} <= {x["alert_id"] for x in likely.evidence["supporting_alerts"]}
    assert likely.confidence == 0.8
    assert event().dedup_key != event(app="Other").dedup_key
    assert not AlertManager()._correlates(timer)


def test_expiration_and_weak_signals():
    results = []
    corr = C2Correlator(results.append, window=30)
    corr.emit(event(severity=Severity.LOW))
    corr.emit(event("HOST-PROCESS-RISK"))
    corr.emit(event(when=1031))
    for tag in ("ja3", "dns", "inbound_probe"):
        corr.emit(event("INTEL", when=1032, intel=True, tags=[tag]))
    lookup = event("INTEL-REPUTATION", when=1032, intel=True, tags=["reputation"])
    lookup.evidence.update(indicator_type="domain", indicator="test.example")
    corr.emit(lookup)
    inbound = event("INTEL", when=1032, intel=True)
    inbound.context.update(flow={"initiator": SERVER})
    corr.emit(inbound)
    assert not results
    corr.emit(event("INTEL", when=1033, intel=True))
    assert len(results) == 1
    corr = C2Correlator(results.append, infra_tags=lambda ip: ["c2"])
    corr.emit(event("INTEL", intel=True))
    assert len(results) == 1


def test_data_after_alert_and_cli(monkeypatch):
    from pynids import cli_service

    live = LiveState()
    timer = event()
    live.emit(timer)
    before, = live.detections()["callbacks"]
    for p in [packet(1010), packet(1011, True, 12), dict(packet(1012), tcp_retransmit=True),
              packet(1013, size=0), dict(packet(1014), dst_port=444)]:
        live.observe_packet(p, {}, timer.context)
    live.observe_packet(packet(1015), {}, {"app": "Other"})
    critical = event(C2Correlator.RULE, severity=Severity.CRITICAL)
    live.emit(critical)
    row, = live.detections()["callbacks"]
    assert before["last_data"] is None
    assert (row["bytes_out"], row["bytes_in"], row["count"]) == (32, 12, 2)
    assert row["correlated"] and row["alert_id"] == critical.alert_id
    assert row["period"] == 40 and row["last_data"]

    class Client:
        def get(self, route):
            assert route == "/api/detections"
            return live.detections()

    monkeypatch.setattr(cli_service, "_client", Client)
    runner = CliRunner()
    result = runner.invoke(cli_service.main, ["callbacks", "--json"])
    assert result.exit_code == 0 and json.loads(result.output) == [row]
    assert runner.invoke(cli_service.main, ["callbacks"]).exit_code == 0


@pytest.mark.parametrize("detector", [WebSocketDetector(), BeaconDetector()])
def test_no_query_in_connection_telemetry(detector):
    http = {"uri": "/status?session=private-value#fragment", "websocket_upgrade": True, "beacon_suspect": True}
    alert, = detector.analyze(packet(1000), {"http": http}, None)
    assert alert.evidence["path"] == "/status"
    assert "private-value" not in json.dumps(alert.to_dict())
