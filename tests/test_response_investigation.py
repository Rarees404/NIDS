"""Defensive response and investigation tests. No real firewall or notification calls."""
import json
import threading
import time
from types import SimpleNamespace

import pytest

from pynids.alerts.allowlist import Allowlist
from pynids.alerts.guide import describe
from pynids.alerts.manager import AlertManager
from pynids.alerts.model import Alert, AlertType, Severity
from pynids.alerts.outputs.sqlite_out import SQLiteOutput
from pynids.engine import DetectionEngine
from pynids.enrich import Enricher
from pynids.intel import feeds
from pynids.intel.threat_intel import ThreatIntel
from pynids.response.notify import NotificationOutput
from pynids.response.pf import AutoBlockPolicy, BlockRefused, PfBlocker
from pynids.service.api import ServiceContext
from pynids.service.live import LiveState
from tests.conftest import make_meta

REMOTE = "93.184.215.14"
LOCAL = "10.0.0.2"


@pytest.fixture
def firewall(tmp_path, monkeypatch):
    monkeypatch.setattr("pynids.response.pf._system_critical_ips", lambda: [])
    calls = []

    def run(args, stdin):
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout="Status: Enabled", stderr="")

    blocker = PfBlocker(tmp_path / "blocks.json", runner=run)
    return blocker, calls


def candidate():
    return Alert(AlertType.THREAT_INTEL, Severity.CRITICAL, "direct IP match",
                 src_ip=LOCAL, dst_ip=REMOTE, dst_port=443, protocol="tcp",
                 context={"remote_ip": REMOTE, "direction": "outbound",
                          "flow": {"initiator": LOCAL, "history": "S"}},
                 evidence={"category": "c2", "matched_indicator": REMOTE + "/32",
                           "feed": "feodo", "feed_fetched": time.time(),
                           "matched_endpoint": "destination"})


def test_packet_to_firewall_and_persisted_bundle(tmp_path, firewall):
    blocker, calls = firewall
    intel = ThreatIntel()
    feeds.update_feeds(tmp_path, ["feodo", "blocklist_de"], fetch=lambda url, timeout: REMOTE + "\n")
    feeds.load_into(intel, tmp_path)
    assert intel.check_ip(REMOTE).source == "feodo"
    mgr, live = AlertManager(), LiveState()
    db = tmp_path / "events.db"
    for output in (AutoBlockPolicy(blocker), live, SQLiteOutput(str(db))):
        mgr.register_output(output)
    engine = DetectionEngine({}, intel=intel, alert_manager=mgr,
                             enricher=Enricher(local_ips=frozenset({LOCAL})))
    alert = engine.process_packet(make_meta(src_ip=LOCAL, dst_ip=REMOTE, dst_port=443, tcp_flags=2))[0]
    mgr.close()
    assert any(cmd[-2:] == ["add", REMOTE] for cmd in calls)
    ctx = ServiceContext(live=LiveState(), token="test", db_path=db, blocker=blocker)
    record = ctx.find_alert(alert.alert_id)
    assert record["src_port"] == 12345 and record["flow_id"]
    assert record["evidence"]["feed"] == "feodo"
    assert record["context"]["response"]["status"] == "blocked"
    assert live.recent_alerts()[0]["context"]["response"] == record["context"]["response"]
    assert ctx.investigation_bundle(record)["current_blocks_for_alert"][0]["ip"] == REMOTE


@pytest.mark.parametrize("change", [
    lambda a: a.evidence.update(matched_indicator="93.184.215.0/24"),
    lambda a: a.evidence.update(matched_indicator="93.184.215.15/32"),
    lambda a: a.evidence.update(matched_indicator="bad.example"),
    lambda a: a.evidence.update(category="tor_exit"),
    lambda a: a.evidence.update(matched_endpoint="source"),
    lambda a: a.evidence.update(feed_fetched=time.time() - 49 * 3600),
    lambda a: a.evidence.update(feed_fetched=None),
    lambda a: a.evidence.clear(),
    lambda a: a.context.update(direction="inbound"),
    lambda a: a.context.update(direction="transit"),
    lambda a: a.context.update(remote_ip="93.184.215.15"),
    lambda a: a.context["flow"].update(initiator=REMOTE),
    lambda a: a.context["flow"].update(history="R"),
    lambda a: setattr(a, "alert_type", AlertType.CORRELATION),
    lambda a: setattr(a, "confidence", 0.9),
    lambda a: setattr(a, "dst_port", 53),
])
def test_review_only(firewall, change):
    blocker, calls = firewall
    alert = candidate()
    change(alert)
    AutoBlockPolicy(blocker, alert_types=["threat_intel", "correlation"]).emit(alert)
    assert not calls and not blocker.list()
    assert alert.context["response"]["status"] == "skipped"
    assert alert.context["response"]["reason"]


def test_simulation_isolated_from_real_ledger(firewall):
    blocker, calls = firewall
    blocker.block(REMOTE, "keep")
    calls.clear()
    dry = PfBlocker(blocker.ledger_path, dry_run=True, runner=blocker._run)
    assert not dry.list()
    alert = candidate()
    AutoBlockPolicy(dry).emit(alert)
    assert alert.context["response"]["status"] == "simulated"
    assert "simulation" in describe(alert.to_dict())["next_steps"][0]
    assert dry.list()[0].simulated and not calls
    assert PfBlocker(blocker.ledger_path, runner=blocker._run).list()[0].reason == "keep"


def test_repeated_match_does_not_extend_manual_block(firewall):
    blocker, calls = firewall
    entry = blocker.block(REMOTE, "manual", ttl=70)
    calls.clear()
    alert = candidate()
    AutoBlockPolicy(blocker).emit(alert)
    assert blocker.list() == [entry] and not calls
    assert alert.context["response"]["status"] == "existing"


def test_expiry_retry_and_changed_protections(firewall):
    blocker, calls = firewall
    blocker.block(REMOTE, "test")
    blocker._protected_ips.add(REMOTE)
    runner = blocker._run
    blocker._run = lambda *a: SimpleNamespace(returncode=1, stderr="temporary error")
    assert blocker.expire() == [] and blocker.is_blocked(REMOTE)
    blocker._run = runner
    assert blocker.expire() == [REMOTE] and not blocker.is_blocked(REMOTE)
    with pytest.raises(BlockRefused):
        blocker.block("::ffff:" + REMOTE, "mapped")


def test_firewall_enable_failure_visible_on_alert(firewall):
    blocker, calls = firewall
    blocker._run = lambda cmd, stdin: SimpleNamespace(returncode=int("-E" in cmd), stdout="", stderr="failed")
    alert = candidate()
    AutoBlockPolicy(blocker).emit(alert)
    assert alert.context["response"]["status"] == "failed"
    assert not blocker.list()


def test_dns_answers_are_not_connections(firewall):
    intel = ThreatIntel()
    intel.add_network(REMOTE, "botnet", "CRITICAL", "test")
    engine = DetectionEngine({}, intel=intel)
    dns = {"query_name": "a.example", "is_response": True, "answers": [
        {"type": "A", "name": "unrelated.example", "data": REMOTE},
        {"type": "A", "name": "edge.example", "data": REMOTE, "ttl": 123},
        {"type": "CNAME", "name": "b.example", "data": "edge.example"},
        {"type": "CNAME", "name": "a.example", "data": "b.example"},
    ]}
    meta = make_meta(src_ip="10.0.0.1", src_port=53, dst_ip=LOCAL, dst_port=50000, protocol="udp")
    alert, = engine._dns_intel(meta, dns)
    assert alert.evidence["alias_chain"] == ["a.example", "b.example", "edge.example"]
    assert alert.evidence["resolved_ip"] == REMOTE and alert.evidence["ttl"] == 123
    assert alert.severity == Severity.MEDIUM
    alert.context.update(remote_ip="10.0.0.1", remote_host="resolver.example")
    rules = Allowlist()
    rules.add(ip="10.0.0.1")
    rules.add(host="resolver.example")
    assert not rules.match(alert)
    rules.add(host="a.example")
    assert rules.match(alert)
    assert "resolver" in describe(alert.to_dict())["meaning"]
    dns["answers"] = dns["answers"][:1]
    assert not engine._dns_intel(meta, dns)
    alert.severity = Severity.CRITICAL
    AutoBlockPolicy(firewall[0]).emit(alert)
    assert not firewall[1]


def test_coalesced_native_banner_ack_fallback_and_pause():
    posted = threading.Event()
    out = NotificationOutput(min_interval=60, poster=lambda *a, **kw: posted.set())
    assert out.poll() is None
    first = candidate()
    out.emit(first)
    assert out.poll()["alert_id"] == first.alert_id
    assert out.poll(first.alert_id) is None
    out.emit(Alert(AlertType.BEHAVIORAL, Severity.HIGH, "review"))
    worst = candidate()
    out.emit(worst)
    out._timer.cancel()
    out._flush()
    banner = out.poll()
    assert banner["alert_id"] == worst.alert_id and "2 new alerts" in banner["title"]
    assert not posted.is_set()
    out._timeout(banner)
    assert posted.wait(1)
    out.close()
    assert out.poll() is None


def test_linked_alerts_and_missing_evidence():
    mgr, live = AlertManager(correlation_threshold=2), LiveState()
    mgr.register_output(live)
    first, second = candidate(), candidate()
    first.rule_id, second.rule_id = "one", "two"
    mgr.add(first)
    mgr.add(second)
    ctx = ServiceContext(live=live, token="test")
    parent = next(a for a in live.recent_alerts() if a["alert_type"] == "correlation")
    parent = json.loads(json.dumps(parent))
    parent["evidence"]["supporting_alerts"] = [{"alert_id": "expired"}]
    bundle = ctx.investigation_bundle(parent)
    assert [a["alert_id"] for a in bundle["related_alerts"]] == [first.alert_id, second.alert_id]
    assert bundle["missing_alert_ids"] == ["expired"]


def test_pausing_discards_native_banner_and_burst():
    posted = threading.Event()
    out = NotificationOutput(min_interval=60, poster=lambda *a, **kw: posted.set())
    out.poll()
    out.emit(candidate())
    pending = out.poll()
    out.emit(candidate())
    out.enabled = False
    out.enabled = True
    out._timeout(pending)
    assert not posted.is_set() and out.poll() is None and out._timer is None
    out.close()


def test_never_block_rechecked_on_restart(firewall):
    blocker, calls = firewall
    blocker.block(REMOTE, "test")
    calls.clear()
    restarted = PfBlocker(blocker.ledger_path, runner=blocker._run, never_block=[REMOTE])
    restarted.sync()
    assert not restarted.list()
    assert not any(REMOTE in args for args in calls)
