"""Offline case-level accuracy and timed decoder/engine/SQLite load measurements."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import resource
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

import psutil
from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, fragment

from pynids.alerts.manager import AlertManager
from pynids.alerts.model import Severity
from pynids.alerts.outputs.sqlite_out import SQLiteOutput
from pynids.engine import BUILTIN_RULES, DetectionEngine
from pynids.intel.threat_intel import ThreatIntel
from pynids.sniffer import decode_frame, replay_pcap

SAMPLES = {
    "dns.cap": "041eeb6f98bb398f1ee8b09651b5b5a84f6a62639f95bf226f9e7b77355d9f28",
    "http.cap": "25a72bdf10339f2c29916920c8b9501d294923108de8f29b19aba7cc001ab60d",
    "v6-http.cap": "8e40db7c7918d8efd4a554bf596017325e6d8b53cef940b4bc2e2d9b9000f6d9",
}


def engine(manager=None):
    intel = ThreatIntel()
    intel.add_domain("listed.example", "test", "HIGH", "offline fixture")
    intel.add_network("192.0.2.77/32", "test", "HIGH", "offline fixture")
    return DetectionEngine({}, rules_path=BUILTIN_RULES, intel=intel, alert_manager=manager)


def frame(packet):
    return bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / packet)


def cases():
    ip = IP(src="10.0.0.5", dst="192.0.2.2")
    for host in ("listed.example", "normal.example"):
        expected = "detector:threat_intel" if host == "listed.example" else None
        dns = ip / UDP(sport=58321, dport=53) / DNS(qd=DNSQR(qname=host))
        yield "DNS " + host, expected, [frame(dns)]
        yield "fragmented DNS " + host, expected, [frame(f) for f in reversed(fragment(dns, fragsize=16))]
        head = b"GET /index HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n"
        syn = frame(ip / TCP(sport=53218, dport=80, seq=99, flags="S"))
        chunks = [frame(ip / TCP(sport=53218, dport=80, seq=100+i, flags="PA") / head[i:j])
                  for i, j in [(0, 2), (2, 25), (25, None)]]
        yield "HTTP " + host, expected, [syn] + chunks
        yield "reordered HTTP " + host, expected, [syn, chunks[2], chunks[0], chunks[0], chunks[1]]
    for port in (23, 443):
        yield f"TCP {port}", "SIG-CRED-002" if port == 23 else None, [frame(ip / TCP(dport=port, flags="S"))]
    for dst in ("192.0.2.77", "192.0.2.78"):
        packet = IP(src="10.0.0.5", dst=dst) / UDP(sport=55000, dport=123) / bytes(48)
        yield "UDP " + dst, "detector:threat_intel" if dst.endswith(".77") else None, [frame(packet)]


def _check_digest(path, expected):
    digest = hashlib.sha256()
    with path.open("rb") as capture:
        for chunk in iter(lambda: capture.read(1 << 20), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"Unexpected sample digest for {path.name}")


def _dataset(manifest):
    records = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(records, list) or not records:
        raise ValueError("Expected a non-empty JSON list of labeled captures")
    seen = set()
    for row in records:
        if not isinstance(row, dict) or "expected" not in row or not isinstance(row.get("file"), str):
            raise ValueError("Each case requires file and expected")
        expected = row["expected"]
        if expected is not None and (not isinstance(expected, str) or not expected.strip()):
            raise ValueError("Expected a detection ID or null")
        path = (manifest.parent / row["file"]).resolve()
        if not path.is_relative_to(manifest.parent.resolve()) or path in seen or not path.is_file():
            raise ValueError("Each capture must be a distinct local file inside the dataset directory")
        seen.add(path)
        if "sha256" in row:
            _check_digest(path, row["sha256"])
        yield row["file"], expected, path


def accuracy(samples=None, dataset=None):
    rows = []
    inputs = list(_dataset(dataset)) if dataset is not None else list(cases())
    if samples:
        if dataset is not None:
            raise ValueError("Score public and local datasets separately")
        for name, digest in SAMPLES.items():
            path = Path(samples) / name
            _check_digest(path, digest)
            inputs.append((name, None, path))
    for label, expected, source in inputs:
        # Local captures should not match the artificial test indicators.
        sensor = DetectionEngine({}, rules_path=BUILTIN_RULES) if dataset is not None else engine()
        observed = set()

        def inspect(meta):
            for alert in sensor.process_packet(meta):
                if alert.severity >= Severity.MEDIUM:
                    observed.add(alert.detection_id)

        if isinstance(source, Path):
            if not replay_pcap(str(source), inspect):
                raise ValueError(f"Empty capture: {label}")
        else:
            for i, packet in enumerate(source):
                inspect(decode_frame(packet, ts=1000 + i / 100))
        result = ("tp" if expected in observed else "fn") if expected else ("fp" if observed else "tn")
        rows.append(dict(case=label, expected=expected, observed=sorted(observed), result=result,
                         packets=sensor.stats["packets_processed"], failures=sensor.stats["failures"]["totals"]))
    counts = {key: sum(row["result"] == key for row in rows) for key in ("tp", "tn", "fp", "fn")}
    tp = counts["tp"]
    return dict(counts=counts, precision=tp / max(1, tp + counts["fp"]),
                recall=tp / max(1, tp + counts["fn"]), cases=rows)


def load(seconds):
    # Pre-encode a rotating population. One in 32 DNS transactions matches
    # a local test indicator. Exercise non-empty ACK and HTTP traffic too.
    packets = []
    for i in range(512):
        ip = IP(src=f"10.0.0.{1+i%200}", dst="192.0.2.2")
        if i % 4 == 0:
            name = "listed.example" if i % 32 == 0 else "normal.example"
            pkt = ip / UDP(sport=53000+i, dport=53) / DNS(qd=DNSQR(qname=name))
        else:
            pkt = ip / TCP(sport=53000+i, dport=80, flags="PA" if i % 4 == 1 else "A")
            if i % 4 == 1:
                pkt = pkt / b"GET / HTTP/1.1\r\nHost: normal.example\r\n\r\n"
        packets.append(frame(pkt))
    with tempfile.TemporaryDirectory() as folder:
        path = str(Path(folder) / "load.db")
        manager = AlertManager(dedup_window=0)
        store = SQLiteOutput(path, batch_size=100, busy_timeout_ms=100, failures=manager.failures)
        manager.register_output(store)
        sensor = engine(manager)
        n = 0
        start = time.monotonic()
        intervals = []
        samples = []
        process = psutil.Process()
        last, previous = start, 0
        while time.monotonic() - start < seconds:
            for raw in packets:
                meta = decode_frame(raw, ts=1700000000 + n / 10000)
                if meta["protocol"] == "tcp":
                    meta["tcp_seq"] = (n // 512) * len(meta["payload_bytes"])
                sensor.process_packet(meta)
                n += 1
            now = time.monotonic()
            if now - last >= 10:
                intervals.append(round((n-previous)/(now-last)))
                samples.append(dict(seconds=round(now-start, 2), packets=n,
                                    rss_mib=round(process.memory_info().rss / 1048576, 1),
                                    storage_mib=round(sum(p.stat().st_size for p in Path(folder).glob("load.db*")) / 1048576, 1),
                                    dropped=store.dropped, retrying=store.retrying))
                last, previous = now, n
        manager.close()
        elapsed = time.monotonic() - start
        conn = sqlite3.connect(path)
        written = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        hits = conn.execute("SELECT COUNT(*) FROM alerts WHERE alert_type='threat_intel'").fetchone()[0]
        conn.close()
        return dict(seconds=round(elapsed, 2), packets=n, packets_per_second=round(n/elapsed),
                    ten_second_pps=intervals, samples=samples, emitted=manager.total_emitted, stored=written,
                    expected_intel=n//32, stored_intel=hits, sqlite_integrity=integrity,
                    failures=sensor.stats["failures"]["totals"], dropped=store.dropped,
                    peak_rss_mib=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss /
                                       (1048576 if sys.platform == "darwin" else 1024), 1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--samples", type=Path, help="Include the pinned Wireshark samples")
    group.add_argument("--dataset", type=Path, help="Score only the labeled local capture manifest")
    parser.add_argument("--seconds", type=float, default=0)
    args = parser.parse_args()
    result = {"system": platform.system(), "arch": platform.machine(), "python": platform.python_version(),
              "accuracy": accuracy(args.samples, args.dataset)}
    ok = all(row["result"] in ("tp", "tn") and not row["failures"] for row in result["accuracy"]["cases"])
    if args.seconds > 0:
        stats = result["load"] = load(args.seconds)
        ok &= (stats["emitted"] == stats["stored"] and not stats["dropped"] and not stats["failures"]
               and stats["sqlite_integrity"] == "ok" and stats["stored_intel"] == stats["expected_intel"])
    print(json.dumps(result, indent=2))
    sys.exit(0 if ok else 1)
