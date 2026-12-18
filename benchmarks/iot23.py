"""Passive replay of IoT-23 Ethernet PCAPs with their independent Zeek labels."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from scapy.utils import RawPcapReader

from pynids.alerts.model import Severity
from pynids.engine import BUILTIN_RULES, DetectionEngine
from pynids.sniffer import decode_frame


@dataclass
class Flow:
    start: float
    end: float
    malicious: bool
    category: str
    seen: bool = False
    flagged: bool = False


def key(proto, a, sport, b, dport):
    return (proto, *sorted(((a, sport), (b, dport))))


def labels(path):
    index = defaultdict(list)
    skipped = 0
    with path.open(encoding="utf-8") as source:
        for line in source:
            if line.startswith("#") or not line.strip():
                continue
            row = line.split()
            if len(row) != 23 or row[-2].lower() not in ("malicious", "benign"):
                raise ValueError(f"Unknown Zeek label format in {path.name}")
            if row[6] not in ("udp", "tcp"):
                skipped += 1
                continue
            start = float(row[0])
            end = start + (float(row[8]) if row[8] != "-" else 0)
            malicious = row[-2].lower() == "malicious"
            index[key(row[6], row[2], int(row[3]), row[4], int(row[5]))].append(
                Flow(start, end, malicious, row[-1] if malicious else "Benign"))
    if not index:
        raise ValueError("No labeled TCP/UDP flows")
    return index, skipped


def match(index, meta):
    if meta["protocol"] not in ("tcp", "udp") or meta["src_port"] is None:
        return None
    candidates = index.get(key(meta["protocol"], meta["src_ip"], meta["src_port"],
                               meta["dst_ip"], meta["dst_port"]), ())
    # Allow rounding of Zeek's fractional seconds. Never guess on ambiguous tuples.
    ts = meta["timestamp"]
    result = None
    for flow in candidates:
        if flow.start - 0.000002 <= ts <= flow.end + 0.000002:
            if result is not None:
                return None
            result = flow
    return result


def metrics(counts):
    def ratio(n, d):
        return round(n / d, 6) if d else None
    tp, tn, fp, fn = (counts[k] for k in ("tp", "tn", "fp", "fn"))
    return dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=ratio(tp, tp+fp),
                recall=ratio(tp, tp+fn), false_positive_rate=ratio(fp, fp+tn))


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def replay(folder, scenario):
    pcap, log = (folder / f"{scenario}.{suffix}" for suffix in ("pcap", "log"))
    index, skipped = labels(log)
    sensor = DetectionEngine({}, rules_path=BUILTIN_RULES)
    matched_packets = unmatched_alert_packets = 0
    detections = Counter()
    by_label = defaultdict(Counter)
    heartbeat_delays = []
    with RawPcapReader(str(pcap)) as reader:
        if reader.linktype != 1:
            raise ValueError("Expected Ethernet PCAP")
        scale = 1e9 if reader.nano else 1e6
        for raw, header in reader:
            if len(raw) != header.caplen:
                raise ValueError("Truncated PCAP record")
            meta = decode_frame(raw, "Ether", header.sec + header.usec / scale)
            events = sensor.process_packet(meta)
            alerts = [a.detection_id for a in events if a.severity >= Severity.MEDIUM]
            flow = match(index, meta)
            if flow is None:
                unmatched_alert_packets += int(bool(alerts))
                continue
            matched_packets += 1
            flow.seen = True
            for event in events:
                if event.rule_id == "BEHAVIOR-TCP-HEARTBEAT":
                    heartbeat_delays.append(dict(category=flow.category, severity=event.severity.value,
                                                 seconds=round(meta["timestamp"] - flow.start, 2)))
            if alerts:
                flow.flagged = True
                detections.update(alerts)
                by_label[flow.category].update(alerts)
    if not matched_packets:
        raise ValueError(f"No label matches for scenario {scenario}")
    counts = Counter()
    groups = defaultdict(Counter)
    for flows in index.values():
        for flow in flows:
            if not flow.seen:
                groups[flow.category]["unmatched"] += 1
                continue
            groups[flow.category]["scored"] += 1
            groups[flow.category]["flagged"] += int(flow.flagged)
            result = ("tp" if flow.flagged else "fn") if flow.malicious else ("fp" if flow.flagged else "tn")
            counts[result] += 1
    return dict(scenario=scenario, pcap_sha256=digest(pcap), labels_sha256=digest(log),
                packets=sensor.stats["packets_processed"], matched_packets=matched_packets,
                unmatched_alert_packets=unmatched_alert_packets, excluded_non_tcp_udp_flows=skipped,
                scores=metrics(counts), categories=groups, detections=detections,
                detections_by_label=by_label, heartbeat_delays=heartbeat_delays,
                failures=sensor.stats["failures"]["totals"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("scenarios", type=int, nargs="+")
    args = parser.parse_args()
    if len(set(args.scenarios)) != len(args.scenarios):
        parser.error("Duplicate scenario")
    cases = [replay(args.folder, number) for number in args.scenarios]
    totals = Counter()
    for case in cases:
        totals.update({k: case["scores"][k] for k in ("tp", "tn", "fp", "fn")})
    malicious = [c for c in cases if c["scores"]["tp"] + c["scores"]["fn"]]
    print(json.dumps(dict(scores=metrics(totals), malicious_scenarios=len(malicious),
                          scenarios_with_true_positives=sum(bool(c["scores"]["tp"]) for c in malicious),
                          cases=cases), indent=2))
