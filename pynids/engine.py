"""
PyNIDS Detection Engine.

The engine is the central processing pipeline that wires together all
detection subsystems.  Every packet flows through exactly this sequence:

1. **Protocol dissection** — raw bytes → structured layer-7 fields
2. **Flow tracking** — update the stateful connection table
3. **Threat intelligence** — check src/dst IPs and DNS query names
4. **Detectors** — run each registered detector in order
5. **Alert management** — dedup, suppress, correlate, and dispatch

The engine is deliberately synchronous and single-threaded so that it
can be profiled, tested, and reasoned about without concurrency
complexity.  For high-throughput capture the sniffer layer offloads
packet *parsing* to a separate thread; the engine processes one packet
at a time from a queue.

Hot-reload
----------
Call :meth:`reload_rules` at any time to atomically replace the
signature ruleset.  The engine locks briefly while the new rules are
installed, ensuring no packet is processed against a partially-loaded
ruleset.
"""
from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Optional, Sequence, Union

from .alerts.manager import AlertManager
from .alerts.model import Alert, AlertType, Severity
from .detection.anomaly import AnomalyDetector, PortScanDetector, BruteForceDetector
from .detection.base import BaseDetector
from .detection.heartbeat import HeartbeatDetector
from .detection.behavioral import (
    DgaDetector,
    DnsTunnelingDetector,
    HttpAttackDetector,
    DataExfiltrationDetector,
    BeaconingDetector,
)
from .detection.signature import SignatureDetector, load_rules, validate_rules
from .detection.stealth import (
    BeaconDetector,
    DohDetector,
    DnsPrefetchDetector,
    LocalhostProbeDetector,
    QuicHttp3Detector,
    TrackerDetector,
    WebRtcLeakDetector,
    WebSocketDetector,
)
from .flow.stream import StreamWindow
from .flow.reassembly import IPFragments, TCPStreams
from .flow.tracker import FlowTracker
from .intel.threat_intel import ThreatIntel
from .protocols.dissector import cert_matches_name, dissect

if TYPE_CHECKING:
    from .enrich import Enricher

logger = logging.getLogger(__name__)

# The tuned ruleset shipped inside the package (``rules/enterprise_rules.yaml``
# in a source checkout is a link to it).
BUILTIN_RULES = Path(__file__).resolve().parent / "rules" / "default_rules.yaml"


def load_rule_files(paths: Iterable[str]) -> List[Dict[str, Any]]:
    """
    Load several rule files into one ruleset.

    A rule in a later file replaces the rule with the same ``id`` from an
    earlier one, so a small local file can retune or switch off
    (``enabled: false``) individual built-in rules.
    """
    rules, problems = _read_rule_files(paths)
    for problem in problems:
        logger.warning("%s", problem)
    return rules


def _read_rule_files(paths: Iterable[str]) -> tuple:
    """Keep good rules at startup. A bad override must never mask a good base rule."""
    merged: Dict[str, Dict[str, Any]] = {}
    problems: List[str] = []
    for index, path in enumerate(paths):
        try:
            rules = load_rules(path)
        except FileNotFoundError:
            if index == 0:  # the daemon's trailing local overrides are optional
                problems.append(f"{path}: primary rules file missing")
            continue
        except Exception as exc:
            problems.append(f"{path}: {exc}")
            continue
        if not rules and index == 0:
            problems.append(f"{path}: empty primary rules list")
        seen = set()
        for number, rule in enumerate(rules, 1):
            if not isinstance(rule, dict):
                problems.append(f"{path}: rule #{number} must be a mapping")
                continue
            key = str(rule.get("id"))
            if key in seen:
                problems.append(f"{path}: duplicate rule id {key}")
                continue
            seen.add(key)
            if key in merged and "match" not in rule and "when" not in rule:
                rule = {**merged[key], **rule}
            errors = validate_rules([rule])
            if errors:
                problems.extend(f"{path}: {error}" for error in errors)
                continue
            merged[key] = rule
    return list(merged.values()), problems


def _mtimes(paths: Iterable[str]) -> tuple:
    out = []
    for path in paths:
        try:
            stat = Path(path).stat()
            out.append((stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size))
        except OSError:
            out.append(None)
    return tuple(out)


class DetectionEngine:
    """
    Orchestrates the full packet-to-alert pipeline.

    Args:
        config:         Full configuration dictionary (see ``configs/enterprise.yaml``).
        rules_path:     Path to the signature rules YAML file, or a list of files
                        merged in order (later files override rules by id).
        intel:          Pre-configured :class:`~pynids.intel.ThreatIntel` instance.
        alert_manager:  Pre-configured :class:`~pynids.alerts.AlertManager` instance.
        enricher:       Optional :class:`~pynids.enrich.Enricher` that adds app,
                        hostname, and GeoIP context to packets and alerts.
        packet_observers: Callables invoked with ``(meta, layer7, context)`` for
                        every packet (live traffic statistics).
    """

    def __init__(
        self,
        config: Dict[str, Any],
        rules_path: Union[str, Sequence[str], None] = None,
        intel: Optional[ThreatIntel] = None,
        alert_manager: Optional[AlertManager] = None,
        enricher: Optional["Enricher"] = None,
        packet_observers: Optional[List[Callable[[dict, dict, dict], None]]] = None,
    ) -> None:
        self._config = config
        if not rules_path:
            self._rule_paths: List[str] = []
        elif isinstance(rules_path, (str, Path)):
            self._rule_paths = [str(rules_path)]
        else:
            self._rule_paths = [str(p) for p in rules_path if p]
        self._rules_path = self._rule_paths[0] if self._rule_paths else None
        self._lock = threading.Lock()

        # --- Flow tracker ---
        flow_cfg = config.get("flow", {})
        self._flow_tracker = FlowTracker(
            max_flows=flow_cfg.get("max_flows", 100_000),
            idle_timeout=float(flow_cfg.get("idle_timeout", 300)),
            udp_session_gap=float(flow_cfg.get("udp_session_gap", 60)),
        )

        # Bytes preceding each TCP segment, so payload rules can match a
        # pattern split across two segments (0 disables).
        tail = int(flow_cfg.get("stream_window_bytes", 1024))
        self._streams: Optional[StreamWindow] = StreamWindow(tail_bytes=tail) if tail > 0 else None

        # --- Threat intelligence ---
        self._intel = intel

        # --- Alert manager ---
        self._alert_manager = alert_manager or AlertManager()
        self.failures = self._alert_manager.failures
        self._fragments = IPFragments(self.failures)
        self._tcp = TCPStreams(self.failures, timeout=float(flow_cfg.get("idle_timeout", 300)))

        # --- Enrichment + per-packet observers ---
        self._enricher = enricher
        self._observers: List[Callable[[dict, dict, dict], None]] = list(packet_observers or [])

        # --- Detectors (ordered: cheapest / most likely to fire first) ---
        self._detectors: list = []
        self._reload_lock = threading.Lock()
        self._rules_mtime = _mtimes(self._rule_paths)
        self._rule_problems: List[str] = []
        self._reload_rejected = False
        self._init_detectors(config)

        # Detector state pruning, driven by packet time (works for replay too)
        self._last_prune: float = 0.0

        # Statistics
        self._packets_processed: int = 0
        self._start_time: float = time.time()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def process_packet(self, meta: Dict[str, Any]) -> List[Alert]:
        """
        Run *meta* through the full detection pipeline.

        Returns the list of alerts raised (may be empty).  Alerts have
        already been sent to the alert manager (and thus to all
        registered output backends); the return value is provided for
        callers that want to inspect or test results directly.
        """
        alerts: List[Alert] = []

        with self._lock:
            self._packets_processed += 1
            if "fragment" in meta:
                packet = self._fragments.feed(meta)
                if packet is None:
                    self._observe(meta, {}, {})
                    return []
                meta = packet
            if meta.get("tcp_seq") is not None and meta.get("protocol") == "tcp":
                meta = self._tcp.feed(meta.copy())

            # 1. Protocol dissection
            layer7 = dissect(meta)

            # 1b. Enrichment — owning app, hostname, GeoIP
            context: Dict[str, Any] = {}
            if self._enricher is not None:
                try:
                    context = self._enricher.packet_context(meta, layer7)
                except Exception as exc:
                    self.failures.record("enrichment")
                    logger.debug("Enrichment failed: %s", exc)

            if context:
                layer7["context"] = context  # lets detectors see the owning app

            # 1c. Stream continuity: retransmissions, and the bytes just before
            #     this segment for cross-segment signature matching.
            if self._streams is not None and meta.get("tcp_seq") is not None:
                payload = meta.get("payload_bytes") or b""
                opaque = layer7.get("app_proto") in _OPAQUE_PROTOS or (
                    len(payload) > 2 and 0x14 <= payload[0] <= 0x17 and payload[1] == 0x03)
                prefix = self._streams.update(meta, opaque)
                if prefix:
                    meta["stream_prefix"] = prefix

            # 2. Flow tracking
            flow = self._flow_tracker.update(meta)
            if flow is not None and (layer7 or context):
                _annotate_flow(flow, layer7, context)

            # 3. Threat intelligence checks
            try:
                alerts.extend(self._run_threat_intel(meta, layer7, flow))
            except Exception as exc:
                self.failures.record("threat intelligence")
                logger.error("Threat-intel check raised: %s", exc)

            # 4. Run all detectors
            for detector in self._detectors:
                try:
                    for alert in detector.analyze(meta, layer7, flow):
                        alerts.append(alert)
                except Exception as exc:
                    self.failures.record(f"detector {detector.name}")
                    logger.error("Detector %s raised: %s", detector.name, exc)

            self._maybe_prune(meta.get("timestamp") or time.time())

            if alerts:
                flow_info = _flow_context(flow) if flow is not None else None
                for alert in alerts:
                    if meta.get("timestamp") is not None:
                        alert.timestamp = float(meta["timestamp"])
                    if meta.get("ip_fragments"):
                        alert.evidence["ip_fragments"] = meta["ip_fragments"]
                    if meta.get("tcp_reassembled"):
                        alert.evidence["reassembled"] = True
                    if context:
                        alert.context = {**context, **alert.context}
                    # Flow facts travel with the alert: how much was exchanged,
                    # who opened the connection, how it ended.
                    if flow_info is not None and (alert.dst_ip or alert.flow_id):
                        if alert.flow_id is None:
                            alert.flow_id = flow.flow_id
                        if "flow" not in alert.context:
                            alert.context = {**alert.context, "flow": flow_info}

            self._observe(meta, layer7, context)

        # 5. Feed through alert manager (dedup / suppress / correlate)
        for alert in alerts:
            self._alert_manager.add(alert)

        return alerts

    def _observe(self, meta, layer7, context):
        for observer in self._observers:
            try:
                observer(meta, layer7, context)
            except Exception as exc:
                self.failures.record("packet observer")
                logger.debug("Packet observer failed: %s", exc)

    def reload_rules(self) -> bool:
        """
        Apply changed files as one unit. A rejected edit leaves the active
        detector, including thresholds and hit counts, untouched.
        """
        with self._reload_lock:
            mtimes = _mtimes(self._rule_paths)
            if mtimes == self._rules_mtime:
                return False
            rules, problems = _read_rule_files(self._rule_paths)
            if mtimes != _mtimes(self._rule_paths):
                return False  # edited during the read, try again next tick
            with self._lock:
                self._rules_mtime = mtimes
                self._rule_problems = problems
                self._reload_rejected = bool(problems)
                if problems:
                    logger.error("Rule reload rejected, keeping previous rules: %s", problems[0])
                    return False
                self._signature.update_rules(rules)
                return True

    def rules(self) -> Dict[str, Any]:
        """Active rules and diagnostics for the latest attempted load."""
        with self._lock:
            return {
                "files": list(self._rule_paths),
                "rules": self._signature.rule_stats(),
                "problems": list(self._rule_problems),
                "reload_rejected": self._reload_rejected,
                "detectors": [d.name for d in self._detectors],
            }

    def flows(self, limit: int = 200, sort: str = "recent") -> List[Dict[str, Any]]:
        """Snapshot of the connection table (most recent first by default)."""
        return self._flow_tracker.snapshot(limit=limit, sort=sort)

    def flow_counts(self) -> Dict[str, int]:
        return self._flow_tracker.counts()

    @property
    def stats(self) -> Dict[str, Any]:
        """Runtime statistics snapshot."""
        uptime = time.time() - self._start_time
        return {
            "uptime_seconds": round(uptime, 1),
            "packets_processed": self._packets_processed,
            "packets_per_second": round(self._packets_processed / max(uptime, 1), 1),
            "active_flows": self._flow_tracker.active_count,
            "total_flows": self._flow_tracker.total_flows,
            "rules": sum(len(d._compiled) for d in self._detectors if isinstance(d, SignatureDetector)),
            "rule_problems": len(self._rule_problems),
            "reload_rejected": self._reload_rejected,
            "failures": self.failures.snapshot(),
            "kernel": self.failures.kernel_stats(),
            "reassembly": {
                "ip_completed": self._fragments.completed,
                "ip_buffered_bytes": self._fragments.buffered,
                "tcp_reordered": self._tcp.reordered,
                "tcp_retransmits": self._tcp.retransmits,
                "tcp_buffered_bytes": self._tcp.buffered,
                "tcp_limits": self._tcp.limits.copy(),
            },
            "alert_stats": self._alert_manager.stats,
        }

    @property
    def alert_manager(self) -> AlertManager:
        return self._alert_manager

    def reload_intel(
        self,
        intel: Optional[ThreatIntel],
        tracker_domains: Optional[Dict[str, str]] = None,
        doh_hosts: Optional[set] = None,
        doh_ips: Optional[set] = None,
    ) -> None:
        """Swap in freshly downloaded threat-intel and privacy feeds."""
        with self._lock:
            self._intel = intel
            for detector in self._detectors:
                if isinstance(detector, TrackerDetector) and tracker_domains is not None:
                    detector.domains = TrackerDetector(extra_domains=tracker_domains).domains
                elif isinstance(detector, DohDetector):
                    refreshed = DohDetector(hosts=doh_hosts, ips=doh_ips)
                    if doh_hosts is not None:
                        detector.hosts = refreshed.hosts
                    if doh_ips is not None:
                        detector.ips = refreshed.ips

    @property
    def enricher(self) -> Optional["Enricher"]:
        return self._enricher

    def add_detector(self, detector: BaseDetector) -> None:
        """Register an extra detector (the daemon's host-aware ones)."""
        with self._lock:
            self._detectors.append(detector)

    @property
    def intel(self) -> Optional[ThreatIntel]:
        return self._intel

    def add_packet_observer(self, observer: Callable[[dict, dict, dict], None]) -> None:
        self._observers.append(observer)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _maybe_prune(self, now: float) -> None:
        """Let every detector drop stale state about once a minute."""
        if self._last_prune == 0.0:
            self._last_prune = now
            return
        if now - self._last_prune < 60.0:
            return
        self._last_prune = now
        self._fragments.prune(now)
        self._tcp.prune(now)
        for detector in self._detectors:
            try:
                detector.prune(now)
            except Exception as exc:
                logger.error("Detector %s prune raised: %s", detector.name, exc)

    def _init_detectors(self, config: Dict[str, Any]) -> None:
        """Instantiate and register all configured detectors."""

        # Signature detector
        rules, self._rule_problems = _read_rule_files(self._rule_paths)
        for problem in self._rule_problems:
            logger.warning("%s", problem)
        self._signature = SignatureDetector(rules, failures=self.failures)
        self._detectors.append(self._signature)
        if self._rule_paths:
            logger.info("Loaded %d signature rules from %s", len(rules), ", ".join(self._rule_paths))

        # Anomaly detectors
        anom_cfg = config.get("anomaly", {})
        self._detectors.append(
            AnomalyDetector(
                ewma_alpha=float(anom_cfg.get("ewma_alpha", 0.3)),
                sigma_threshold=float(anom_cfg.get("sigma_threshold", 4.0)),
                window_seconds=int(anom_cfg.get("window_seconds", 10)),
                min_rate_pps=float(anom_cfg.get("min_rate_pps", 100)),
            )
        )

        scan_cfg = config.get("scan", {})
        self._detectors.append(
            PortScanDetector(
                horizontal_threshold=int(scan_cfg.get("horizontal_threshold", 20)),
                horizontal_window=float(scan_cfg.get("horizontal_window", 60)),
                vertical_threshold=int(scan_cfg.get("vertical_threshold", 15)),
                vertical_window=float(scan_cfg.get("vertical_window", 60)),
                slow_window=float(scan_cfg.get("slow_window", 900)),
                attempt_timeout=float(scan_cfg.get("attempt_timeout", 5)),
            )
        )

        bf_cfg = config.get("brute_force", {})
        bf_ports = frozenset(int(p) for p in bf_cfg.get("ports", []))
        self._detectors.append(
            BruteForceDetector(
                threshold=int(bf_cfg.get("threshold", 10)),
                window=float(bf_cfg.get("window", 30)),
                watched_ports=bf_ports or None,
            )
        )

        # Behavioral detectors
        beh_cfg = config.get("behavioral", {})
        pairs = int(beh_cfg.get("heartbeat_min_pairs", 8))
        if pairs > 0:
            self._detectors.append(HeartbeatDetector(min_pairs=pairs))
        self._detectors.append(
            DnsTunnelingDetector(
                entropy_threshold=float(beh_cfg.get("dns_entropy_threshold", 3.5)),
                length_threshold=int(beh_cfg.get("dns_length_threshold", 50)),
            )
        )
        self._detectors.append(
            DgaDetector(
                nxdomain_threshold=int(beh_cfg.get("dga_nxdomain_threshold", 12)),
                window=float(beh_cfg.get("dga_window", 60)),
            )
        )
        self._detectors.append(HttpAttackDetector())
        self._detectors.append(
            DataExfiltrationDetector(
                threshold_bytes=int(beh_cfg.get("exfil_threshold_bytes", 100 * 1024 * 1024))
            )
        )
        self._detectors.append(
            BeaconingDetector(
                min_connections=int(beh_cfg.get("beacon_min_connections", 6)),
                cv_threshold=float(beh_cfg.get("beacon_cv_threshold", 0.20)),
                max_interval_seconds=float(beh_cfg.get("beacon_max_interval", 86400)),
            )
        )

        # Local-network detectors: ARP spoofing, ping sweeps, rogue DHCP
        # servers and IPv6 routers.  Disable with `lan: { enabled: false }`.
        lan_cfg = config.get("lan", {}) or {}
        if lan_cfg.get("enabled", True):
            from .detection.lan import ArpSpoofDetector, PingSweepDetector, RogueServiceDetector
            self._detectors.append(ArpSpoofDetector(
                claim_threshold=int(lan_cfg.get("arp_claim_threshold", 5)),
                sweep_threshold=int(lan_cfg.get("arp_sweep_threshold", 50)),
            ))
            self._detectors.append(PingSweepDetector(
                threshold=int(lan_cfg.get("ping_sweep_threshold", scan_cfg.get("horizontal_threshold", 20))),
            ))
            self._detectors.append(RogueServiceDetector(
                window=float(lan_cfg.get("rogue_window", 600)),
            ))

        # Stealth-activity detectors — surface what browsers hide from
        # the DevTools Network tab (WebRTC IP leaks, localhost probes,
        # QUIC/HTTP3, WebSockets, beacons, prefetch storms, trackers).
        # Enabled by default; disable with `stealth: { enabled: false }`.
        stealth_cfg = config.get("stealth", {}) or {}
        if stealth_cfg.get("enabled", True):
            self._detectors.append(WebRtcLeakDetector())
            self._detectors.append(
                LocalhostProbeDetector(
                    scan_threshold=int(stealth_cfg.get("scan_threshold", 5)),
                    scan_window=float(stealth_cfg.get("scan_window", 30.0)),
                    # The dashboard / menu bar app talking to our own API.
                    ignore_ports=[(config.get("daemon") or {}).get("api_port") or 0],
                )
            )
            self._detectors.append(QuicHttp3Detector())
            self._detectors.append(WebSocketDetector())
            self._detectors.append(BeaconDetector())
            self._detectors.append(
                DnsPrefetchDetector(
                    burst_threshold=int(stealth_cfg.get("dns_prefetch_threshold", 8)),
                    window_seconds=float(stealth_cfg.get("dns_prefetch_window", 5.0)),
                )
            )
            # Cached live feeds (``pynids intel update``) extend the built-in
            # tracker and DoH lists when a feed directory is configured.
            feeds_dir = (config.get("intel") or {}).get("feeds_dir")
            tracker_extra: Dict[str, str] = {}
            doh_hosts: set = set()
            doh_ips: set = set()
            if feeds_dir:
                from .intel.feeds import load_doh, load_trackers
                tracker_extra = load_trackers(Path(feeds_dir))
                doh_hosts, doh_ips = load_doh(Path(feeds_dir))
            if stealth_cfg.get("trackers_enabled", True):
                self._detectors.append(TrackerDetector(extra_domains=tracker_extra))
            if stealth_cfg.get("doh_enabled", True):
                self._detectors.append(DohDetector(hosts=doh_hosts, ips=doh_ips))

        logger.info("Initialised %d detectors", len(self._detectors))

    def _dns_intel(self, meta: dict, dns: dict) -> List[Alert]:
        alerts: List[Alert] = []
        src_ip, dst_ip = meta.get("src_ip"), meta.get("dst_ip")
        # Check DNS query names
        dns_name = dns.get("query_name")
        if dns_name:
            entry = self._intel.check_domain(dns_name)
            if entry:
                alerts.append(
                    Alert(
                        alert_type=AlertType.THREAT_INTEL,
                        severity=Severity(entry.severity),
                        message=(
                            f"DNS query for known malicious domain '{dns_name}' "
                            f"({entry.category}): {entry.description}"
                        ),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=meta.get("src_port"),
                        dst_port=meta.get("dst_port"),
                        protocol=meta.get("protocol"),
                        mitre_technique="T1071.004",
                        tags=["threat_intel", "dns", entry.category],
                        confidence=1.0,
                        evidence={
                            "query_name": dns_name,
                            "matched_indicator": entry.indicator,
                            "category": entry.category,
                        },
                    )
                )

        # Check where the name leads: a harmless-looking name that is an alias
        # (CNAME) for a listed host ends up at the same server.
        if dns.get("is_response") and dns.get("answers"):
            answers = dns["answers"][:16]
            aliases = {r["name"].lower().rstrip("."): r["data"].lower().rstrip(".")
                       for r in answers if r.get("type") == "CNAME" and r.get("name") and r.get("data")}
            target = str(dns_name or "").lower().rstrip(".")
            chain = [target]
            while target in aliases and aliases[target] not in chain:
                target = aliases[target]
                chain.append(target)
                entry = self._intel.check_domain(target)
                if entry:
                    alerts.append(
                        Alert(
                            alert_type=AlertType.THREAT_INTEL,
                            severity=Severity(entry.severity),
                            message=(
                                f"'{dns_name}' is an alias for known malicious host '{target}' "
                                f"({entry.category}): {entry.description}"
                            ),
                            src_ip=dst_ip,          # the client that asked
                            dst_ip=src_ip,
                            src_port=meta.get("dst_port"),
                            dst_port=meta.get("src_port"),
                            protocol=meta.get("protocol"),
                            mitre_technique="T1071.004",
                            tags=["threat_intel", "dns", "cname", entry.category],
                            confidence=1.0,
                            evidence={
                                "query_name": dns_name,
                                "cname_target": target,
                                "matched_indicator": entry.indicator,
                                "category": entry.category,
                            },
                        )
                    )

            # A listed address returned by DNS is an observation, not a connection.
            # Only consider addresses reachable from the question via this answer.
            seen = set()
            for answer in answers:
                address = answer.get("data")
                owner = (answer.get("name") or "").lower().rstrip(".")
                if (not dns_name or dns.get("rcode", 0) != 0 or owner not in chain
                        or answer.get("type") not in ("A", "AAAA") or not address or address in seen):
                    continue
                seen.add(address)
                entry = self._intel.check_ip(address)
                if entry and Severity(entry.severity) >= Severity.HIGH:
                    alerts.append(Alert(
                        alert_type=AlertType.THREAT_INTEL, severity=Severity.MEDIUM,
                        rule_id="INTEL-DNS-ANSWER", confidence=0.8,
                        message=f"DNS returned listed address {address} for {dns_name}",
                        src_ip=src_ip, dst_ip=dst_ip,
                        src_port=meta.get("src_port"), dst_port=meta.get("dst_port"),
                        protocol=meta.get("protocol"), mitre_technique="T1071.004",
                        tags=["threat_intel", "dns", "dns_answer", entry.category],
                        evidence={**_ip_evidence(entry), "query_name": dns_name,
                                  "resolved_ip": address, "resolver_ip": src_ip,
                                  "answer_type": answer["type"], "ttl": answer.get("ttl"),
                                  "alias_chain": chain[:chain.index(owner) + 1],
                                  "listed_severity": entry.severity},
                    ))
        return alerts

    def _run_threat_intel(
        self, meta: Dict[str, Any], layer7: Dict[str, Any], flow: Any = None
    ) -> List[Alert]:
        if not self._intel:
            return []

        alerts: List[Alert] = []

        # Check source IP
        src_ip = meta.get("src_ip")
        if src_ip:
            entry = self._intel.check_ip(src_ip)
            # A listed address knocking on the door, with nothing sent back, is
            # internet background noise.  It only becomes a real finding once
            # this side answers (or opened the conversation itself).
            # (TCP: its SYN was seen and not answered; a connection picked up
            # mid-stream is judged in full.)
            probe = (entry is not None and flow is not None and flow.src_ip == src_ip
                     and flow.packets_to_src == 0
                     and (flow.protocol != "tcp" or flow.outcome == "attempt"))
            if entry and probe:
                alerts.append(
                    Alert(
                        alert_type=AlertType.THREAT_INTEL,
                        severity=Severity.LOW,
                        message=(
                            f"Unanswered connection attempt from listed address {src_ip} "
                            f"({entry.category}): {entry.description}"
                        ),
                        src_ip=src_ip,
                        dst_ip=meta.get("dst_ip"),
                        src_port=meta.get("src_port"),
                        dst_port=meta.get("dst_port"),
                        protocol=meta.get("protocol"),
                        rule_id="INTEL-INBOUND-PROBE",
                        mitre_technique="T1595",
                        tags=["threat_intel", "inbound_probe", entry.category],
                        confidence=0.9,
                        evidence={
                            **_ip_evidence(entry),
                            "matched_endpoint": "source",
                            "listed_severity": entry.severity,
                            "answered": False,
                        },
                    )
                )
            elif entry:
                alerts.append(
                    Alert(
                        alert_type=AlertType.THREAT_INTEL,
                        severity=Severity(entry.severity),
                        message=(
                            f"Traffic from known malicious IP {src_ip} "
                            f"({entry.category}): {entry.description}"
                        ),
                        src_ip=src_ip,
                        dst_ip=meta.get("dst_ip"),
                        src_port=meta.get("src_port"),
                        dst_port=meta.get("dst_port"),
                        protocol=meta.get("protocol"),
                        mitre_technique="T1071",
                        tags=["threat_intel", entry.category],
                        confidence=1.0,
                        evidence={**_ip_evidence(entry), "matched_endpoint": "source"},
                    )
                )

        # Check destination IP
        dst_ip = meta.get("dst_ip")
        if dst_ip:
            entry = self._intel.check_ip(dst_ip)
            if entry:
                alerts.append(
                    Alert(
                        alert_type=AlertType.THREAT_INTEL,
                        severity=Severity(entry.severity),
                        message=(
                            f"Connection to known malicious IP {dst_ip} "
                            f"({entry.category}): {entry.description}"
                        ),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=meta.get("src_port"),
                        dst_port=meta.get("dst_port"),
                        protocol=meta.get("protocol"),
                        mitre_technique="T1071",
                        tags=["threat_intel", entry.category],
                        confidence=1.0,
                        evidence={**_ip_evidence(entry), "matched_endpoint": "destination"},
                    )
                )

        dns_name = None
        if layer7.get("dns"):
            dns_name = layer7["dns"].get("query_name")
            alerts.extend(self._dns_intel(meta, layer7["dns"]))
            for message in layer7.get("additional_dns", ()):
                alerts.extend(self._dns_intel(meta, message))

        # Check TLS fingerprints: the client's JA3 and the server's certificate
        tls = layer7.get("tls") or {}
        ja3 = tls.get("ja3") or (layer7.get("quic") or {}).get("ja3")
        entry = self._intel.check_ja3(ja3)
        if entry:
            alerts.append(
                Alert(
                    alert_type=AlertType.THREAT_INTEL,
                    severity=Severity(entry.severity),
                    message=(
                        f"TLS client fingerprint of known malware from {src_ip} → {dst_ip}: "
                        f"{entry.description}"
                    ),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=meta.get("src_port"),
                    dst_port=meta.get("dst_port"),
                    protocol=meta.get("protocol"),
                    mitre_technique="T1573",
                    tags=["threat_intel", "ja3", entry.category],
                    # A JA3 is shared by every program built on the same TLS library.
                    confidence=0.5,
                    evidence={
                        "ja3": ja3,
                        "sni": tls.get("sni"),
                        "matched_indicator": entry.indicator,
                        "category": entry.category,
                    },
                )
            )
        cert = tls.get("cert") or {}
        entry = self._intel.check_cert(cert.get("sha1"))
        if entry:
            alerts.append(
                Alert(
                    alert_type=AlertType.THREAT_INTEL,
                    severity=Severity(entry.severity),
                    message=(
                        f"Server {src_ip}:{meta.get('src_port')} presented a certificate used by malware: "
                        f"{entry.description}"
                    ),
                    src_ip=dst_ip,          # the client talking to that server
                    dst_ip=src_ip,
                    src_port=meta.get("dst_port"),
                    dst_port=meta.get("src_port"),
                    protocol=meta.get("protocol"),
                    mitre_technique="T1573.002",
                    tags=["threat_intel", "certificate", entry.category],
                    confidence=1.0,
                    evidence={
                        "cert_sha1": cert.get("sha1"),
                        "cert_subject": cert.get("subject"),
                        "cert_issuer": cert.get("issuer"),
                        "matched_indicator": entry.indicator,
                        "category": entry.category,
                    },
                )
            )

        # Check TLS / QUIC server names — still visible when DNS is encrypted
        sni = (layer7.get("tls") or {}).get("sni") or (layer7.get("quic") or {}).get("sni")
        if sni and sni != dns_name:
            entry = self._intel.check_domain(sni)
            if entry:
                alerts.append(
                    Alert(
                        alert_type=AlertType.THREAT_INTEL,
                        severity=Severity(entry.severity),
                        message=(
                            f"Encrypted connection to known malicious host '{sni}' "
                            f"({entry.category}): {entry.description}"
                        ),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=meta.get("src_port"),
                        dst_port=meta.get("dst_port"),
                        protocol=meta.get("protocol"),
                        mitre_technique="T1071.001",
                        tags=["threat_intel", "sni", entry.category],
                        confidence=1.0,
                        evidence={
                            "sni": sni,
                            "matched_indicator": entry.indicator,
                            "category": entry.category,
                        },
                    )
                )

        # Check plaintext HTTP Host headers — malware often skips DNS it controls
        http = layer7.get("http") or {}
        host = http.get("host") if http.get("direction") == "request" else None
        if host:
            host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            host = host.strip("[]").lower()
        if host and host not in (dns_name, sni):
            # The whole host, or failing that this exact page on it.
            entry = self._intel.check_domain(host) or self._intel.check_url(host, http.get("uri"))
            if entry:
                alerts.append(
                    Alert(
                        alert_type=AlertType.THREAT_INTEL,
                        severity=Severity(entry.severity),
                        message=(
                            f"HTTP request to known malicious host '{host}' "
                            f"({entry.category}): {entry.description}"
                        ),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=meta.get("src_port"),
                        dst_port=meta.get("dst_port"),
                        protocol=meta.get("protocol"),
                        mitre_technique="T1071.001",
                        tags=["threat_intel", "http", entry.category],
                        confidence=1.0,
                        evidence={
                            "host": host,
                            "uri": http.get("uri"),
                            "user_agent": http.get("user_agent"),
                            "matched_indicator": entry.indicator,
                            "category": entry.category,
                        },
                    )
                )

        return alerts


# Encrypted or binary-framed protocols: no plaintext worth carrying across segments.
_OPAQUE_PROTOS = frozenset({"tls", "ssh", "quic"})


def _annotate_flow(flow: Any, layer7: Dict[str, Any], context: Dict[str, Any]) -> None:
    """Remember what the dissector and enricher learned about a flow."""
    proto = layer7.get("app_proto")
    if proto and flow.app_proto is None:
        flow.app_proto = proto
    if flow.server_name is None:
        name = ((layer7.get("tls") or {}).get("sni") or (layer7.get("quic") or {}).get("sni")
                or (layer7.get("http") or {}).get("host") or (layer7.get("dns") or {}).get("query_name")
                or context.get("remote_host"))
        if name:
            flow.server_name = str(name)[:253]
    if flow.app is None and context.get("app"):
        flow.app = context["app"]
    tls = layer7.get("tls")
    if tls:
        _annotate_tls(flow, tls)


def _annotate_tls(flow: Any, tls: Dict[str, Any]) -> None:
    """
    Keep the handshake facts on the flow, and judge the server certificate
    against the name the client asked for (``cert.matches_sni``): the two
    halves arrive in different packets, so only the flow can compare them.
    """
    facts: Dict[str, Any] = {}
    if tls.get("direction") == "server":
        facts = {"version": tls.get("negotiated_version"), "cipher": tls.get("cipher_suite"),
                 "ja3s": tls.get("ja3s"), "alpn": tls.get("alpn_selected")}
        cert = tls.get("cert")
        if cert:
            sni = (flow.tls or {}).get("sni")
            match = cert_matches_name(cert, sni)
            if match is not None:
                cert["matches_sni"] = match
                cert["requested_name"] = sni
            facts.update({
                "cert_subject": cert.get("subject_cn") or cert.get("subject"),
                "cert_issuer": cert.get("issuer_cn") or cert.get("issuer"),
                "cert_sha256": cert.get("sha256"), "cert_not_after": cert.get("not_after"),
                "cert_self_signed": cert.get("self_signed"), "cert_matches_sni": cert.get("matches_sni"),
            })
    elif tls.get("ja3") or tls.get("sni"):
        facts = {"sni": tls.get("sni"), "ja3": tls.get("ja3"), "offered_version": tls.get("tls_version"),
                 "ech": tls.get("ech")}
    facts = {k: v for k, v in facts.items() if v is not None}
    if facts:
        flow.tls = {**(flow.tls or {}), **facts}


def _ip_evidence(entry) -> Dict[str, Any]:
    return {"matched_indicator": entry.indicator, "category": entry.category,
            "feed": entry.source, "feed_fetched": entry.fetched,
            "description": entry.description}


def _flow_context(flow: Any) -> Dict[str, Any]:
    return {
        "initiator": flow.src_ip,
        "responder": f"{flow.dst_ip}:{flow.dst_port}",
        "state": flow.state.value,
        "outcome": flow.outcome,
        "history": flow.history,
        "packets": flow.packet_count,
        "bytes_out": flow.bytes_from_src,
        "bytes_in": flow.bytes_to_src,
        "duration": round(flow.duration, 2),
        "app_proto": flow.app_proto,
        "server_name": flow.server_name,
        **({"tls": dict(flow.tls)} if flow.tls else {}),
    }
