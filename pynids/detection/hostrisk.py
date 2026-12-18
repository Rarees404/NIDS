"""
Host-aware detectors: they judge the *program* behind the traffic, not
just the packets.

* :class:`ProcessRiskDetector` — an unsigned, ad-hoc-signed, or tampered
  binary, or one running from a place malware hides (``/tmp``, hidden
  folders, ``/Users/Shared`` …), is talking to the internet.
* :class:`BaselineDetector` — learns what is normal for this Mac, then
  flags change: a program that never used the network before, or an app
  suddenly talking to a country it never contacted.
* :class:`C2Correlator` — an alert output that joins independent signals
  (beaconing, blocklist hits, an untrusted binary, a brand-new program,
  infrastructure tagged as C2) for the same program and server into one
  CRITICAL "likely command-and-control" alert.  One signal alone is often
  noise; two or more different ones together rarely are.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from ..alerts.manager import BaseOutput
from ..alerts.model import Alert, AlertType, Severity
from ..flow.tracker import Flow
from ..host import codesign
from ..protocols.stealth import classify_ip
from .base import BaseDetector

logger = logging.getLogger(__name__)

# Browsers talk to every country on Earth; per-country baselines would be noise.
BROWSERS = frozenset({
    "Safari / WebKit", "Safari", "Google Chrome", "Google Chrome Canary", "Firefox",
    "Firefox Nightly", "Arc", "Brave Browser", "Microsoft Edge", "Opera", "Vivaldi",
    "Chromium", "Orion", "Zen", "Zen Browser", "DuckDuckGo", "Tor Browser", "Dia",
})


def _outbound_public(meta: dict, context: dict) -> bool:
    return context.get("direction") == "outbound" and classify_ip(meta.get("dst_ip")) == "public"


# ---------------------------------------------------------------------------
# Untrusted binaries on the network
# ---------------------------------------------------------------------------

class ProcessRiskDetector(BaseDetector):
    """
    Alert once per executable when an untrusted program reaches the internet.

    Args:
        signatures: ``exe -> Signature | None`` (non-blocking lookup).
        persistence: optional ``exe -> [launchd jobs]`` for the evidence.
    """

    def __init__(
        self,
        signatures: Callable[[str], Optional[Dict[str, Any]]],
        persistence: Optional[Callable[[str], List[Dict[str, Any]]]] = None,
    ) -> None:
        self._signatures = signatures
        self._persistence = persistence
        self._done: Set[str] = set()

    @property
    def name(self) -> str:
        return "process_risk"

    def analyze(self, meta: dict, layer7: dict, flow: Optional[Flow]) -> Iterable[Alert]:
        context = layer7.get("context") or {}
        exe = context.get("exe")
        if not exe or exe in self._done or context.get("system_process"):
            return
        if not _outbound_public(meta, context):
            return
        sig = self._signatures(exe)
        if sig is None:  # not checked yet — the next packet will see it
            return
        self._done.add(exe)
        verdict = codesign.assess(exe, sig)
        if verdict["risk"] == 0:
            return
        severity = {1: Severity.LOW, 2: Severity.MEDIUM, 3: Severity.HIGH}[verdict["risk"]]
        app = context.get("app") or exe.rsplit("/", 1)[-1]
        jobs = []
        if self._persistence:
            try:
                jobs = self._persistence(exe)
            except Exception:  # noqa: BLE001
                jobs = []
        reasons = " and ".join(verdict["reasons"]) or "it is not signed by a known developer"
        yield Alert(
            alert_type=AlertType.BEHAVIORAL,
            severity=severity,
            message=f"Untrusted program on the network: {app} ({reasons})",
            src_ip=meta.get("src_ip"),
            dst_ip=meta.get("dst_ip"),
            dst_port=meta.get("dst_port"),
            protocol=meta.get("protocol"),
            rule_id="HOST-PROCESS-RISK",
            mitre_technique="T1036" if "odd_path" in verdict["flags"] else "T1553",
            tags=["host_risk", "untrusted_binary", *verdict["flags"]],
            confidence={1: 0.4, 2: 0.65, 3: 0.85}[verdict["risk"]],
            evidence={
                "exe": exe,
                "signature": sig.get("status"),
                "signature_label": sig.get("label") or codesign.LABELS.get(sig.get("status")),
                "authority": sig.get("authority"),
                "team_id": sig.get("team_id"),
                "flags": verdict["flags"],
                "reasons": verdict["reasons"],
                "launchd_jobs": [{"label": j["label"], "plist": j["plist"]} for j in jobs[:5]],
                "pid": context.get("pid"),
            },
        )


# ---------------------------------------------------------------------------
# Baseline: new programs and new countries
# ---------------------------------------------------------------------------

class BaselineStore:
    """``(subject, kind, value)`` facts with first-seen times, kept in SQLite."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else None
        self._facts: Dict[Tuple[str, str, str], float] = {}
        self._dirty: Dict[Tuple[str, str, str], float] = {}
        self._lock = threading.Lock()
        self.created = time.time()
        self._load()

    def _connect(self) -> Optional[sqlite3.Connection]:
        if not self.db_path:
            return None
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=5)
            conn.execute("CREATE TABLE IF NOT EXISTS baseline (subject TEXT, kind TEXT, value TEXT,"
                         " first_seen REAL, PRIMARY KEY (subject, kind, value))")
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
            return conn
        except sqlite3.Error as exc:
            logger.debug("baseline db unavailable: %s", exc)
            return None

    def _load(self) -> None:
        conn = self._connect()
        if conn is None:
            return
        try:
            row = conn.execute("SELECT value FROM meta WHERE key = 'baseline_created'").fetchone()
            if row:
                self.created = float(row[0])
            else:
                conn.execute("INSERT INTO meta VALUES ('baseline_created', ?)", (str(self.created),))
                conn.commit()
            for subject, kind, value, first in conn.execute("SELECT * FROM baseline"):
                self._facts[(subject, kind, value)] = first
        finally:
            conn.close()

    def first_seen(self, subject: str, kind: str, value: str = "") -> Optional[float]:
        return self._facts.get((subject, kind, value))

    def add(self, subject: str, kind: str, value: str = "", ts: Optional[float] = None) -> bool:
        """Record a fact; True if it is new."""
        key = (subject, kind, value)
        if key in self._facts:
            return False
        with self._lock:
            ts = ts or time.time()
            self._facts[key] = ts
            self._dirty[key] = ts
        return True

    def flush(self) -> None:
        with self._lock:
            dirty, self._dirty = self._dirty, {}
        if not dirty:
            return
        conn = self._connect()
        if conn is None:
            return
        try:
            conn.executemany("INSERT OR IGNORE INTO baseline VALUES (?, ?, ?, ?)",
                             [(*k, v) for k, v in dirty.items()])
            conn.commit()
        finally:
            conn.close()

    def subjects(self, kind: str) -> Dict[str, float]:
        return {s: ts for (s, k, _), ts in self._facts.items() if k == kind}

    def values(self, subject: str, kind: str) -> List[str]:
        return sorted(v for (s, k, v) in self._facts if s == subject and k == kind)


class BaselineDetector(BaseDetector):
    """
    Learn, then flag change.

    For ``learning_seconds`` after the baseline is first created (default a
    day) everything is recorded silently.  After that:

    * a program (by executable path) that has never reached the internet
      raises ``HOST-NEW-PROGRAM``;
    * a non-browser app that has been known for longer than the learning
      window contacting a new country raises ``BASELINE-NEW-COUNTRY``.
    """

    def __init__(self, store: BaselineStore, learning_seconds: float = 86400.0,
                 clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.learning_seconds = learning_seconds
        self._clock = clock

    @property
    def name(self) -> str:
        return "baseline"

    @property
    def learning(self) -> bool:
        return self._clock() - self.store.created < self.learning_seconds

    def values(self, subject: str, kind: str) -> List[str]:
        return self.store.values(subject, kind)

    def first_seen(self, subject: str, kind: str, value: str = "") -> Optional[float]:
        return self.store.first_seen(subject, kind, value)

    def status(self) -> Dict[str, Any]:
        now = self._clock()
        return {
            "learning": self.learning,
            "learning_ends": self.store.created + self.learning_seconds,
            "created": self.store.created,
            "programs": len(self.store.subjects("program")),
            "apps": len(self.store.subjects("app")),
            "now": now,
        }

    def analyze(self, meta: dict, layer7: dict, flow: Optional[Flow]) -> Iterable[Alert]:
        context = layer7.get("context") or {}
        if not _outbound_public(meta, context):
            return
        now = self._clock()
        learning = now - self.store.created < self.learning_seconds
        exe = context.get("exe")
        app = context.get("app")

        if exe and self.store.add(exe, "program", ts=now) and not learning \
                and not context.get("system_process"):
            sig = context.get("signature")
            untrusted = sig in codesign.UNTRUSTED
            name = app or exe.rsplit("/", 1)[-1]
            yield Alert(
                alert_type=AlertType.ANOMALY,
                severity=Severity.MEDIUM if untrusted else Severity.LOW,
                message=f"New program on the network: {name} used the internet for the first time",
                src_ip=meta.get("src_ip"), dst_ip=meta.get("dst_ip"),
                dst_port=meta.get("dst_port"), protocol=meta.get("protocol"),
                rule_id="HOST-NEW-PROGRAM",
                tags=["baseline", "new_program"],
                confidence=0.6,
                evidence={"exe": exe, "signature": sig, "first_destination": context.get("remote_host") or meta.get("dst_ip")},
            )

        if not app or app in BROWSERS or app == "Unattributed":
            return
        app_first = self.store.first_seen(app, "app")
        if app_first is None:
            self.store.add(app, "app", ts=now)
            app_first = now
        country = context.get("country")
        if not country:
            return
        if self.store.add(app, "country", country, ts=now):
            mature = now - app_first >= self.learning_seconds
            if not learning and mature:
                where = context.get("country_name") or country
                known = self.store.values(app, "country")
                yield Alert(
                    alert_type=AlertType.ANOMALY,
                    severity=Severity.LOW,
                    message=f"{app} contacted a server in {where} for the first time",
                    src_ip=meta.get("src_ip"), dst_ip=meta.get("dst_ip"),
                    dst_port=meta.get("dst_port"), protocol=meta.get("protocol"),
                    rule_id="BASELINE-NEW-COUNTRY",
                    tags=["baseline", "new_country"],
                    confidence=0.5,
                    evidence={"country": country, "country_name": context.get("country_name"),
                              "org": context.get("org"),
                              "usual_countries": [c for c in known if c != country][:12]},
                )


# ---------------------------------------------------------------------------
# "Likely C2" correlation
# ---------------------------------------------------------------------------

_SIGNAL_LABELS = {
    "beacon": "regular automated check-ins",
    "bare_ip": "no DNS name was confirmed for the check-ins",
    "intel": "the connection matched a threat-intelligence indicator",
    "untrusted_binary": "the program is unsigned or runs from a suspicious location",
    "new_program": "the program had never used the network before",
    "c2_infra": "the server is tagged as C2 / malware infrastructure by Shodan",
}


class C2Correlator(BaseOutput):
    """
    Join independent signals per (program, server) into one CRITICAL alert.

    Args:
        emit:       ``Alert -> None``, normally ``AlertManager.add``.
        infra_tags: ``ip -> [shodan tags]`` from the lookup cache (optional).
        window:     How long a signal counts (default 6 h).
    """

    RULE = "HOST-C2-LIKELY"

    def __init__(self, emit: Callable[[Alert], Any],
                 infra_tags: Optional[Callable[[str], List[str]]] = None,
                 window: float = 6 * 3600) -> None:
        self._emit = emit
        self._infra = infra_tags
        self.window = window
        # Scope observations to the initiating host and executable. Programs
        # sharing a hosting IP must never inherit each other's check-ins.
        self._by_app: Dict[tuple, Dict[str, tuple]] = {}
        self._by_remote: Dict[tuple, Dict[str, tuple]] = {}
        self._pairs: Dict[tuple, Dict[str, float]] = {}
        self._fired: Dict[tuple, float] = {}
        self._last_evict = 0.0
        self._lock = threading.Lock()
        self._busy = threading.local()

    MAX_KEYS = 20_000           # apps / remotes / fired pairs tracked
    MAX_PAIRS_PER_APP = 256     # servers remembered per program

    def _evict(self, now: float) -> None:
        """Drop signals, pairs and fired markers older than the window (caller holds the lock)."""
        if now - self._last_evict < 60.0:
            return
        self._last_evict = now
        horizon = now - self.window
        for table in (self._by_app, self._by_remote):
            for key in list(table):
                live = {s: obs for s, obs in table[key].items() if obs[0] >= horizon}
                if live:
                    table[key] = live
                else:
                    del table[key]
        for app in list(self._pairs):
            live_pairs = {p: ts for p, ts in self._pairs[app].items() if ts >= horizon}
            if live_pairs:
                self._pairs[app] = live_pairs
            else:
                del self._pairs[app]
        self._fired = {k: ts for k, ts in self._fired.items() if ts >= horizon}

    @staticmethod
    def _touch(table: Dict, key: Any, value: Any, cap: int) -> None:
        """Insert *key* as newest, evicting the oldest entries above *cap*."""
        table.pop(key, None)
        table[key] = value
        while len(table) > cap:
            del table[next(iter(table))]

    def emit(self, alert: Alert) -> None:
        if alert.rule_id == self.RULE or getattr(self._busy, "on", False):
            return
        ctx = alert.context or {}
        app = ctx.get("exe") or ctx.get("app")
        remote = ctx.get("remote_ip") or (alert.dst_ip if ctx.get("direction") != "inbound" else alert.src_ip)
        tags = set(alert.tags or ())
        now = alert.timestamp
        client = alert.src_ip if remote != alert.src_ip else alert.dst_ip
        owner = (client, app)
        signals_app, signals_remote = [], []
        if "beaconing" in tags and alert.severity >= Severity.MEDIUM:
            signals_remote.append("beacon")
            if not (alert.evidence or {}).get("hostname_known", True):
                signals_remote.append("bare_ip")
        # A domain in a DNS question implicates neither the resolver nor
        # other programs using it. JA3 alone identifies a shared library.
        if (alert.alert_type == AlertType.THREAT_INTEL and alert.severity >= Severity.MEDIUM
                and not tags & {"dns", "inbound_probe", "ja3"} and not alert.evidence.get("query_name")):
            # A background reputation lookup can concern a file hash or
            # a name in a DNS query. Only an exact address identifies this peer.
            peer_match = ("reputation" not in tags or
                          (alert.evidence.get("indicator_type") in {"ipv4", "ipv6"}
                           and alert.evidence.get("indicator") == remote))
            if peer_match and (ctx.get("flow") or {}).get("initiator") != remote:
                signals_remote.append("intel")
        if alert.rule_id == "HOST-PROCESS-RISK" and alert.severity >= Severity.MEDIUM:
            signals_app.append("untrusted_binary")
        if alert.rule_id == "HOST-NEW-PROGRAM":
            signals_app.append("new_program")
        if not remote or not (signals_app or signals_remote):
            return
        port = alert.src_port if remote == alert.src_ip else alert.dst_port
        observation = (now, alert.alert_id, alert.detection_id, port, alert.protocol)
        with self._lock:
            self._evict(now)
            if app and signals_app:
                signals = self._by_app.get(owner, {})
                signals.update({s: observation for s in signals_app})
                self._touch(self._by_app, owner, signals, self.MAX_KEYS)
            if signals_remote:
                key = (owner, remote)
                signals = self._by_remote.get(key, {})
                signals.update({s: observation for s in signals_remote})
                self._touch(self._by_remote, key, signals, self.MAX_KEYS)
                if app:
                    pairs = self._pairs.get(owner, {})
                    self._touch(pairs, remote, now, self.MAX_PAIRS_PER_APP)
                    self._touch(self._pairs, owner, pairs, self.MAX_KEYS)
            candidates = {remote}
            if app and signals_app:
                candidates.update(self._pairs.get(owner, {}))
        for server in candidates:
            self._evaluate(owner, server, alert, now)

    def _evaluate(self, owner: tuple, remote: str, trigger: Alert, now: float) -> None:
        client, app = owner
        key = (owner, remote)
        with self._lock:
            if key in self._fired and now - self._fired[key] < self.window:
                return
            observed = {s: obs for table in (self._by_app.get(owner, {}), self._by_remote.get(key, {}))
                        for s, obs in table.items() if 0 <= now - obs[0] <= self.window}
        signals = set(observed)
        if not signals & {"untrusted_binary", "beacon"}:
            return
        if self._infra:
            try:
                infra = {t.lower() for t in self._infra(remote) or []}
            except Exception:  # noqa: BLE001
                infra = set()
            if infra & {"c2", "malware", "botnet"}:
                signals.add("c2_infra")
        # New software and a missing DNS name are context, not independent
        # evidence of compromise. A timer alone must never trigger a block.
        # Two sources of server reputation are still one kind of evidence.
        independent = len(signals & {"beacon", "untrusted_binary"}) + bool(signals & {"intel", "c2_infra"})
        if independent < 2:
            return
        with self._lock:
            if key in self._fired and now - self._fired[key] < self.window:
                return
            self._touch(self._fired, key, now, self.MAX_KEYS)
        ctx = dict(trigger.context or {})
        if ctx.get("remote_ip") != remote:
            ctx = {k: ctx[k] for k in ("app", "exe", "signature", "process") if k in ctx}
        ctx.update(remote_ip=remote, direction="outbound")
        endpoint = observed.get("beacon") or observed.get("intel")
        name = ctx.get("app") or (app.rsplit("/", 1)[-1] if app else client)
        host = ctx.get("remote_host") if ctx.get("remote_ip") == remote else None
        target = f"{host} ({remote})" if host else remote
        alert = Alert(
            alert_type=AlertType.CORRELATION,
            severity=Severity.CRITICAL,
            message=f"Likely command-and-control: {name} → {target}",
            src_ip=client,
            dst_ip=remote,
            dst_port=endpoint[3] if endpoint else trigger.dst_port,
            protocol=endpoint[4] if endpoint else trigger.protocol,
            timestamp=now,
            rule_id=self.RULE,
            mitre_technique="T1071",
            tags=["likely_c2", "c2", "correlation"],
            confidence=min(0.95, 0.5 + 0.15 * independent),
            evidence={
                "signals": sorted(signals),
                "reasons": [_SIGNAL_LABELS[s] for s in sorted(signals)],
                "supporting_alerts": [
                    {"time": obs[0], "alert_id": obs[1], "detection": obs[2]}
                    for obs in sorted(set(observed.values()))
                ],
                "exe": app if app and app.startswith("/") else None,
            },
            context=ctx,
        )
        self._busy.on = True
        try:
            self._emit(alert)
        finally:
            self._busy.on = False
