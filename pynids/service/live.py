"""
In-memory live state behind the dashboard, menu bar app, and widget.

:class:`LiveState` plugs into the engine twice:

* as a **packet observer** — per-packet traffic accounting by app and by
  remote endpoint (bytes, packets, hostnames, countries), a per-second
  rate history, and a per-minute timeline;
* as an **alert output** — counts by kind and severity, a recent-alerts
  ring buffer, and fan-out to Server-Sent-Events subscribers.

Everything is bounded, so memory stays flat on a machine that runs for
weeks.
"""
from __future__ import annotations

import queue
import threading
import time
from collections import Counter, OrderedDict, deque
from typing import Any, Deque, Dict, List, Optional

from ..alerts.classify import KIND_LABELS, KINDS, classify, detector_label
from ..alerts.guide import describe
from ..alerts.manager import BaseOutput
from ..alerts.mitre import TACTICS, technique
from ..alerts.model import Alert, Severity

_TIMELINE_MINUTES = 60
_RATE_SECONDS = 120


class LiveState(BaseOutput):
    def __init__(self, max_recent: int = 500, max_remotes: int = 3000, max_apps: int = 500) -> None:
        self._lock = threading.RLock()
        self.started = time.time()

        self.packets = 0
        self.bytes = 0
        self.kind_counts: Counter = Counter()
        self.severity_counts: Counter = Counter()
        self.recent: Deque[Dict[str, Any]] = deque(maxlen=max_recent)
        # Detection statistics for the "Detections" view (session totals).
        self.mitre_counts: Counter = Counter()
        self._detections: Dict[str, Dict[str, Any]] = {}   # rule id / detector → stats
        self._sources: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()  # offending IP → stats
        self._callbacks: OrderedDict = OrderedDict()

        # (unix_second, packets, bytes) — for the live throughput sparkline
        self._rate: Deque[List[float]] = deque(maxlen=_RATE_SECONDS)
        # minute bucket → {"events": n, "bytes": n, kinds…}
        self._timeline: "OrderedDict[int, Dict[str, int]]" = OrderedDict()

        self._apps: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._max_apps = max_apps
        self._remotes: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._max_remotes = max_remotes

        self._subscribers: List["queue.Queue[Dict[str, Any]]"] = []
        # Set on shutdown: open /api/stream handlers see it and return.
        self.streams_closed = threading.Event()

    # ------------------------------------------------------------------
    # Packet observer
    # ------------------------------------------------------------------

    def observe_packet(self, meta: Dict[str, Any], layer7: Dict[str, Any], ctx: Dict[str, Any]) -> None:
        size = int(meta.get("packet_len") or 0)
        now = time.time()
        sec = int(now)
        with self._lock:
            self.packets += 1
            self.bytes += size
            if self._rate and self._rate[-1][0] == sec:
                self._rate[-1][1] += 1
                self._rate[-1][2] += size
            else:
                self._rate.append([sec, 1, size])
            self._bucket(now)["bytes"] += size

            direction = ctx.get("direction")
            if self._callbacks and meta.get("payload_bytes") and not meta.get("tcp_retransmit"):
                self._observe_callback(meta, ctx, now)
            if direction not in ("outbound", "inbound", "transit"):
                return
            remote = ctx.get("remote_ip")
            app = ctx.get("app") or "Unattributed"
            host = ctx.get("remote_host")

            a = self._apps.get(app)
            if a is None:
                a = {"app": app, "bytes_out": 0, "bytes_in": 0, "packets": 0, "alerts": 0,
                     "remotes": set(), "hosts": Counter(), "countries": Counter(),
                     "first_seen": now, "process": ctx.get("process")}
                self._apps[app] = a
                if len(self._apps) > self._max_apps:
                    self._apps.popitem(last=False)
            else:
                self._apps.move_to_end(app)
            a["packets"] += 1
            a["bytes_out" if direction == "outbound" else "bytes_in"] += size
            a["last_seen"] = now
            if remote and len(a["remotes"]) < 5000:
                a["remotes"].add(remote)
            if host:
                a["hosts"][host] += size
            if ctx.get("country"):
                a["countries"][ctx["country"]] += size

            if not remote:
                return
            r = self._remotes.get(remote)
            if r is None:
                r = {"ip": remote, "bytes": 0, "packets": 0, "apps": set(), "alerts": 0,
                     "first_seen": now}
                self._remotes[remote] = r
                if len(self._remotes) > self._max_remotes:
                    self._remotes.popitem(last=False)
            else:
                self._remotes.move_to_end(remote)
            r["bytes"] += size
            r["packets"] += 1
            r["last_seen"] = now
            if len(r["apps"]) < 20:
                r["apps"].add(app)
            for key in ("remote_host", "country", "country_name", "city", "lat", "lon", "org", "asn"):
                if ctx.get(key) is not None:
                    r[key] = ctx[key]

    def _observe_callback(self, meta, ctx, now):
        # Count subsequent data for the exact program, client and service.
        # These are observations only. Never turn a later packet into an alert.
        owner = ctx.get("exe") or ctx.get("app")
        for inbound in (False, True):
            local, remote = ("dst", "src") if inbound else ("src", "dst")
            key = (owner, meta.get(local+"_ip"), meta.get(remote+"_ip"),
                   meta.get(remote+"_port"), meta.get("protocol"))
            row = self._callbacks.get(key)
            if row is not None:
                row["last_data"] = now
                row["bytes_in" if inbound else "bytes_out"] += len(meta["payload_bytes"])
                break

    def _track_callback(self, alert: Alert):
        correlated = alert.rule_id == "HOST-C2-LIKELY"
        if not (alert.dst_ip and (correlated or "beaconing" in alert.tags)):
            return
        ctx = alert.context
        owner = ctx.get("exe") or ctx.get("app")
        key = (owner, alert.src_ip, alert.dst_ip, alert.dst_port, alert.protocol)
        row = self._callbacks.get(key)
        if row is None:
            row = self._callbacks[key] = dict(
                app=ctx.get("app"), client=alert.src_ip, server=alert.dst_ip,
                port=alert.dst_port, protocol=alert.protocol, first_alert=alert.timestamp,
                last_data=None, bytes_in=0, bytes_out=0, count=0, correlated=False,
                severity=alert.severity.value, alert_id=alert.alert_id,
            )
            if len(self._callbacks) > 256:
                self._callbacks.popitem(last=False)
        self._callbacks.move_to_end(key)
        row["count"] += 1
        row["last_alert"] = alert.timestamp
        if alert.severity >= Severity(row["severity"]):
            row.update(severity=alert.severity.value, alert_id=alert.alert_id)
        if correlated:
            row["correlated"] = True
        else:
            row["period"] = alert.evidence.get("period_seconds") or alert.evidence.get("mean_interval_seconds")
            row["pattern"] = "One TCP connection" if "heartbeat" in alert.tags else "Repeated connections"

    def _bucket(self, now: float) -> Dict[str, int]:
        minute = int(now // 60) * 60
        bucket = self._timeline.get(minute)
        if bucket is None:
            bucket = {"events": 0, "bytes": 0, "threats": 0}
            self._timeline[minute] = bucket
            while len(self._timeline) > _TIMELINE_MINUTES:
                self._timeline.popitem(last=False)
        return bucket

    # ------------------------------------------------------------------
    # Alert output
    # ------------------------------------------------------------------

    def emit(self, alert: Alert) -> None:
        d = alert.to_dict()
        d["kind"] = classify(alert)
        d["about"] = describe(d)
        d["mitre"] = technique(alert.mitre_technique)
        with self._lock:
            self.kind_counts[d["kind"]] += 1
            self.severity_counts[alert.severity.value] += 1
            self.recent.append(d)
            self._track_callback(alert)
            self._count_detection(alert, d)
            bucket = self._bucket(alert.timestamp)
            bucket["events"] += 1
            if alert.severity >= Severity.HIGH or d["kind"] in ("threat", "attack"):
                bucket["threats"] += 1
            app = alert.context.get("app")
            if app and app in self._apps:
                self._apps[app]["alerts"] += 1
            remote = alert.context.get("remote_ip")
            if remote and remote in self._remotes:
                self._remotes[remote]["alerts"] += 1
            subscribers = list(self._subscribers)
        for q in subscribers:
            try:
                q.put_nowait({"type": "alert", "data": d})
            except queue.Full:
                pass

    def _count_detection(self, alert: Alert, d: Dict[str, Any]) -> None:
        """Session totals per technique, per detection and per offending address."""
        if alert.mitre_technique:
            self.mitre_counts[str(alert.mitre_technique).upper()] += 1
        name = alert.rule_id or _detector_label(alert)
        det = self._detections.get(name)
        if det is None:
            if len(self._detections) >= 500:
                return
            det = self._detections[name] = {
                "name": name, "type": alert.alert_type.value, "kind": d["kind"], "count": 0,
                "severity": alert.severity.value, "mitre": alert.mitre_technique,
                "first_seen": alert.timestamp, "example": alert.message,
            }
        det["count"] += 1
        det["last_seen"] = alert.timestamp
        det["example"] = alert.message
        if alert.severity.numeric > Severity(det["severity"]).numeric:
            det["severity"] = alert.severity.value

        # Who keeps triggering detections: the remote side when known,
        # otherwise the source address.  Privacy telemetry is left out.
        if d["kind"] not in ("threat", "attack", "host"):
            return
        ip = alert.context.get("remote_ip") or alert.src_ip
        if not ip:
            return
        src = self._sources.get(ip)
        if src is None:
            src = self._sources[ip] = {"ip": ip, "count": 0, "worst": alert.severity.value,
                                       "detections": set(), "first_seen": alert.timestamp}
            if len(self._sources) > 1000:
                self._sources.popitem(last=False)
        else:
            self._sources.move_to_end(ip)
        src["count"] += 1
        src["last_seen"] = alert.timestamp
        if len(src["detections"]) < 30:
            src["detections"].add(name)
        if alert.severity.numeric > Severity(src["worst"]).numeric:
            src["worst"] = alert.severity.value
        for key in ("remote_host", "country", "org"):
            if alert.context.get(key):
                src[key] = alert.context[key]

    def detections(self) -> Dict[str, Any]:
        """What fired this session: by ATT&CK tactic/technique, by detection, by address."""
        with self._lock:
            mitre = dict(self.mitre_counts)
            dets = [dict(v) for v in self._detections.values()]
            callbacks = [dict(row) for row in self._callbacks.values()]
            sources = [{**{k: v for k, v in s.items() if k != "detections"},
                        "detections": sorted(s["detections"])} for s in self._sources.values()]
        techniques = []
        tactics: Dict[str, int] = {}
        for tid, count in mitre.items():
            info = technique(tid) or {"id": tid, "name": None, "tactic": None, "url": None}
            techniques.append({**info, "count": count})
            tactic = info.get("tactic") or "Other"
            tactics[tactic] = tactics.get(tactic, 0) + count
        techniques.sort(key=lambda t: -t["count"])
        order = {name: i for i, name in enumerate(TACTICS)}
        return {
            "since": self.started,
            "tactics": [{"tactic": t, "count": c} for t, c in
                        sorted(tactics.items(), key=lambda kv: order.get(kv[0], 99))],
            "tactic_order": list(TACTICS),
            "techniques": techniques,
            "detections": sorted(dets, key=lambda x: -x["count"]),
            "callbacks": sorted(callbacks, key=lambda x: (-Severity(x["severity"]).numeric, -x["last_alert"])),
            "sources": sorted(sources, key=lambda s: (-Severity(s["worst"]).numeric, -s["count"]))[:100],
        }

    # ------------------------------------------------------------------
    # SSE subscriptions
    # ------------------------------------------------------------------

    def subscribe(self) -> "queue.Queue[Dict[str, Any]]":
        q: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=1000)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: "queue.Queue[Dict[str, Any]]") -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def close_streams(self) -> None:
        self.streams_closed.set()
        self.broadcast("bye", {})  # wake handlers blocked on their queue

    def broadcast(self, event_type: str, data: Dict[str, Any]) -> None:
        with self._lock:
            subscribers = list(self._subscribers)
        for q in subscribers:
            try:
                q.put_nowait({"type": event_type, "data": data})
            except queue.Full:
                pass

    # ------------------------------------------------------------------
    # Snapshots for the API
    # ------------------------------------------------------------------

    def rates(self) -> Dict[str, Any]:
        now = int(time.time())
        with self._lock:
            by_sec = {int(s): (p, b) for s, p, b in self._rate}
        series = [by_sec.get(s, (0, 0)) for s in range(now - 60, now)]
        last5 = series[-5:]
        return {
            "pps": round(sum(p for p, _ in last5) / 5, 1),
            "bps": round(sum(b for _, b in last5) * 8 / 5),
            "series_pps": [p for p, _ in series],
            "series_bps": [b * 8 for _, b in series],
        }

    def timeline(self) -> List[Dict[str, Any]]:
        now_min = int(time.time() // 60) * 60
        with self._lock:
            data = dict(self._timeline)
        out = []
        for i in range(_TIMELINE_MINUTES - 1, -1, -1):
            minute = now_min - i * 60
            b = data.get(minute, {"events": 0, "bytes": 0, "threats": 0})
            out.append({"t": minute, **b})
        return out

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            kinds = {k: self.kind_counts.get(k, 0) for k in KINDS}
            sev = {s.value: self.severity_counts.get(s.value, 0) for s in Severity}
            total = sum(self.kind_counts.values())
            last_alert = self.recent[-1] if self.recent else None
            top_apps = sorted(
                self._apps.values(), key=lambda a: a["bytes_out"] + a["bytes_in"], reverse=True
            )[:5]
            top = [{"app": a["app"], "bytes": a["bytes_out"] + a["bytes_in"],
                    "alerts": a["alerts"]} for a in top_apps]
            remotes = len(self._remotes)
            countries = len({r.get("country") for r in self._remotes.values() if r.get("country")})
            packets, total_bytes = self.packets, self.bytes
        return {
            "uptime": round(time.time() - self.started),
            "packets": packets,
            "bytes": total_bytes,
            "events_total": total,
            "kinds": kinds,
            "kind_labels": KIND_LABELS,
            "severity": sev,
            "last_alert": _brief(last_alert) if last_alert else None,
            "top_apps": top,
            "remote_count": remotes,
            "country_count": countries,
            "rates": self.rates(),
        }

    def apps(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = sorted(
                self._apps.values(), key=lambda a: a["bytes_out"] + a["bytes_in"], reverse=True
            )[:limit]
            return [{
                "app": a["app"],
                "process": a.get("process"),
                "bytes_out": a["bytes_out"],
                "bytes_in": a["bytes_in"],
                "packets": a["packets"],
                "alerts": a["alerts"],
                "remotes": len(a["remotes"]),
                "top_hosts": [h for h, _ in a["hosts"].most_common(6)],
                "countries": [c for c, _ in a["countries"].most_common(6)],
                "last_seen": a.get("last_seen"),
            } for a in rows]

    def remotes(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            rows = sorted(self._remotes.values(), key=lambda r: r["bytes"], reverse=True)[:limit]
            return [{**{k: v for k, v in r.items() if k != "apps"}, "apps": sorted(r["apps"])}
                    for r in rows]

    def remote(self, ip: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._remotes.get(ip)
            return {**{k: v for k, v in r.items() if k != "apps"}, "apps": sorted(r["apps"])} if r else None

    def remote_index(self) -> Dict[str, Dict[str, Any]]:
        """ip → {remote_host, country, org, bytes, alerts} (no copies of app sets)."""
        keep = ("remote_host", "country", "country_name", "city", "org", "asn", "bytes", "alerts", "last_seen")
        with self._lock:
            return {ip: {k: r.get(k) for k in keep} for ip, r in self._remotes.items()}

    def app(self, name: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            a = self._apps.get(name)
            if a is None:
                return None
            return {
                "app": a["app"], "process": a.get("process"),
                "bytes_out": a["bytes_out"], "bytes_in": a["bytes_in"], "packets": a["packets"],
                "alerts": a["alerts"], "remotes": sorted(a["remotes"])[:200],
                "hosts": [{"host": h, "bytes": b} for h, b in a["hosts"].most_common(40)],
                "countries": [{"country": c, "bytes": b} for c, b in a["countries"].most_common(40)],
                "first_seen": a.get("first_seen"), "last_seen": a.get("last_seen"),
            }

    def recent_alerts(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self.recent)[-limit:][::-1]


def _detector_label(alert: Alert) -> str:
    """A stable name for alerts that carry no rule id (built-in detectors)."""
    return detector_label(alert.tags or [], alert.alert_type.value)


def _brief(alert: Dict[str, Any]) -> Dict[str, Any]:
    ctx = alert.get("context") or {}
    ev = alert.get("evidence") or {}
    # The one thing the alert is *about*, for compact UIs (widget, menu bar).
    subject = (
        ev.get("resolved_ip") or ev.get("cname_target") or ev.get("query_name")
        or ev.get("host") or ev.get("sni") or ctx.get("remote_host") or ev.get("resolver")
        or ev.get("leaked_ip") or alert.get("dst_ip") or alert.get("src_ip")
    )
    if alert.get("kind") == "localhost" and alert.get("dst_port"):
        subject = f"{alert.get('dst_ip')}:{alert.get('dst_port')}"
    return {
        "alert_id": alert.get("alert_id"),
        "timestamp": alert.get("timestamp"),
        "severity": alert.get("severity"),
        "kind": alert.get("kind"),
        "title": KIND_LABELS.get(alert.get("kind") or "", "Alert"),
        "subject": subject,
        "message": alert.get("message"),
        "app": ctx.get("app"),
        "summary": (alert.get("about") or {}).get("summary"),
        "verdict": (alert.get("about") or {}).get("verdict"),
    }
