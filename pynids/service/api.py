"""
Local HTTP API for the dashboard, menu bar app, widget, and SwiftBar plugin.

Standard library only (``http.server``), bound to 127.0.0.1.

Security model
--------------
Anything on the machine can reach 127.0.0.1, including web pages in your
browser, which is exactly the "localhost probe" attack this tool detects.
So:

* **Host header allowlist** — requests must address ``127.0.0.1``,
  ``localhost``, or ``[::1]`` on our port.  This defeats DNS-rebinding
  attacks, where a malicious page makes its own hostname resolve to 127.0.0.1.
* **Token** — every ``/api/*`` route except ``/api/health`` and
  ``/api/widget`` needs the random token from the data directory, sent as the
  ``X-PyNIDS-Token`` header, as ``?token=`` (older clients), or as the
  dashboard's session cookie.
* **Dashboard session** — the token is never put into the page.  ``pynids
  open`` and the menu bar app open ``/?auth=<token>``, which answers with a
  redirect to ``/`` and an HttpOnly, SameSite=Strict cookie derived from the
  token; ``/`` without that cookie shows a "locked" page.  The page is served
  with a strict Content-Security-Policy (per-response script nonce).
* **Origin check** — requests that change state are rejected if they carry a
  foreign ``Origin``.
* **No CORS headers** — other origins cannot read responses.

``/api/widget`` is unauthenticated so the sandboxed WidgetKit extension
(which cannot read the token file) can use it; it only returns counts and
the latest alert headline.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import queue
import re
import secrets
import sqlite3
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, unquote, urlparse

from .. import __version__
from ..alerts.classify import classify, detector_label
from ..alerts.guide import describe
from ..alerts.mitre import technique as mitre_technique
from .live import LiveState, _brief

logger = logging.getLogger(__name__)

_SEV_NUM = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SESSION_COOKIE = "pynids_session"
# Manual blocks: 0 / missing means the default; every block expires.
BLOCK_TTL_DEFAULT, BLOCK_TTL_MIN, BLOCK_TTL_MAX = 3600.0, 60.0, 7 * 86400.0
_WIDGET_CACHE_S = 3.0

_CSP = ("default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-src 'self' about:; object-src 'none'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
_INLINE_SCRIPT = re.compile(r"<script(?![^>]*\b(?:src|nonce)=)([^>]*)>", re.I)

_LOCKED_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PyNIDS — locked</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#1c2330;--muted:#5d6775}
@media (prefers-color-scheme:dark){:root{--bg:#12161c;--fg:#e6e9ee;--muted:#9aa4b2}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:0 16px}
main{max-width:30rem}h1{font-size:1.3rem;margin:0 0 .5rem}p{color:var(--muted);margin:.4rem 0}
code{font:13px ui-monospace,Menlo,monospace;color:var(--fg)}
</style></head><body><main>
<h1>The PyNIDS dashboard is locked</h1>
<p>Open it with <code>pynids open</code> in a terminal, or with <b>Open Dashboard</b> in the PyNIDS menu bar app.</p>
<p>That signs this browser in; the link only works on this Mac.</p>
</main></body></html>
"""


def session_value(token: str) -> str:
    """The dashboard cookie: hex HMAC-SHA256(key=token, msg=b"pynids-session")."""
    return hmac.new(token.encode("utf-8"), b"pynids-session", hashlib.sha256).hexdigest()


def _canonical_ip(raw: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(raw or "").strip()))
    except ValueError:
        raise _BadRequest(f"{str(raw)[:60]!r} is not a valid IP address") from None


def _block_ttl(raw: Any) -> float:
    if raw in (None, "", 0):
        return BLOCK_TTL_DEFAULT
    if isinstance(raw, bool):
        raise _BadRequest("ttl must be a number of seconds")
    try:
        ttl = float(raw)
    except (TypeError, ValueError):
        raise _BadRequest("ttl must be a number of seconds") from None
    if ttl != ttl:  # NaN
        raise _BadRequest("ttl must be a number of seconds")
    if ttl == 0:
        return BLOCK_TTL_DEFAULT
    return min(BLOCK_TTL_MAX, max(BLOCK_TTL_MIN, ttl))


class ServiceContext:
    """Everything the API needs, assembled by the daemon."""

    def __init__(
        self,
        live: LiveState,
        token: str,
        db_path: Optional[Path] = None,
        status: Optional[Callable[[], Dict[str, Any]]] = None,
        blocker: Any = None,
        notifier: Any = None,
        explain: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        update_feeds: Optional[Callable[[], List[Dict[str, Any]]]] = None,
        feed_status: Optional[Callable[[], List[Dict[str, Any]]]] = None,
        set_detection: Optional[Callable[[bool], Dict[str, Any]]] = None,
        inspector: Any = None,
        allowlist: Any = None,
        investigate: Optional[Callable[[str], Dict[str, Any]]] = None,
        baseline: Any = None,
        updater: Any = None,
        workbench: Any = None,
        emails: Any = None,
        set_notifications: Optional[Callable[[bool], bool]] = None,
        engine: Any = None,
        incidents: Any = None,
        reputation: Any = None,
    ) -> None:
        self.live = live
        self.token = token
        self.db_path = Path(db_path) if db_path else None
        self.status = status or (lambda: {})
        self.blocker = blocker
        self.notifier = notifier
        self.explain = explain
        self.update_feeds = update_feeds
        self.feed_status = feed_status or (lambda: [])
        self.set_detection = set_detection
        self.inspector = inspector
        self.allowlist = allowlist
        self.investigate = investigate
        self.baseline = baseline
        self.updater = updater
        self.workbench = workbench
        self.emails = emails
        self.set_notifications = set_notifications
        self.engine = engine
        self.incidents = incidents
        self.reputation = reputation
        self._widget_lock = threading.Lock()
        self._widget_cache: Optional[tuple] = None  # (monotonic time, payload)
        self._explain_lock = threading.Lock()
        self._investigate_lock = threading.Lock()
        if self.db_path:
            self._init_explanations()

    # --- persistence helpers --------------------------------------------

    def db(self) -> Optional[sqlite3.Connection]:
        if not self.db_path or not self.db_path.exists():
            return None
        conn = sqlite3.connect(str(self.db_path), timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_explanations(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5)
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS explanations ("
                " alert_id TEXT PRIMARY KEY, created REAL, model TEXT,"
                " verdict TEXT, text TEXT)"
            )
            conn.commit()
        finally:
            conn.close()

    def find_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        for a in self.live.recent_alerts(limit=10_000):
            if a.get("alert_id") == alert_id:
                return a
        conn = self.db()
        if conn is None:
            return None
        try:
            row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            return _row_to_alert(row) if row else None
        except sqlite3.Error:
            return None
        finally:
            conn.close()

    def investigation_bundle(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Collect direct evidence links only. Never run a lookup or AI request."""
        evidence = alert.get("evidence") or {}
        references = [*(evidence.get("chain") or []), *(evidence.get("supporting_alerts") or []),
                      evidence.get("triggered_by"), (alert.get("context") or {}).get("response")]
        ids = list(dict.fromkeys(r["alert_id"] for r in references
                                 if isinstance(r, dict) and isinstance(r.get("alert_id"), str)
                                 and r["alert_id"] != alert["alert_id"]))
        related, missing = [], []
        for record_id in ids[:50]:
            record = self.find_alert(record_id)
            if record:
                related.append(record)
            else:
                missing.append(record_id)
        blocks = [vars(b) for b in self.blocker.list() if b.alert_id == alert["alert_id"]] if self.blocker else []
        return {"schema": "pynids.alert.v1", "exported_at": time.time(), "alert": alert,
                "related_alerts": related, "missing_alert_ids": missing, "omitted_alert_ids": ids[50:],
                "current_blocks_for_alert": blocks}


# ---------------------------------------------------------------------------
# Row helpers
# ---------------------------------------------------------------------------

def _row_to_alert(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    for key in ("tags", "evidence", "context"):
        try:
            d[key] = json.loads(d.get(key) or ("[]" if key == "tags" else "{}"))
        except ValueError:
            d[key] = [] if key == "tags" else {}
    d["kind"] = classify(d)
    d["about"] = describe(d)
    d["mitre"] = mitre_technique(d.get("mitre_technique"))
    return d


class _BadRequest(ValueError):
    """A malformed request parameter (answered with 400, not 500)."""


def _num(query: Dict[str, List[str]], name: str, default: Any = None, cast: Callable = int,
         lo: Optional[float] = None, hi: Optional[float] = None) -> Any:
    """Read a numeric query parameter, clamped to [lo, hi]."""
    raw = (query.get(name) or [None])[0]
    if raw in (None, ""):
        return default
    try:
        value = cast(raw)
    except (TypeError, ValueError):
        raise _BadRequest(f"{name} must be a number") from None
    if lo is not None:
        value = max(lo, value)
    if hi is not None:
        value = min(hi, value)
    return value


def _fts_query(text: str) -> str:
    """Turn free text into a safe FTS5 query (each word quoted, AND-ed)."""
    words = re.findall(r"[\w.:\-]+", text)
    return " ".join('"' + w.replace('"', "") + '"' for w in words[:8])


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = f"PyNIDS/{__version__}"
    ctx: ServiceContext  # set on the subclass created by make_server
    port: int

    # Silence default stderr logging; route through logging at debug.
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401
        logger.debug("api: " + fmt, *args)

    # --- plumbing ---------------------------------------------------------

    def _allowed_host(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        allowed = {f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}"}
        return host in allowed

    def _allowed_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return origin.lower() in {f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}",
                                  f"http://[::1]:{self.port}"}

    def _token_ok(self, supplied: str) -> bool:
        return bool(self.ctx.token) and hmac.compare_digest(supplied.encode("utf-8"),
                                                            self.ctx.token.encode("utf-8"))

    def _session_ok(self) -> bool:
        if not self.ctx.token:
            return False
        # Not SimpleCookie: cookies are shared by every service on 127.0.0.1, and
        # one it can't parse (a JSON value, a space) makes it drop all that follow.
        expected = session_value(self.ctx.token).encode("utf-8")
        for header in self.headers.get_all("Cookie") or []:
            for pair in header.split(";"):
                name, sep, value = pair.strip().partition("=")
                if sep and name == SESSION_COOKIE and hmac.compare_digest(
                        value.strip().strip('"').encode("utf-8"), expected):
                    return True
        return False

    def _authorized(self, query: Dict[str, List[str]]) -> bool:
        return (self._token_ok(self.headers.get("X-PyNIDS-Token") or "")
                or self._token_ok((query.get("token") or [""])[0])
                or self._session_ok())

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, default=_json_default).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: int, message: str) -> None:
        self._send_json({"error": message}, status)

    def _content_length(self) -> int:
        raw = (self.headers.get("Content-Length") or "0").strip()
        if not (raw.isascii() and raw.isdigit()):  # isdigit() alone accepts "²", which int() rejects
            raise _BadRequest("invalid Content-Length")
        return int(raw)

    def _body(self) -> Dict[str, Any]:
        length = self._content_length()
        if length <= 0 or length > 65536:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _route(self, method: str) -> None:
        if not self._allowed_host():
            self._error(HTTPStatus.FORBIDDEN, "invalid Host header")
            return
        url = urlparse(self.path)
        path = url.path.rstrip("/") or "/"
        query = parse_qs(url.query)

        if method == "GET" and path == "/":
            self._front_door(query)
            return
        if method == "GET" and path == "/api/health":
            self._send_json({"ok": True, "version": __version__})
            return
        if method == "GET" and path == "/api/widget":
            self._send_json(self._widget_cached())
            return
        if method == "GET" and path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return
        if not path.startswith("/api/"):
            self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        if not self._authorized(query):
            self._error(HTTPStatus.UNAUTHORIZED, "missing or invalid token")
            return
        if method != "GET" and not self._allowed_origin():
            # The Thunderbird add-on may submit messages; web pages can't
            # forge a moz-extension:// origin, and the token is still required.
            thunderbird = (method == "POST" and path == "/api/soc/email"
                           and (self.headers.get("Origin") or "").lower().startswith("moz-extension://"))
            if not thunderbird:
                self._error(HTTPStatus.FORBIDDEN, "cross-origin request rejected")
                return

        try:
            self._dispatch(method, path, query)
        except BrokenPipeError:
            pass
        except _BadRequest as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
        except Exception as exc:  # noqa: BLE001 — never kill the server thread
            logger.exception("API error on %s %s", method, path)
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))

    def do_GET(self) -> None:  # noqa: N802
        self._route("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._route("POST")

    def do_DELETE(self) -> None:  # noqa: N802
        self._route("DELETE")

    # --- routes -------------------------------------------------------------

    def _dispatch(self, method: str, path: str, query: Dict[str, List[str]]) -> None:
        ctx = self.ctx

        if method == "GET" and path == "/api/summary":
            data = ctx.live.summary()
            data["status"] = ctx.status()
            data["level"] = _threat_level(ctx.live)
            entries = ctx.blocker.list() if ctx.blocker else []
            data["simulated_blocks"] = sum(bool(getattr(e, "simulated", False)) for e in entries)
            data["blocked"] = len(entries) - data["simulated_blocks"]
            self._send_json(data)
        elif method == "GET" and path == "/api/alerts":
            self._send_json(self._alerts(query))
        elif method == "GET" and path == "/api/apps":
            self._send_json(ctx.live.apps(limit=_num(query, "limit", 100, lo=1, hi=1000)))
        elif method == "GET" and path == "/api/remotes":
            self._send_json(ctx.live.remotes(limit=_num(query, "limit", 500, lo=1, hi=5000)))
        elif method == "GET" and path == "/api/timeline":
            self._send_json(ctx.live.timeline())
        elif method == "GET" and path == "/api/stream":
            self._stream()
        elif method == "GET" and path == "/api/flows":
            self._send_json(self._flows(query))
        elif method == "GET" and path == "/api/rules":
            if ctx.engine is None:
                self._send_json({"files": [], "rules": [], "problems": [], "detectors": []})
            else:
                self._send_json(ctx.engine.rules())
        elif method == "GET" and path == "/api/detections":
            self._send_json(ctx.live.detections())
        elif method == "GET" and path == "/api/alerts/export":
            self._export_alerts(query)
        elif method == "GET" and path == "/api/intel":
            self._send_json(ctx.feed_status())
        elif method == "POST" and path == "/api/intel/update":
            if not ctx.update_feeds:
                self._error(HTTPStatus.NOT_IMPLEMENTED, "feed updates unavailable")
                return
            self._send_json(ctx.update_feeds())
        elif path == "/api/blocks" or path.startswith("/api/blocks/"):
            self._blocks(method, path)
        elif method == "POST" and path.startswith("/api/explain/"):
            self._explain(unquote(path[len("/api/explain/"):]))
        elif path == "/api/incidents" or path.startswith("/api/incidents/"):
            self._incidents(method, path, query)
        elif path == "/api/reputation":
            self._reputation(method, query)
        elif method == "GET" and path.startswith("/api/alerts/"):
            alert = ctx.find_alert(unquote(path[len("/api/alerts/"):]))
            if alert:
                if ctx.incidents is not None:
                    alert = {**alert, "incident_id": ctx.incidents.incident_of(alert["alert_id"])}
                if query.get("bundle") == ["1"]:
                    self._send_json(ctx.investigation_bundle(alert))
                else:
                    self._send_json(alert)
            else:
                self._error(HTTPStatus.NOT_FOUND, "alert not found")
        elif method == "POST" and path == "/api/notifications/poll":
            if not self._token_ok(self.headers.get("X-PyNIDS-Token") or ""):
                self._error(HTTPStatus.FORBIDDEN, "native client token required")
                return
            ack = self._body().get("ack")
            self._send_json({"banner": ctx.notifier.poll(ack) if ctx.notifier else None})
        elif method == "POST" and path == "/api/notifications":
            if not ctx.notifier:
                self._error(HTTPStatus.NOT_IMPLEMENTED, "notifications unavailable")
                return
            enabled = bool(self._body().get("enabled", True))
            if ctx.set_notifications:
                enabled = ctx.set_notifications(enabled)
            else:
                ctx.notifier.enabled = enabled
            self._send_json({"enabled": enabled})
        elif method == "GET" and path == "/api/attention":
            self._send_json(self._attention())
        elif method == "GET" and path.startswith("/api/apps/"):
            name = unquote(path[len("/api/apps/"):])
            app = ctx.live.app(name)
            if not app:
                self._error(HTTPStatus.NOT_FOUND, "app not seen this session")
                return
            if ctx.baseline is not None:
                app["usual_countries"] = ctx.baseline.values(name, "country")
            self._send_json(app)
        elif path in ("/api/connections", "/api/program", "/api/launch-items", "/api/devices",
                      "/api/devices/scan") or path.startswith("/api/dossier/"):
            self._host(method, path, query)
        elif path == "/api/allowlist" or path.startswith("/api/allowlist/"):
            self._allowlist(method, path)
        elif method == "POST" and path == "/api/investigate":
            self._investigate()
        elif method == "GET" and path == "/api/baseline":
            self._send_json(ctx.baseline.status() if ctx.baseline is not None else {"enabled": False})
        elif path in ("/api/update", "/api/update/check"):
            self._update(method, path)
        elif path == "/api/soc/email" or path.startswith("/api/soc/email/"):
            self._email(method, path, query)
        elif path.startswith("/api/soc/"):
            self._soc(method, path, query)
        elif method == "POST" and path == "/api/detection":
            if not ctx.set_detection:
                self._error(HTTPStatus.NOT_IMPLEMENTED, "pausing detection is unavailable")
                return
            self._send_json(ctx.set_detection(bool(self._body().get("enabled", True))))
        else:
            self._error(HTTPStatus.NOT_FOUND, "not found")

    def _front_door(self, query: Dict[str, List[str]]) -> None:
        """``/?auth=<token>`` signs the browser in; ``/`` needs the session cookie."""
        if "auth" in query:
            if self._token_ok(query["auth"][0]):
                self.send_response(HTTPStatus.SEE_OTHER)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", f"{SESSION_COOKIE}={session_value(self.ctx.token)}; "
                                               "HttpOnly; SameSite=Strict; Path=/")
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
            else:
                self._serve_locked()
            return
        if self._session_ok():
            self._serve_dashboard()
        else:
            self._serve_locked()

    def _send_html(self, html: str, status: int, csp: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _serve_locked(self) -> None:
        self._send_html(_LOCKED_PAGE, HTTPStatus.UNAUTHORIZED,
                        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")

    def _serve_dashboard(self) -> None:
        try:
            html = resources.files("pynids.web").joinpath("dashboard.html").read_text("utf-8")
        except (FileNotFoundError, ModuleNotFoundError):
            self._error(HTTPStatus.NOT_FOUND, "dashboard not installed")
            return
        nonce = secrets.token_urlsafe(18)
        html = html.replace("__PYNIDS_NONCE__", nonce)
        html = _INLINE_SCRIPT.sub(lambda m: f'<script nonce="{nonce}"{m.group(1)}>', html)
        self._send_html(html, HTTPStatus.OK, _CSP.format(nonce=nonce))

    def _widget_cached(self) -> Dict[str, Any]:
        # Unauthenticated, so any web page can hit it: don't rescan sockets per request.
        ctx = self.ctx
        with ctx._widget_lock:
            cached = ctx._widget_cache
            if cached and time.monotonic() - cached[0] < _WIDGET_CACHE_S:
                return cached[1]
            data = self._widget()
            ctx._widget_cache = (time.monotonic(), data)
            return data

    def _widget(self) -> Dict[str, Any]:
        live = self.ctx.live
        s = live.summary()
        k = s["kinds"]
        # What needs attention *now*: MEDIUM+ alerts from the last hour.
        cutoff = time.time() - 3600
        notable = [a for a in live.recent_alerts(limit=500)
                   if (a.get("timestamp") or 0) >= cutoff and _SEV_NUM.get(a.get("severity"), 0) >= 2]
        # Most severe first, one row per (kind, subject) so repeats don't crowd the list.
        rows, seen = [], set()
        for a in sorted(notable, key=lambda a: (-_SEV_NUM.get(a.get("severity"), 0), -(a.get("timestamp") or 0))):
            b = _brief(a)
            key = (b["kind"], b["subject"])
            if key not in seen:
                seen.add(key)
                rows.append(b)
        host = self._host_counts()
        status = self.ctx.status()
        return {
            "flagged_programs": host.get("flagged_programs"),
            "exposed_ports": host.get("exposed_ports"),
            "paused": bool(status.get("paused")),
            "degraded": bool(status.get("warnings")),
            "recent_notable": len(notable),
            "recent_high": sum(1 for a in notable if _SEV_NUM.get(a.get("severity"), 0) >= 3),
            "notable_alerts": rows[:3],
            "total_bytes": s["bytes"],
            "ok": True,
            "level": _threat_level(live),
            "events_total": s["events_total"],
            "threats": k.get("threat", 0) + k.get("attack", 0),
            "trackers": k.get("tracker", 0) + k.get("beacon", 0),
            "leaks": k.get("webrtc", 0) + k.get("localhost", 0),
            "encrypted_dns": k.get("doh", 0),
            "blocked": len(self.ctx.blocker.list()) if self.ctx.blocker and not status.get("dry_run") else 0,
            "pps": s["rates"]["pps"],
            "bps": s["rates"]["bps"],
            "series_bps": s["rates"]["series_bps"][-30:],
            "top_apps": [a for a in s["top_apps"] if a["app"] != "Unattributed"][:4],
            "countries": s["country_count"],
            "last_alert": s["last_alert"],
            "uptime": s["uptime"],
            "status": status.get("state", "running"),
        }

    def _alerts(self, query: Dict[str, List[str]]) -> List[Dict[str, Any]]:
        q1 = lambda name, default=None: (query.get(name) or [default])[0]  # noqa: E731
        limit = _num(query, "limit", 200, lo=1, hi=1000)
        kind = q1("kind")
        conn = self.ctx.db()
        rule, mitre, tactic = q1("rule"), q1("mitre"), (q1("tactic") or "").strip()
        # Built-in detectors carry no rule id: "detector=beaconing" selects them by their label.
        detector = (q1("detector") or "").strip()
        if detector and not detector.startswith("detector:"):
            detector = "detector:" + detector

        def by_detector(a: Dict[str, Any]) -> bool:
            return not a.get("rule_id") and detector_label(a.get("tags") or (), a.get("alert_type") or "") == detector

        def in_tactic(technique_id: Optional[str]) -> bool:
            if not technique_id:
                return False
            info = mitre_technique(technique_id) or {}
            return (info.get("tactic") or "Other").lower() == tactic.lower()

        if conn is None:
            rows = self.ctx.live.recent_alerts(
                limit=limit if not (kind or rule or mitre or tactic or detector) else 1000)
            return [r for r in rows
                    if (not kind or r.get("kind") == kind)
                    and (not detector or by_detector(r))
                    and (not rule or r.get("rule_id") == rule)
                    and (not mitre or r.get("mitre_technique") == mitre)
                    and (not tactic or in_tactic(r.get("mitre_technique")))][:limit]
        clauses, params = [], []
        min_sev = (q1("min_severity") or "LOW").upper()
        if _SEV_NUM.get(min_sev, 1) > 1:
            clauses.append("severity_numeric >= ?")
            params.append(_SEV_NUM[min_sev])
        since = _num(query, "since", cast=float)
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        until = _num(query, "until", cast=float)
        if until is not None:
            clauses.append("timestamp < ?")
            params.append(until)
        if q1("app"):
            clauses.append("app = ?")
            params.append(q1("app"))
        if rule:
            clauses.append("rule_id = ?")
            params.append(rule)
        if mitre:
            clauses.append("mitre_technique = ?")
            params.append(mitre)
        if detector:
            clauses.append("(rule_id IS NULL OR rule_id = '')")
        if tactic:
            # Sub-techniques inherit the tactic of their parent, so match on the parent id too.
            clauses.append("mitre_technique IS NOT NULL AND mitre_technique != ''")
        if q1("q"):
            fts = _fts_query(q1("q"))
            if fts:
                clauses.append("rowid IN (SELECT rowid FROM alerts_fts WHERE alerts_fts MATCH ?)")
                params.append(fts)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        fetch = limit if not (kind or tactic or detector) else min(limit * 10, 5000)
        try:
            rows = conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY timestamp DESC LIMIT ?",
                (*params, fetch),
            ).fetchall()
        except sqlite3.Error as exc:
            logger.debug("alerts query failed: %s", exc)
            rows = []
        finally:
            conn.close()
        out = [_row_to_alert(r) for r in rows]
        if kind:
            out = [a for a in out if a["kind"] == kind]
        if tactic:
            out = [a for a in out if in_tactic(a.get("mitre_technique"))]
        if detector:
            out = [a for a in out if by_detector(a)]
        return out[:limit]

    def _flows(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """The live connection table, optionally filtered by a search string."""
        engine = self.ctx.engine
        if engine is None:
            return {"counts": {}, "flows": [], "total": 0}
        limit = _num(query, "limit", 300, lo=1, hi=2000)
        sort = (query.get("sort") or ["recent"])[0]
        needle = ((query.get("q") or [""])[0] or "").strip().lower()
        state = ((query.get("state") or [""])[0] or "").strip().lower()
        # Filtering needs the whole table; otherwise only the page asked for.
        rows = engine.flows(limit=100_000 if (needle or state) else limit, sort=sort)
        if state:
            rows = [r for r in rows if r["outcome"] == state or r["state"] == state]
        if needle:
            def _match(r: Dict[str, Any]) -> bool:
                hay = " ".join(str(r.get(k) or "") for k in (
                    "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "app_proto",
                    "server_name", "app", "outcome"))
                return needle in hay.lower()
            rows = [r for r in rows if _match(r)]
        total = len(rows)
        rows = rows[:limit]
        index = self.ctx.live.remote_index()
        for r in rows:
            geo = index.get(r["dst_ip"]) or index.get(r["src_ip"]) or {}
            r["country"] = geo.get("country")
            r["org"] = geo.get("org")
            if not r.get("server_name") and geo.get("remote_host"):
                r["server_name"] = geo["remote_host"]
        return {"counts": engine.flow_counts(), "flows": rows, "total": total}

    def _export_alerts(self, query: Dict[str, List[str]]) -> None:
        """Download the alerts matching the usual filters as JSON lines or CSV."""
        fmt = ((query.get("format") or ["jsonl"])[0] or "jsonl").lower()
        query = {**query, "limit": [(query.get("limit") or ["1000"])[0]]}
        rows = self._alerts(query)
        if fmt == "csv":
            import csv
            import io
            buf = io.StringIO()
            writer = csv.writer(buf)
            cols = ["timestamp", "severity", "kind", "rule_id", "mitre_technique", "message", "src_ip",
                    "src_port", "dst_ip", "dst_port", "protocol", "app", "remote_host", "country",
                    "confidence", "alert_id"]
            writer.writerow(cols)
            for a in rows:
                ctx = a.get("context") or {}
                flat = {**a, "app": ctx.get("app"), "remote_host": ctx.get("remote_host"),
                        "country": ctx.get("country")}
                writer.writerow([_csv_cell(flat.get(c)) for c in cols])
            body, ctype, name = buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8", "pynids-alerts.csv"
        else:
            lines = [json.dumps({k: v for k, v in a.items() if k != "about"}, default=_json_default)
                     for a in rows]
            body = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
            ctype, name = "application/x-ndjson; charset=utf-8", "pynids-alerts.jsonl"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _stream(self) -> None:
        q = self.ctx.live.subscribe()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        closed = self.ctx.live.streams_closed
        try:
            self.wfile.write(b"retry: 3000\n\n")
            self.wfile.flush()
            last_tick = 0.0
            while not closed.is_set():
                try:
                    event = q.get(timeout=1.0)
                    if closed.is_set():
                        break
                    payload = json.dumps(event["data"], default=_json_default)
                    self.wfile.write(f"event: {event['type']}\ndata: {payload}\n\n".encode())
                except queue.Empty:
                    pass
                now = time.monotonic()
                if now - last_tick >= 2.0:
                    last_tick = now
                    tick = {"rates": self.ctx.live.rates(), "packets": self.ctx.live.packets}
                    self.wfile.write(f"event: tick\ndata: {json.dumps(tick)}\n\n".encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.ctx.live.unsubscribe(q)

    def _blocks(self, method: str, path: str) -> None:
        blocker = self.ctx.blocker
        if blocker is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, "blocking is unavailable (daemon not root?)")
            return
        from ..response.pf import BlockRefused

        if method == "GET" and path == "/api/blocks":
            self._send_json([e.__dict__ for e in blocker.list()])
        elif method == "POST" and path == "/api/blocks":
            body = self._body()
            ip = _canonical_ip(body.get("ip"))
            ttl = _block_ttl(body.get("ttl"))
            try:
                entry = blocker.block(
                    ip, reason=str(body.get("reason") or "Blocked from dashboard")[:300],
                    ttl=ttl, source="manual",
                    alert_id=body.get("alert_id"),
                )
            except BlockRefused as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            except RuntimeError as exc:
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))
                return
            self.ctx.live.broadcast("block", entry.__dict__)
            self._send_json(entry.__dict__, HTTPStatus.CREATED)
        elif method == "DELETE" and path.startswith("/api/blocks/"):
            ip = _canonical_ip(unquote(path[len("/api/blocks/"):]))
            removed = blocker.unblock(ip)
            self.ctx.live.broadcast("unblock", {"ip": ip})
            self._send_json({"ip": ip, "removed": removed})
        else:
            self._error(HTTPStatus.NOT_FOUND, "not found")

    # --- static assets (vendored map libraries, dashboard modules) ------------

    _STATIC_TYPES = {".js": "application/javascript; charset=utf-8", ".json": "application/json",
                     ".css": "text/css; charset=utf-8"}

    def _serve_static(self, name: str) -> None:
        # Flat directories, fixed extensions: no path traversal possible.
        if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]*\.(js|json|css)", name):
            self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        body = None
        # vendor/ holds pinned third-party files (cache for a day); app/ is our
        # own code, which changes on every update (always revalidate).
        for folder, cache in (("vendor", "public, max-age=86400"), ("app", "no-cache")):
            try:
                body = resources.files("pynids.web").joinpath(folder, name).read_bytes()
                break
            except (FileNotFoundError, ModuleNotFoundError, IsADirectoryError, NotADirectoryError):
                continue
        if body is None:
            self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        self.send_response(200)
        self.send_header("Content-Type", self._STATIC_TYPES[name[name.rfind("."):]])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    # --- host inspection ------------------------------------------------------

    def _host(self, method: str, path: str, query: Dict[str, List[str]]) -> None:
        insp = self.ctx.inspector
        if insp is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, "host inspection is unavailable")
            return
        q1 = lambda name, default=None: (query.get(name) or [default])[0]  # noqa: E731
        flag = lambda name: q1(name) in ("1", "true", "yes")  # noqa: E731
        if method == "GET" and path == "/api/connections":
            self._send_json(insp.connections(include_local=flag("local")))
        elif method == "GET" and path == "/api/program":
            exe = q1("exe") or ""
            if not exe.startswith("/"):
                self._error(HTTPStatus.BAD_REQUEST, "exe must be an absolute path")
                return
            self._send_json(insp.program(exe))
        elif method == "GET" and path.startswith("/api/dossier/"):
            try:
                self._send_json(insp.dossier(unquote(path[len("/api/dossier/"):]),
                                             external=flag("external"), refresh=flag("refresh")))
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
        elif method == "GET" and path == "/api/launch-items":
            self._send_json(insp.launch_items(refresh=flag("refresh")))
        elif method == "GET" and path == "/api/devices":
            from ..host.lan import nmap_path
            self._send_json({"devices": insp.lan.devices() if insp.lan else [],
                             "nmap": bool(nmap_path())})
        elif method == "POST" and path == "/api/devices/scan":
            if insp.lan is None:
                self._error(HTTPStatus.NOT_IMPLEMENTED, "LAN inventory is unavailable")
                return
            ip = str(self._body().get("ip") or "").strip()
            try:
                self._send_json(insp.lan.scan(ip))
            except PermissionError as exc:
                self._error(HTTPStatus.FORBIDDEN, str(exc))
            except RuntimeError as exc:
                self._error(HTTPStatus.BAD_GATEWAY, str(exc))
        else:
            self._error(HTTPStatus.NOT_FOUND, "not found")

    def _allowlist(self, method: str, path: str) -> None:
        al = self.ctx.allowlist
        if al is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, "allowlist unavailable")
            return
        if method == "GET" and path == "/api/allowlist":
            self._send_json(al.rules())
        elif method == "POST" and path == "/api/allowlist":
            body = self._body()
            if body.get("ip") not in (None, ""):
                body["ip"] = _canonical_ip(body["ip"])
            try:
                rule = al.add(note=str(body.get("note") or ""),
                              **{k: body.get(k) for k in ("kind", "rule_id", "app", "host", "ip")})
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self.ctx.live.broadcast("allowlist", {"added": rule})
            self._send_json(rule, HTTPStatus.CREATED)
        elif method == "DELETE" and path.startswith("/api/allowlist/"):
            removed = al.remove(unquote(path[len("/api/allowlist/"):]))
            self.ctx.live.broadcast("allowlist", {"removed": removed})
            self._send_json({"removed": removed})
        else:
            self._error(HTTPStatus.NOT_FOUND, "not found")

    def _update(self, method: str, path: str) -> None:
        upd = self.ctx.updater
        if upd is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, "updates are unavailable")
            return
        from .updater import UpdateError

        if method == "GET" and path == "/api/update":
            self._send_json(upd.status())
        elif method == "POST" and path == "/api/update/check":
            self._send_json(upd.check())
        elif method == "POST" and path == "/api/update":
            try:
                self._send_json(upd.apply(), HTTPStatus.ACCEPTED)
            except UpdateError as exc:
                self._error(HTTPStatus.CONFLICT, str(exc))
        else:
            self._error(HTTPStatus.NOT_FOUND, "not found")

    def _raw_body(self, limit: int) -> bytes:
        length = self._content_length()
        if length <= 0:
            raise _BadRequest("empty body")
        if length > limit:
            raise _BadRequest(f"body larger than {limit // (1024 * 1024)} MB")
        chunks, left = [], length
        while left:
            chunk = self.rfile.read(min(left, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        return b"".join(chunks)

    def _send_bytes(self, body: bytes, filename: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _email(self, method: str, path: str, query: Dict[str, List[str]]) -> None:
        store = self.ctx.emails
        if store is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, "email analysis is unavailable")
            return
        from ..soc.mail.mime import visible
        from ..soc.mail.store import MAX_EMAIL

        if path == "/api/soc/email":
            if method == "POST":
                data = self._raw_body(MAX_EMAIL)
                name = unquote(self.headers.get("X-Filename") or "")[:200] or None
                source = (self.headers.get("X-Source") or "upload")[:40]
                try:
                    result = store.add(data, name, source)
                except ValueError as exc:
                    raise _BadRequest(str(exc)) from None
                self._send_json(result, HTTPStatus.CREATED)
            elif method == "GET":
                self._send_json(store.list(limit=_num(query, "limit", 200, lo=1, hi=1000)))
            else:
                self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        rest = path[len("/api/soc/email/"):].split("/")
        sha = rest[0]
        try:
            if method == "DELETE" and len(rest) == 1:
                self._send_json({"deleted": store.delete(sha)})
            elif method != "GET":
                self._error(HTTPStatus.NOT_FOUND, "not found")
            elif len(rest) == 1:
                self._send_json(store.analysis(sha))
            elif rest[1] == "raw":
                fold = 0 if (query.get("start") or query.get("end")) else 60
                self._send_json(store.lines(sha, _num(query, "start", 1, lo=1), _num(query, "end", None, lo=1), fold))
            elif rest[1] == "download":
                self._send_bytes(store.raw(sha), f"{sha[:16]}.eml")
            elif rest[1] == "part" and len(rest) == 3:
                part = store.part(sha, unquote(rest[2]))
                view = (query.get("view") or ["text"])[0]
                if view == "download":
                    self._send_bytes(part.decoded, f"{sha[:12]}-part{part.id}.bin")
                elif view == "hex":
                    data = part.decoded[:65536]
                    rows = []
                    for off in range(0, len(data), 16):
                        row = data[off:off + 16]
                        hx = " ".join(f"{b:02x}" for b in row)
                        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
                        rows.append(f"{off:08x}  {hx:<47}  |{asc}|")
                    self._send_json({"hex": "\n".join(rows), "size": len(part.decoded), "truncated": len(part.decoded) > 65536})
                elif view == "strings":
                    from ..soc.mail.filetype import _strings
                    self._send_json({"strings": [visible(x) for x in _strings(part.decoded, 2000)]})
                else:
                    self._send_json({"id": part.id, "content_type": part.content_type, "charset": part.charset,
                                     "text": visible(part.text) if part.text is not None else None,
                                     "source": part.text if part.content_type == "text/html" else None,
                                     "size": len(part.decoded)})
            else:
                self._error(HTTPStatus.NOT_FOUND, "not found")
        except KeyError:
            self._error(HTTPStatus.NOT_FOUND, "email or part not found")
        except ValueError as exc:
            self._error(HTTPStatus.CONFLICT, str(exc))

    def _soc(self, method: str, path: str, query: Dict[str, List[str]]) -> None:
        wb = self.ctx.workbench
        if wb is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, "the investigation workbench is unavailable")
            return
        if method == "GET" and path == "/api/soc/sources":
            self._send_json(wb.describe_sources())
        elif method == "POST" and path == "/api/soc/parse":
            self._send_json(wb.parse(str(self._body().get("text") or "")[:60000]))
        elif method == "POST" and path == "/api/soc/lookup":
            body = self._body()
            try:
                self._send_json(wb.lookup(str(body.get("source") or ""), str(body.get("type") or ""),
                                          str(body.get("value") or ""), bool(body.get("refresh"))))
            except KeyError as exc:
                self._error(HTTPStatus.NOT_FOUND, str(exc.args[0]))
        elif method == "GET" and path == "/api/soc/history":
            self._send_json(wb.history(limit=_num(query, "limit", 50, lo=1, hi=500)))
        elif method == "DELETE" and path == "/api/soc/history":
            wb.clear_history()
            self._send_json({"cleared": True})
        elif path == "/api/soc/keys" or path.startswith("/api/soc/keys/"):
            names = {s.key for s in wb.sources.values() if s.key}
            if method == "POST" and path == "/api/soc/keys":
                body = self._body()
                name = str(body.get("name") or "")
                if name not in names:
                    raise _BadRequest(f"unknown key name: {name}")
                wb.keys.set(name, str(body.get("value") or ""))
                self._send_json({"name": name, "configured": wb.keys.configured(name)})
            elif method == "DELETE":
                name = unquote(path[len("/api/soc/keys/"):])
                if name not in names:
                    raise _BadRequest(f"unknown key name: {name}")
                wb.keys.delete(name)
                self._send_json({"name": name, "configured": wb.keys.configured(name)})
            else:
                self._error(HTTPStatus.NOT_FOUND, "not found")
        else:
            self._error(HTTPStatus.NOT_FOUND, "not found")

    def _incidents(self, method: str, path: str, query: Dict[str, List[str]]) -> None:
        tracker = self.ctx.incidents
        if tracker is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, "incident tracking is unavailable")
            return
        q1 = lambda name: (query.get(name) or [None])[0]  # noqa: E731
        if path == "/api/incidents":
            if method != "GET":
                self._error(HTTPStatus.NOT_FOUND, "not found")
                return
            self._send_json(tracker.list(
                since=_num(query, "since", cast=float), until=_num(query, "until", cast=float),
                status=q1("status"), min_severity=q1("min_severity") or "LOW", tactic=q1("tactic"),
                technique_id=q1("technique"), rule=q1("rule"), entity=q1("entity"),
                limit=_num(query, "limit", 100, lo=1, hi=500)))
            return
        incident_id = unquote(path[len("/api/incidents/"):])
        if method == "POST":
            body = self._body()
            status = body.get("status")
            note = body.get("note")
            try:
                found = tracker.update(incident_id, status=str(status) if status is not None else None,
                                       note=str(note) if note is not None else None)
            except ValueError as exc:
                raise _BadRequest(str(exc)) from None
            if not found:
                self._error(HTTPStatus.NOT_FOUND, "incident not found")
                return
        elif method != "GET":
            self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        incident = tracker.get(incident_id)
        if incident is None:
            self._error(HTTPStatus.NOT_FOUND, "incident not found")
            return
        rep = self.ctx.reputation
        if rep is not None:
            # What is already known about each indicator — no request leaves the machine here.
            for ioc in incident["iocs"]:
                if ioc["public"]:
                    ioc["reputation"] = rep.summary(ioc["type"], ioc["value"])
            incident["reputation_status"] = rep.status()
        self._send_json(incident)

    def _reputation(self, method: str, query: Dict[str, List[str]]) -> None:
        rep = self.ctx.reputation
        if rep is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, "reputation checks are unavailable")
            return
        if method == "GET":
            kind = (query.get("type") or [""])[0]
            value = (query.get("value") or [""])[0]
            if not value:
                self._send_json(rep.status())
            else:
                self._send_json(rep.summary(kind, value))
        elif method == "POST":
            body = self._body()
            value = str(body.get("value") or "")[:4000]
            if not value:
                raise _BadRequest("value is required")
            self._send_json(rep.check(str(body.get("type") or ""), value, refresh=bool(body.get("refresh"))))
        else:
            self._error(HTTPStatus.NOT_FOUND, "not found")

    def _investigate(self) -> None:
        ctx = self.ctx
        if ctx.investigate is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, 'Claude integration unavailable: pip install "pynids[ai]"')
            return
        question = str(self._body().get("question") or "")
        if not ctx._investigate_lock.acquire(blocking=False):
            self._error(HTTPStatus.CONFLICT, "An investigation is already running — wait for it to finish.")
            return
        from ..ai.explain import ExplainError
        try:
            self._send_json(ctx.investigate(question))
        except ExplainError as exc:
            self._error(HTTPStatus.BAD_GATEWAY, str(exc))
        finally:
            ctx._investigate_lock.release()

    def _host_counts(self) -> Dict[str, Any]:
        """Program / port counts from the (cached) socket table; nothing while paused."""
        insp = self.ctx.inspector
        if insp is None or self.ctx.status().get("paused"):
            return {}
        try:
            return insp.connections()["summary"]
        except Exception as exc:  # noqa: BLE001
            logger.debug("host counts failed: %s", exc)
            return {}

    def _attention(self) -> Dict[str, Any]:
        """The few things worth a look right now, most urgent first."""
        items: List[Dict[str, Any]] = []
        paused = bool(self.ctx.status().get("paused"))
        for row in self._widget()["notable_alerts"]:
            items.append({"level": row["severity"], "title": row.get("summary") or row["message"],
                          "detail": row["title"] + (f" · {row['app']}" if row.get("app") else ""),
                          "action": {"type": "alert", "id": row["alert_id"]}})
        insp = None if paused else self.ctx.inspector
        snap = None
        if insp is not None:
            try:
                snap = insp.connections()
            except Exception as exc:  # noqa: BLE001
                logger.debug("attention: connections failed: %s", exc)
                snap = None
            if snap:
                for prog in [p for p in snap["programs"] if p["risk"] >= 2][:4]:
                    items.append({
                        "level": "HIGH" if prog["risk"] >= 3 else "MEDIUM",
                        "title": f"{prog['app']} looks untrusted",
                        "detail": "; ".join(prog.get("reasons") or []) or ", ".join(
                            snap["flag_labels"].get(f, f) for f in prog["flags"]),
                        "action": {"type": "program", "exe": prog["exe"]},
                    })
                exposed = [r for r in snap["listening"] if "exposed" in r["flags"]
                           and r.get("signature") != "apple"]
                if exposed:
                    names = sorted({r.get("app") or r.get("process") or "?" for r in exposed})
                    items.append({
                        "level": "LOW",
                        "title": f"{len(exposed)} port{'s' if len(exposed) > 1 else ''} reachable from the network",
                        "detail": ", ".join(names[:5]) + (" …" if len(names) > 5 else ""),
                        "action": {"type": "tab", "tab": "connections"},
                    })
            if insp.lan is not None:
                new = [d for d in insp.lan.devices() if d.get("new")]
                if new:
                    items.append({"level": "LOW",
                                  "title": f"{len(new)} new device{'s' if len(new) > 1 else ''} on your network",
                                  "detail": ", ".join(d.get("name") or d.get("vendor") or d["ip"] for d in new[:4]),
                                  "action": {"type": "tab", "tab": "network"}})
        items.sort(key=lambda i: -_SEV_NUM.get(i["level"], 0))
        return {"items": items[:8], "level": _threat_level(self.ctx.live), "paused": paused,
                "host": snap["summary"] if snap else None}

    def _explain(self, alert_id: str) -> None:
        ctx = self.ctx
        conn = ctx.db()
        if conn is not None:
            try:
                row = conn.execute(
                    "SELECT * FROM explanations WHERE alert_id = ?", (alert_id,)
                ).fetchone()
            finally:
                conn.close()
            if row:
                self._send_json({**dict(row), "cached": True})
                return
        if ctx.explain is None:
            self._error(HTTPStatus.NOT_IMPLEMENTED, 'Claude integration unavailable: pip install "pynids[ai]"')
            return
        alert = ctx.find_alert(alert_id)
        if not alert:
            self._error(HTTPStatus.NOT_FOUND, "alert not found")
            return
        from ..ai.explain import ExplainError

        try:
            result = ctx.explain(alert)
        except ExplainError as exc:
            self._error(HTTPStatus.BAD_GATEWAY, str(exc))
            return
        record = {"alert_id": alert_id, "created": time.time(), "model": result["model"],
                  "verdict": result.get("verdict"), "text": result["text"]}
        if ctx.db_path:
            with ctx._explain_lock:
                conn = sqlite3.connect(str(ctx.db_path), timeout=5)
                try:
                    conn.execute(
                        "INSERT OR REPLACE INTO explanations VALUES (?, ?, ?, ?, ?)",
                        (record["alert_id"], record["created"], record["model"],
                         record["verdict"], record["text"]),
                    )
                    conn.commit()
                finally:
                    conn.close()
        self._send_json({**record, "cached": False})


def _threat_level(live: LiveState) -> str:
    """ok / notice / warning / critical — from alerts in the last 10 minutes."""
    cutoff = time.time() - 600
    worst = 0
    for a in live.recent_alerts(limit=500):
        if (a.get("timestamp") or 0) < cutoff:
            break
        worst = max(worst, _SEV_NUM.get(a.get("severity"), 0))
    return {0: "ok", 1: "ok", 2: "notice", 3: "warning", 4: "critical"}[worst]


def _csv_cell(value: Any) -> str:
    """A spreadsheet-safe cell: formulas are neutralised (CSV injection)."""
    if value is None:
        return ""
    text = str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r") and not _is_number(text):
        text = "'" + text
    return text


def _is_number(text: str) -> bool:
    try:
        float(text)
        return True
    except ValueError:
        return False


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (set, frozenset)):
        return sorted(obj)
    if isinstance(obj, bytes):
        return obj.decode("utf-8", errors="replace")
    return str(obj)


class _QuietServer(ThreadingHTTPServer):
    """Browsers drop dashboard / SSE connections all the time — not an error."""

    daemon_threads = True
    # socketserver's default listen backlog is 5; the dashboard opens more
    # parallel requests than that on load, and the overflow gets reset or
    # stalls on SYN retries ("Failed to fetch", multi-second hangs).
    request_queue_size = 128

    def handle_error(self, request: Any, client_address: Any) -> None:
        import sys as _sys
        exc = _sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def make_server(ctx: ServiceContext, host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    handler = type("PyNIDSHandler", (_Handler,), {"ctx": ctx, "port": port})
    server = _QuietServer((host, port), handler)
    server.daemon_threads = True
    if port == 0:  # ephemeral (tests): record the real port for Host checks
        handler.port = server.server_address[1]
    return server
