"""
Active response: block IPs with macOS's built-in ``pf`` packet filter.

This turns detection into prevention.  It is **off by default** and every
path has guard rails, because a bad block can cut the machine off the
network.

How it hooks into pf
--------------------
The stock ``/etc/pf.conf`` on macOS evaluates ``anchor "com.apple/*"``, so
rules loaded into the sub-anchor ``com.apple/250.PyNIDS`` are active without
editing any system file.  The anchor holds a single persistent table::

    table <pynids_block> persist
    block drop quick from <pynids_block> to any
    block drop quick from any to <pynids_block>

Adding or removing an IP is then just a table operation, and flushing the
anchor removes every PyNIDS rule at once.

Guard rails
-----------
* Loopback, private (RFC 1918 / ULA), link-local, multicast, and reserved
  addresses are never blocked.
* The default gateway and the configured DNS servers are never blocked.
* An explicit ``never_block`` allowlist (IPs or CIDRs) is honoured.
* Every block has an expiry (default 1 hour); expired blocks are lifted
  automatically.
* Addresses are canonicalised before they reach pfctl or the ledger, so
  nothing that looks like a pfctl option can be passed through.
* ``dry_run`` records decisions without touching pf.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import math
import re
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from ..alerts.manager import BaseOutput
from ..alerts.model import Alert, AlertType, Severity
from ..paths import blocklist_path

logger = logging.getLogger(__name__)

ANCHOR = "com.apple/250.PyNIDS"
TABLE = "pynids_block"
PFCTL = "/sbin/pfctl"

_RULES = f"""table <{TABLE}> persist
block drop quick from <{TABLE}> to any
block drop quick from any to <{TABLE}>
"""

DEFAULT_TTL = 3600.0
# How often the gateway / DNS servers are re-read (they change with the network).
_PROTECTED_REFRESH = 60.0

Runner = Callable[[Sequence[str], Optional[str]], "subprocess.CompletedProcess[str]"]


def _default_runner(args: Sequence[str], stdin: Optional[str] = None):
    return subprocess.run(
        list(args), input=stdin, capture_output=True, text=True, timeout=15, check=False
    )


@dataclass
class BlockEntry:
    ip: str
    reason: str
    created: float
    expires: Optional[float]
    source: str = "manual"  # "manual" | "auto"
    alert_id: Optional[str] = None
    simulated: bool = False


class BlockRefused(ValueError):
    """Raised when an IP is protected by a guard rail."""


def canonical_ip(ip: str) -> str:
    """``2001:4860:4860:0::8888`` → ``2001:4860:4860::8888``; ValueError if not an IP.

    Also what keeps pfctl arguments safe: the canonical form never starts with "-".
    """
    addr = ipaddress.ip_address(str(ip).strip())
    if getattr(addr, "scope_id", None):
        raise ValueError("Scoped addresses cannot be blocked")
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def _canonical_or_none(ip: str) -> Optional[str]:
    try:
        return canonical_ip(ip.split("%")[0])
    except ValueError:
        return None


class PfBlocker:
    """
    Manage the PyNIDS pf table and a JSON ledger of why each IP is blocked.

    Args:
        ledger_path: Where block reasons and expiries are persisted.
        never_block: Extra IPs / CIDRs that must never be blocked.
        dry_run:     Record decisions but never call pfctl.
        runner:      Injectable subprocess runner (tests).
    """

    def __init__(
        self,
        ledger_path: Optional[Path] = None,
        never_block: Iterable[str] = (),
        dry_run: bool = False,
        runner: Runner = _default_runner,
    ) -> None:
        self.ledger_path = Path(ledger_path) if ledger_path else blocklist_path()
        self.dry_run = dry_run
        self._run = runner
        self._lock = threading.RLock()
        self._entries: Dict[str, BlockEntry] = {}
        self._anchor_loaded = False
        self._never: List[ipaddress._BaseNetwork] = []
        for item in never_block:
            try:
                self._never.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                logger.warning("Ignoring invalid never_block entry %r", item)
        self._protected_ips = set(_system_critical_ips())
        self._protected_at = time.monotonic()
        # Simulations must never be restored as real blocks on a restart.
        if not dry_run:
            self._load_ledger()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def check_blockable(self, ip: str) -> None:
        """Raise :class:`BlockRefused` if *ip* is protected by a guard rail."""
        try:
            addr = ipaddress.ip_address(canonical_ip(ip))
        except ValueError:
            raise BlockRefused(f"{ip!r} is not a valid IP address") from None
        ip = str(addr)
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            raise BlockRefused(f"{ip} is a local/private/reserved address — never blocked")
        if ip in {_canonical_or_none(p) for p in self._protected()}:
            raise BlockRefused(f"{ip} is a local interface, gateway or DNS server — never blocked")
        for net in self._never:
            if addr.version == net.version and addr in net:
                raise BlockRefused(f"{ip} is on the never_block allowlist ({net})")

    def block(
        self,
        ip: str,
        reason: str,
        ttl: Optional[float] = 3600.0,
        source: str = "manual",
        alert_id: Optional[str] = None,
    ) -> BlockEntry:
        self.check_blockable(ip)
        ip = canonical_ip(ip)
        if not ttl:  # every block expires
            ttl = DEFAULT_TTL
        if not math.isfinite(ttl):
            raise BlockRefused("Block duration must be finite")
        now = time.time()
        entry = BlockEntry(
            ip=ip, reason=reason, created=now,
            expires=now + ttl, source=source, alert_id=alert_id, simulated=self.dry_run,
        )
        with self._lock:
            if source == "auto" and ip in self._entries:
                return self._entries[ip]  # never extend an existing timer or replace a manual decision
            if not self.dry_run:
                self._ensure_anchor()
                self._pfctl("-a", ANCHOR, "-t", TABLE, "-T", "add", ip)
                # Kill established states so the block takes effect immediately.
                any_net = "::/0" if ":" in ip else "0.0.0.0/0"
                self._pfctl("-k", any_net, "-k", ip, check=False)
                self._pfctl("-k", ip, check=False)
            self._entries[ip] = entry
            self._save_ledger()
        logger.warning("Blocked %s (%s)%s", ip, reason, " [dry-run]" if self.dry_run else "")
        return entry

    def unblock(self, ip: str) -> bool:
        ip = canonical_ip(ip)  # ValueError for anything else: never reaches pfctl
        with self._lock:
            existed = ip in self._entries
            if not self.dry_run:
                # A failed deletion of an active rule must remain eligible for retry.
                self._pfctl("-a", ANCHOR, "-t", TABLE, "-T", "delete", ip,
                            check=existed and self._anchor_loaded)
            self._entries.pop(ip, None)
            self._save_ledger()
        return existed

    def flush(self) -> int:
        """Remove every PyNIDS block and the anchor's rules."""
        with self._lock:
            count = len(self._entries)
            self._entries.clear()
            if not self.dry_run:
                self._pfctl("-a", ANCHOR, "-t", TABLE, "-T", "flush", check=False)
                self._pfctl("-a", ANCHOR, "-F", "rules", check=False)
                self._anchor_loaded = False
            self._save_ledger()
        return count

    def unload(self) -> None:
        """
        Take the PyNIDS rules out of the kernel but keep the ledger.

        Used when PyNIDS is shut down completely: nothing would be left to
        lift expiring blocks, so the firewall is cleaned up and :meth:`sync`
        re-applies whatever hasn't expired on the next start.
        """
        with self._lock:
            if self.dry_run:
                return
            self._pfctl("-a", ANCHOR, "-t", TABLE, "-T", "flush", check=False)
            self._pfctl("-a", ANCHOR, "-F", "rules", check=False)
            self._anchor_loaded = False

    def list(self) -> List[BlockEntry]:
        with self._lock:
            return sorted(self._entries.values(), key=lambda e: e.created, reverse=True)

    def expire(self) -> List[str]:
        """Lift blocks whose expiry has passed.  Returns the IPs unblocked."""
        now = time.time()
        with self._lock:
            removed = []
            for ip, entry in list(self._entries.items()):
                if entry.expires and entry.expires > now:
                    try:
                        self.check_blockable(ip)
                        continue
                    except BlockRefused:
                        pass  # network changed, this IP is now protected
                try:
                    self.unblock(ip)
                    removed.append(ip)
                except RuntimeError as exc:
                    logger.error("Will retry removing %s: %s", ip, exc)
            return removed

    def sync(self) -> None:
        """Re-apply the ledger to pf (after a reboot or pf flush)."""
        self.expire()
        with self._lock:
            if self.dry_run:
                return
            if not self._entries:
                # A restart may have kept the previous process's anchor alive.
                if self.ledger_path.exists():
                    self.unload()
                return
            self._ensure_anchor()
            self._pfctl("-a", ANCHOR, "-t", TABLE, "-T", "replace", *self._entries.keys())

    def is_blocked(self, ip: str) -> bool:
        return _canonical_or_none(ip) in self._entries

    def _protected(self) -> set:
        """Gateway + DNS servers, re-read once a minute so network changes are honoured."""
        if time.monotonic() - self._protected_at > _PROTECTED_REFRESH:
            self._protected_at = time.monotonic()
            try:
                self._protected_ips = set(_system_critical_ips())
            except Exception as exc:  # noqa: BLE001 — keep the previous set
                logger.debug("could not re-read gateway / DNS servers: %s", exc)
        return self._protected_ips

    # ------------------------------------------------------------------
    # pf plumbing
    # ------------------------------------------------------------------

    def _ensure_anchor(self) -> None:
        if self._anchor_loaded:
            return
        self._pfctl("-a", ANCHOR, "-f", "-", stdin=_RULES)
        # Enable pf if it is not already running.  "-E" takes a reference
        # that keeps pf enabled; it is harmless if pf is already on.
        status = self._pfctl("-s", "info", check=False)
        if "Status: Enabled" not in (status.stdout or ""):
            self._pfctl("-E")
        self._anchor_loaded = True

    def _pfctl(self, *args: str, stdin: Optional[str] = None, check: bool = True):
        try:
            result = self._run([PFCTL, *args], stdin)
        except (subprocess.TimeoutExpired, OSError) as exc:
            if check:
                raise RuntimeError(f"pfctl {' '.join(args)} failed: {exc}") from None
            logger.warning("pfctl %s failed: %s", " ".join(args), exc)
            return subprocess.CompletedProcess([PFCTL, *args], -1, "", str(exc))
        if check and result.returncode != 0:
            raise RuntimeError(
                f"pfctl {' '.join(args)} failed: {(result.stderr or '').strip()}"
            )
        return result

    # ------------------------------------------------------------------
    # Ledger persistence
    # ------------------------------------------------------------------

    def _load_ledger(self) -> None:
        try:
            data = json.loads(self.ledger_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("blocks"), list):
                return
            for item in data["blocks"]:
                try:
                    entry = BlockEntry(**item)
                    ip = canonical_ip(entry.ip)
                    self.check_blockable(ip)
                    if (entry.simulated or not entry.expires or not math.isfinite(entry.expires)
                            or entry.expires <= time.time() or not math.isfinite(entry.created)):
                        continue
                except (ValueError, TypeError, OverflowError):
                    continue
                entry.ip = ip
                self._entries[ip] = entry
        except (OSError, ValueError, TypeError, KeyError):
            pass

    def _save_ledger(self) -> None:
        if self.dry_run:
            return
        try:
            self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.ledger_path.with_suffix(".tmp")
            tmp.write_text(
                json.dumps({"blocks": [asdict(e) for e in self._entries.values()]}, indent=2),
                encoding="utf-8",
            )
            tmp.replace(self.ledger_path)
        except OSError as exc:
            logger.error("Could not save blocklist ledger: %s", exc)


def _system_critical_ips() -> List[str]:
    """Default gateway(s) and configured DNS servers — never block these."""
    from ..enrich.process import local_addresses
    ips = list(local_addresses())
    for family in ("-inet", "-inet6"):
        try:
            out = subprocess.run(
                ["/sbin/route", "-n", "get", family, "default"],
                capture_output=True, text=True, timeout=5, check=False,
            ).stdout
            m = re.search(r"gateway:\s*(\S+)", out)
            if m:
                ips.append(m.group(1).split("%")[0])
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        out = subprocess.run(
            ["/usr/sbin/scutil", "--dns"], capture_output=True, text=True, timeout=5, check=False
        ).stdout
        ips.extend(m.split("%")[0] for m in re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", out))
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as f:
            ips.extend(line.split()[1] for line in f if line.startswith("nameserver"))
    except OSError:
        pass
    return ips


# ---------------------------------------------------------------------------
# Auto-block policy (an alert output)
# ---------------------------------------------------------------------------

class AutoBlockPolicy(BaseOutput):
    """Decide before live, SQLite and notification outputs snapshot the event."""

    def __init__(
        self,
        blocker: Optional[PfBlocker],
        min_severity: Severity = Severity.CRITICAL,
        alert_types: Iterable[str] = ("threat_intel",),
        ttl: float = DEFAULT_TTL,
        on_block: Optional[Callable[[BlockEntry, Alert], None]] = None,
        enabled: bool = True,
    ) -> None:
        self.blocker = blocker
        self.enabled = enabled
        self.min_severity = min_severity
        self.alert_types = set(alert_types)
        self.ttl = ttl
        self.on_block = on_block

    def _skip_reason(self, alert: Alert) -> Optional[str]:
        if not self.enabled:
            return "Automatic blocking is off."
        if self.blocker is None:
            return "The firewall is unavailable."
        if alert.alert_type != AlertType.THREAT_INTEL or alert.alert_type.value not in self.alert_types:
            return "This detection requires review."
        if alert.severity < max(self.min_severity, Severity.HIGH) or alert.confidence != 1.0:
            return "Severity or detector confidence is below the blocking threshold."
        ev, ctx = alert.evidence, alert.context
        if ({"dns", "inbound_probe", "ja3", "certificate", "reputation", "sni"} & set(alert.tags)
                or ev.get("query_name")):
            return "Indirect indicators and inbound probes require review."
        if ev.get("matched_endpoint") != "destination" or ev.get("category") not in {"c2", "malware", "botnet"}:
            return "Only direct destination IP matches for C2, botnets or malware qualify."
        flow = ctx.get("flow") or {}
        if (ctx.get("direction") != "outbound" or not alert.src_ip or not alert.dst_ip
                or ctx.get("remote_ip") != alert.dst_ip or flow.get("initiator") != alert.src_ip
                or alert.protocol not in ("tcp", "udp") or not alert.dst_port
                or alert.dst_port in (53, 853) or alert.src_port in (53, 853)
                or (alert.protocol == "tcp" and "S" not in (flow.get("history") or ""))):
            return "No qualifying locally initiated outbound connection."
        try:
            network = ipaddress.ip_network(ev.get("matched_indicator"))
            if network.num_addresses != 1 or network.network_address != ipaddress.ip_address(alert.dst_ip):
                return "The indicator must match exactly one destination address."
        except (ValueError, TypeError):
            return "No valid IP indicator."
        if ev.get("feed") != "local":
            fetched = ev.get("feed_fetched")
            if not ev.get("feed") or not isinstance(fetched, (int, float)) or not 0 <= time.time() - fetched <= 48 * 3600:
                return "Missing or stale feed. Refresh threat intelligence before blocking."
        if not math.isfinite(self.ttl) or not 60 <= self.ttl <= 7 * 86400:
            return "Automatic block duration must be between one minute and seven days."
        return None

    def emit(self, alert: Alert) -> None:
        if alert.severity < Severity.HIGH and alert.alert_type != AlertType.THREAT_INTEL:
            return
        decision = {"status": "skipped"}
        alert.context = {**alert.context, "response": decision}
        reason = self._skip_reason(alert)
        if reason:
            decision["reason"] = reason
            return
        remote = alert.dst_ip
        try:
            entry = self.blocker.block(remote, reason=alert.message, ttl=self.ttl,
                                       source="auto", alert_id=alert.alert_id)
        except BlockRefused as exc:
            decision["reason"] = str(exc)
            return
        except Exception as exc:
            decision.update(status="failed", reason=str(exc))
            logger.error("Auto-block of %s failed: %s", remote, exc)
            return
        existing = entry.alert_id != alert.alert_id
        decision.update(status="simulated" if entry.simulated else "existing" if existing else "blocked",
                        ip=entry.ip, expires=entry.expires, source=entry.source, alert_id=entry.alert_id,
                        reason="Already in the table." if existing else "Exact outbound malicious IP match.")
        if self.on_block and not existing:
            self.on_block(entry, alert)
