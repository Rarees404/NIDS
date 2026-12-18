"""
Native macOS notifications for important alerts.

The daemon runs as root, and a root process cannot post to the logged-in
user's Notification Center directly.  We look up the console user and run
``osascript`` inside their GUI session with ``launchctl asuser``, which is
the supported way for a system daemon to talk to the user session.

The authenticated menu bar app takes priority while it is available. If it
does not acknowledge delivery, fall back to the original script banner.

Notifications are rate-limited and coalesced: a burst of alerts becomes a
single "5 new alerts" banner rather than a wall of popups.
"""
from __future__ import annotations

import logging
import os
import pwd
import shutil
import subprocess
import sys
import threading
import time
from typing import Callable, List, Optional, Sequence

from ..alerts.guide import describe
from ..alerts.manager import BaseOutput
from ..alerts.model import Alert, Severity

logger = logging.getLogger(__name__)


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def console_user() -> Optional[tuple]:
    """Return (username, uid) of the user logged in at the GUI, or None."""
    try:
        st = os.stat("/dev/console")
        if st.st_uid == 0:
            return None
        return pwd.getpwuid(st.st_uid).pw_name, st.st_uid
    except (OSError, KeyError):
        return None


def _default_runner(args: Sequence[str]) -> None:
    subprocess.run(list(args), capture_output=True, timeout=10, check=False)


def post_notification(
    title: str,
    message: str,
    subtitle: str = "",
    sound: bool = False,
    runner: Callable[[Sequence[str]], None] = _default_runner,
) -> bool:
    """Show a macOS notification banner.  Returns False if it could not be posted."""
    if sys.platform != "darwin":
        return False
    script = f'display notification "{_escape(message)}" with title "{_escape(title)}"'
    if subtitle:
        script += f' subtitle "{_escape(subtitle)}"'
    if sound:
        script += ' sound name "Funk"'
    cmd: List[str] = ["/usr/bin/osascript", "-e", script]
    if os.geteuid() == 0:
        user = console_user()
        if not user:
            return False
        name, uid = user
        cmd = ["/bin/launchctl", "asuser", str(uid), "/usr/bin/sudo", "-u", name] + cmd
    try:
        runner(cmd)
        return True
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Notification failed: %s", exc)
        return False


class NotificationOutput(BaseOutput):
    """
    Alert output that raises a macOS notification for important alerts.

    Args:
        min_severity:  Only alerts at or above this level notify.
        min_interval:  Minimum seconds between banners; alerts arriving
                       inside the window are coalesced into the next one.
        poster:        Injectable notification function (tests).
    """

    def __init__(
        self,
        min_severity: Severity = Severity.HIGH,
        min_interval: float = 15.0,
        poster: Callable[..., bool] = post_notification,
    ) -> None:
        self.min_severity = min_severity
        self.min_interval = min_interval
        self._post = poster
        self._lock = threading.Lock()
        self._last_post = float("-inf")
        self._worst: Optional[Alert] = None
        self._count = 0
        self._native_until = 0.0
        self._delivery: Optional[dict] = None
        self._fallback: Optional[threading.Timer] = None
        self._timer: Optional[threading.Timer] = None
        self._enabled = True

    @property
    def enabled(self) -> bool:
        return self._enabled

    @enabled.setter
    def enabled(self, value: bool) -> None:
        self._enabled = bool(value)
        if not value:
            self.discard_pending()

    def emit(self, alert: Alert) -> None:
        if not self.enabled or alert.severity < self.min_severity:
            return
        with self._lock:
            if not self.enabled:
                return
            self._count += 1
            if self._worst is None or alert.severity >= self._worst.severity:
                self._worst = alert
            wait = self.min_interval - (time.monotonic() - self._last_post)
            if wait <= 0:
                self._flush_locked()
            elif self._timer is None:
                self._timer = threading.Timer(wait, self._flush)
                self._timer.daemon = True
                self._timer.start()

    def discard_pending(self) -> None:
        """Drop coalesced alerts that have not been shown yet."""
        with self._lock:
            self._worst = None
            self._count = 0
            self._cancel_delivery()
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None

    def _flush(self) -> None:
        with self._lock:
            self._timer = None
            self._flush_locked()

    def _flush_locked(self) -> None:
        worst, count = self._worst, self._count
        self._worst, self._count = None, 0
        if worst is None or not self.enabled:
            return
        self._last_post = time.monotonic()
        app = worst.context.get("app")
        # The plain-English summary reads better in a banner than the
        # detector's technical message; the verdict says how worried to be.
        guide = describe(worst.to_dict())
        message = guide["summary"]
        if count == 1:
            title = f"PyNIDS · {worst.severity.value.title()}"
            subtitle = guide["verdict"] + (f" · {app}" if app else "")
        else:
            title = f"PyNIDS · {count} new alerts"
            subtitle = (f"Most severe: {worst.severity.value.title()}"
                        + (f" · {app}" if app else f" · {guide['verdict']}"))
        status = (worst.context.get("response") or {}).get("status")
        label = {"blocked": "Auto-blocked", "failed": "Block failed", "simulated": "Dry run"}.get(status)
        if label:
            subtitle = f"{label} · {subtitle}"
        banner = dict(alert_id=worst.alert_id, title=title, message=message[:220],
                      subtitle=subtitle[:160], sound=worst.severity >= Severity.CRITICAL)
        if self._native_until > time.monotonic() and self._delivery is None:
            self._delivery = banner
            self._fallback = threading.Timer(8, self._timeout, args=(banner,))
            self._fallback.daemon = True
            self._fallback.start()
        else:
            self._legacy(banner)

    def poll(self, acknowledged: Optional[str] = None) -> Optional[dict]:
        """A short lease keeps the daemon independent of the GUI's lifetime."""
        with self._lock:
            if not self.enabled:
                return None
            self._native_until = time.monotonic() + 12
            if self._delivery and acknowledged == self._delivery["alert_id"]:
                self._cancel_delivery()
            return self._delivery

    def _cancel_delivery(self) -> None:
        if self._fallback:
            self._fallback.cancel()
            self._fallback = None
        self._delivery = None

    def _timeout(self, banner: dict) -> None:
        with self._lock:
            if self._delivery is banner:
                self._cancel_delivery()
                if self.enabled:
                    self._legacy(banner)

    def _legacy(self, banner: dict) -> None:
        threading.Thread(
            target=self._post, args=(banner["title"], banner["message"]),
            kwargs={"subtitle": banner["subtitle"], "sound": banner["sound"]},
            daemon=True,
        ).start()

    def close(self) -> None:
        self.enabled = False


def notifications_supported() -> bool:
    return sys.platform == "darwin" and shutil.which("osascript") is not None
