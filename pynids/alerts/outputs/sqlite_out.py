"""
SQLite persistence backend for PyNIDS alerts.

Stores each alert in a normalised schema that supports:
- Full-text search via SQLite FTS5 on the message column
- Indexed lookups by src_ip, dst_ip, severity, alert_type, and timestamp
- Simple CLI query support (``pynids query``)

Schema
------
The ``alerts`` table uses a wide, denormalised layout for simplicity.
Evidence is stored as a JSON string in a separate ``evidence`` column.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from typing import List, Optional

from ...health import FailureCounts
from ..manager import BaseOutput
from ..model import Alert, Severity

logger = logging.getLogger(__name__)

_DDL = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id        TEXT PRIMARY KEY,
    timestamp       REAL NOT NULL,
    alert_type      TEXT NOT NULL,
    severity        TEXT NOT NULL,
    severity_numeric INTEGER NOT NULL,
    message         TEXT NOT NULL,
    src_ip          TEXT,
    dst_ip          TEXT,
    src_port        INTEGER,
    dst_port        INTEGER,
    protocol        TEXT,
    rule_id         TEXT,
    flow_id         TEXT,
    confidence      REAL,
    tags            TEXT,
    mitre_technique TEXT,
    evidence        TEXT,
    app             TEXT,
    process_name    TEXT,
    pid             INTEGER,
    remote_host     TEXT,
    country         TEXT,
    context         TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp   ON alerts (timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip      ON alerts (src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_dst_ip      ON alerts (dst_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_severity    ON alerts (severity_numeric);
CREATE INDEX IF NOT EXISTS idx_alerts_type        ON alerts (alert_type);
CREATE INDEX IF NOT EXISTS idx_alerts_rule        ON alerts (rule_id);

CREATE VIRTUAL TABLE IF NOT EXISTS alerts_fts USING fts5 (
    alert_id UNINDEXED,
    message,
    src_ip,
    dst_ip,
    tags,
    content='alerts',
    content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS alerts_ai AFTER INSERT ON alerts BEGIN
    INSERT INTO alerts_fts (rowid, alert_id, message, src_ip, dst_ip, tags)
    VALUES (new.rowid, new.alert_id, new.message, new.src_ip, new.dst_ip, new.tags);
END;

-- External-content FTS tables must be told about deletions (retention).
CREATE TRIGGER IF NOT EXISTS alerts_ad AFTER DELETE ON alerts BEGIN
    INSERT INTO alerts_fts (alerts_fts, rowid, alert_id, message, src_ip, dst_ip, tags)
    VALUES ('delete', old.rowid, old.alert_id, old.message, old.src_ip, old.dst_ip, old.tags);
END;
"""

# Columns added after the first release — added in place to older databases.
_MIGRATIONS = (
    ("app", "TEXT"),
    ("process_name", "TEXT"),
    ("pid", "INTEGER"),
    ("remote_host", "TEXT"),
    ("country", "TEXT"),
    ("context", "TEXT"),
)

_POST_MIGRATION_DDL = """
CREATE INDEX IF NOT EXISTS idx_alerts_app ON alerts (app);
"""

_INSERT = """
INSERT OR IGNORE INTO alerts
  (alert_id, timestamp, alert_type, severity, severity_numeric, message,
   src_ip, dst_ip, src_port, dst_port, protocol, rule_id, flow_id,
   confidence, tags, mitre_technique, evidence,
   app, process_name, pid, remote_host, country, context)
VALUES
  (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


class SQLiteOutput(BaseOutput):
    """
    Persist alerts to a SQLite database with FTS5 full-text search.

    Args:
        path:          File path for the SQLite database.
        min_severity:  Only persist alerts at or above this level.
        batch_size:    Number of alerts to buffer before committing (0 = autocommit).
                       A CRITICAL alert triggers a flush without waiting for a full batch.
        max_pending:   Rows kept for retry while the database is unwritable; beyond
                       this the oldest are dropped (and counted in ``dropped``).

    Every use of the connection happens under ``self._lock``, so outputs
    called from several capture threads share it safely.
    """

    BUSY_TIMEOUT_MS = 5000

    def __init__(
        self,
        path: str,
        min_severity: Severity = Severity.LOW,
        batch_size: int = 50,
        flush_interval: float = 2.0,
        max_pending: int = 10_000,
        failures: Optional[FailureCounts] = None,
        busy_timeout_ms: int = BUSY_TIMEOUT_MS,
    ) -> None:
        self.path = path
        self.min_severity = min_severity
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.max_pending = max(1, int(max_pending))
        self.dropped = 0
        self._failures = failures
        self.retrying = False
        self._retry_after = 0.0
        self._recovery = Path(str(path) + ".pending") if str(path) != ":memory:" else None
        self._recovering = False
        self._pending_changed = False
        self._closed = False
        busy_timeout_ms = max(0, int(busy_timeout_ms))
        self._conn = sqlite3.connect(path, check_same_thread=False,
                                     timeout=self.BUSY_TIMEOUT_MS / 1000)
        # WAL lets the API server read while the capture thread writes.
        self._conn.execute("PRAGMA journal_mode=WAL")
        # A committed batch must survive a crash even if SQLite was built
        # with a less durable WAL default. fullfsync is honored on macOS.
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA fullfsync=ON")
        self._conn.executescript(_DDL)
        self._migrate()
        self._conn.commit()
        # Use a short wait on capture threads only after schema setup.
        self._conn.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
        self._pending: List[tuple] = []
        self._lock = threading.Lock()
        self._last_flush = time.monotonic()
        if self._recovery and self._recovery.exists():
            try:
                rows = json.loads(self._recovery.read_text(encoding="utf-8"))
                if not isinstance(rows, list) or not all(isinstance(r, list) and len(r) == 23 for r in rows):
                    raise ValueError("unexpected recovery row format")
                self._pending = [tuple(row) for row in rows]
                self._recovering = True
                self.flush()
            except (ValueError, OSError) as exc:
                logger.error("Cannot restore pending alerts from %s: %s", self._recovery, exc)
                if self._failures is not None:
                    self._failures.record("SQLite recovery")
                self._recovery = None  # preserve the original file for investigation

    def _migrate(self) -> None:
        existing = {row[1] for row in self._conn.execute("PRAGMA table_info(alerts)")}
        for column, sql_type in _MIGRATIONS:
            if column not in existing:
                self._conn.execute(f"ALTER TABLE alerts ADD COLUMN {column} {sql_type}")
        self._conn.executescript(_POST_MIGRATION_DDL)

    def emit(self, alert: Alert) -> None:
        if alert.severity < self.min_severity:
            return
        d = alert.to_dict()
        ctx = d.get("context") or {}
        row = (
            d["alert_id"],
            d["timestamp"],
            d["alert_type"],
            d["severity"],
            d["severity_numeric"],
            d["message"],
            d["src_ip"],
            d["dst_ip"],
            d["src_port"],
            d["dst_port"],
            d["protocol"],
            d["rule_id"],
            d["flow_id"],
            d["confidence"],
            json.dumps(d["tags"]),
            d["mitre_technique"],
            json.dumps(d["evidence"], default=str),
            ctx.get("app"),
            ctx.get("process"),
            ctx.get("pid"),
            ctx.get("remote_host"),
            ctx.get("country"),
            json.dumps(ctx, default=str),
        )
        with self._lock:
            if self._closed:
                raise RuntimeError("SQLite output is closed")
            self._pending.append(row)
            self._pending_changed = True
            overflow = len(self._pending) - self.max_pending
            if overflow > 0:
                del self._pending[:overflow]
                self.dropped += overflow
                if self._failures is not None:
                    self._failures.record("SQLite alerts dropped", overflow)
                logger.warning("SQLiteOutput: database unwritable, dropped %d oldest alert(s) "
                               "(%d dropped in total)", overflow, self.dropped)
            due = (
                self.batch_size == 0
                or alert.severity == Severity.CRITICAL
                or len(self._pending) >= self.batch_size
                or time.monotonic() - self._last_flush >= self.flush_interval
            )
            if due and time.monotonic() >= self._retry_after:
                self._flush()

    def flush(self) -> None:
        """Commit any buffered alerts now (called periodically by the daemon)."""
        with self._lock:
            if not self._closed:
                self._flush()

    def prune(self, max_age_days: float) -> int:
        """Delete alerts older than *max_age_days* (0 keeps everything).  Returns rows deleted."""
        if not max_age_days or max_age_days <= 0:
            return 0
        cutoff = time.time() - max_age_days * 86400
        with self._lock:
            self._flush()
            try:
                cur = self._conn.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))
                deleted = cur.rowcount
                # Explanations (created by the API) belong to deleted alerts.
                has_expl = self._conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='explanations'"
                ).fetchone()
                if has_expl:
                    self._conn.execute("DELETE FROM explanations WHERE created < ?", (cutoff,))
                self._conn.commit()
            except sqlite3.Error as exc:
                self._rollback()
                logger.error("SQLiteOutput prune error: %s", exc)
                return 0
        if deleted:
            logger.info("Pruned %d alerts older than %g days", deleted, max_age_days)
        return deleted

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                self._flush()
                if self._pending and self._pending_changed:
                    logger.error("Closing with %d pending alerts without a current recovery file",
                                 len(self._pending))
            finally:
                self._closed = True
                self._conn.close()

    def _save_pending(self) -> None:
        """Snapshot a failed batch before the next retry, including while running."""
        if not self._pending_changed or not self._recovery:
            return
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=self._recovery.parent,
                                             encoding="utf-8", delete=False) as tmp:
                temporary = Path(tmp.name)
                json.dump(self._pending, tmp)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(temporary, self._recovery)
            self._recovering = True
            self._pending_changed = False
        except OSError as exc:
            # The database and the recovery file may share a full volume.
            # Keep the last complete snapshot and retry from RAM.
            if self._failures is not None:
                self._failures.record("SQLite recovery write")
            logger.error("Cannot save pending alerts for recovery: %s", exc)
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError as cleanup:
                    logger.error("Cannot remove incomplete recovery file: %s", cleanup)

    def query(
        self,
        min_severity: Optional[str] = None,
        src_ip: Optional[str] = None,
        alert_type: Optional[str] = None,
        limit: int = 100,
    ) -> List[dict]:
        """Simple programmatic query helper."""
        conditions = []
        params: List = []
        if min_severity:
            sev_map = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
            n = sev_map.get(min_severity.upper(), 1)
            conditions.append("severity_numeric >= ?")
            params.append(n)
        if src_ip:
            conditions.append("src_ip = ?")
            params.append(src_ip)
        if alert_type:
            conditions.append("alert_type = ?")
            params.append(alert_type)

        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        sql = f"SELECT * FROM alerts {where} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            cur = self._conn.execute(sql, params)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def _flush(self) -> None:
        self._last_flush = time.monotonic()
        if not self._pending:
            return
        self._write_batch()
        self._retry_after = time.monotonic() + 1 if self.retrying else 0
        if self._pending:
            self._save_pending()
        elif self._recovering:
            try:
                self._recovery.unlink(missing_ok=True)
                self._recovering = False
            except OSError as exc:
                if self._failures is not None:
                    self._failures.record("SQLite recovery cleanup")
                logger.error("Could not remove replayed alert batch: %s", exc)

    def _write_batch(self) -> None:
        try:
            self._conn.executemany(_INSERT, self._pending)
            self._conn.commit()
            self._pending.clear()
            self.retrying = False
        except sqlite3.OperationalError as exc:
            # Locked / busy / disk full: keep the rows and retry on the next flush.
            self.retrying = True
            self._rollback()
            logger.error("SQLiteOutput flush error (%d alert(s) kept for retry): %s",
                         len(self._pending), exc)
        except sqlite3.Error as exc:
            # A row the database rejects must not block the rest: insert one by one.
            self._rollback()
            logger.error("SQLiteOutput flush error: %s — retrying row by row", exc)
            kept: List[tuple] = []
            for row in self._pending:
                try:
                    self._conn.execute(_INSERT, row)
                except sqlite3.OperationalError:
                    kept.append(row)
                except sqlite3.Error as row_exc:
                    self.dropped += 1
                    if self._failures is not None:
                        self._failures.record("SQLite alerts dropped")
                    logger.error("SQLiteOutput: dropping unstorable alert %s: %s", row[0], row_exc)
            try:
                self._conn.commit()
                self._pending = kept
                self.retrying = bool(kept)
            except sqlite3.Error as commit_exc:
                self.retrying = True
                self._rollback()
                logger.error("SQLiteOutput commit error: %s", commit_exc)

    def _rollback(self) -> None:
        try:
            self._conn.rollback()
        except sqlite3.Error:
            pass
