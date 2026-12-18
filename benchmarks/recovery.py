"""Verify alert durability with disposable databases. No live database argument."""
from __future__ import annotations

import argparse
import errno
import json
import multiprocessing
import os
import shutil
import signal
import sqlite3
import subprocess
import tempfile
from pathlib import Path

from pynids.alerts.model import Alert, AlertType, Severity
from pynids.alerts.outputs.sqlite_out import SQLiteOutput
from pynids.health import FailureCounts


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def batch(store, start, count):
    for n in range(start, start + count):
        store.emit(Alert(AlertType.SIGNATURE, Severity.HIGH, f"recovery event {n}",
                         alert_id=f"check-{n}", evidence={"padding": "x"*2048}))


def check(path, count):
    store = SQLiteOutput(str(path))
    try:
        ids = {row["alert_id"] for row in store.query(limit=count+1)}
        require(ids == {f"check-{i}" for i in range(count)}, "Unexpected recovered alert IDs")
        db = store._conn
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "Database integrity")
        hits = db.execute("SELECT COUNT(*) FROM alerts_fts WHERE alerts_fts MATCH 'recovery'").fetchone()[0]
        require(hits == count, "Search index mismatch")
        db.execute("INSERT INTO alerts_fts(alerts_fts, rank) VALUES('integrity-check', 1)")
        db.commit()
        require(not Path(str(path)+".pending").exists(), "Recovery file still pending")
    finally:
        store.close()


def writer(path, stage, ready):
    store = SQLiteOutput(str(path), batch_size=100, flush_interval=2, busy_timeout_ms=1)
    db = store._conn
    db.execute("PRAGMA wal_autocheckpoint=0")
    batch(store, 0, 100)
    store.flush()
    require(not store.retrying, "Seed write failed")
    boundary = Path(str(path)+"-wal").stat().st_size
    if stage == "locked":
        lock = sqlite3.connect(path)
        lock.execute("BEGIN IMMEDIATE")
    if stage == "critical":
        batch(store, 100, 24)
        store.emit(Alert(AlertType.SIGNATURE, Severity.CRITICAL, "recovery event 124", alert_id="check-124"))
    else:
        batch(store, 100, 25)
    if stage in ("committed", "locked"):
        store.flush()
        require(store.retrying == (stage == "locked"), "Unexpected database write result")
    ready.send(boundary)
    ready.recv()  # Parent stops just this disposable child with no clean shutdown.


def crash(folder, stage):
    path = folder / f"{stage}.db"
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    process = ctx.Process(target=writer, args=(path, stage, child))
    process.start()
    child.close()
    try:
        require(parent.poll(30), "Timed out waiting for crash checkpoint")
        boundary = parent.recv()
    finally:
        if process.is_alive():
            process.kill()
        process.join(10)
        parent.close()
    require(process.exitcode == -signal.SIGKILL, "Writer did not terminate at crash checkpoint")
    if stage == "committed":
        # Preserve the first durable commit. Simulate loss of differing amounts
        # of the last WAL transaction before its final sync completed.
        wal = Path(str(path)+"-wal").read_bytes()
        length = len(wal) - boundary
        require(length > 4096, "Missing final WAL transaction")
        cuts = sorted({0, 1, 32, 512, 4096, length//2, length-512, length-1})
        for i, cut in enumerate(cuts):
            image = folder / f"interrupted-{i}.db"
            shutil.copyfile(path, image)
            Path(str(image)+"-wal").write_bytes(wal[:boundary+cut])
            check(image, 100)
    expected = 100 if stage == "buffered" else 125
    check(path, expected)
    return dict(submitted=125, committed=125 if stage in ("committed", "critical") else 100,
                recovered=expected, unflushed_lost=125-expected,
                partial_wal_cases=len(cuts) if stage == "committed" else 0)


def page_limit(folder):
    path = folder / "capped.db"
    store = SQLiteOutput(str(path), batch_size=1000)
    db = store._conn
    batch(store, 0, 10)
    store.flush()
    pages = db.execute("PRAGMA page_count").fetchone()[0]
    db.execute(f"PRAGMA max_page_count={pages}")
    batch(store, 10, 100)
    store.flush()
    require(store.retrying and len(store.query()) == 10, "Expected an atomic failed write")
    require(Path(str(path)+".pending").is_file(), "Missing recovery snapshot")
    store.close()
    check(path, 110)
    return dict(page_limit=pages, committed_before=10, pending=100, recovered=110)


def full_volume(folder):
    """macOS only. Only a new, small mounted disk image may be filled."""
    image = folder / "storage.dmg"
    mount = folder / "volume"
    mount.mkdir()
    subprocess.run(["/usr/bin/hdiutil", "create", "-quiet", "-size", "32m", "-fs", "HFS+",
                    "-volname", "PyNIDS-test", str(image)], check=True)
    subprocess.run(["/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-mountpoint",
                    str(mount), str(image)], check=True)
    try:
        require(os.path.ismount(mount) and mount.stat().st_dev != folder.stat().st_dev
                and shutil.disk_usage(mount).total <= 32*1024**2, "Unexpected test mount")
        path = mount / "full.db"
        counts = FailureCounts()
        store = SQLiteOutput(str(path), batch_size=1000, failures=counts)
        try:
            batch(store, 0, 10)
            store.flush()
            filler = mount / "ballast"
            with filler.open("xb", buffering=0) as f:
                for size in (65536, 4096):
                    for _ in range(32*1024**2 // size + 1):
                        try:
                            f.write(bytes(size))
                        except OSError as exc:
                            if exc.errno != errno.ENOSPC:
                                raise
                            break
                    else:
                        raise RuntimeError("Failed to reach ENOSPC on disposable volume")
            batch(store, 10, 100)
            store.flush()
            require(store.retrying and not store.dropped, "Expected retry on full volume")
            failures = counts.snapshot()["totals"]
            require(failures.get("SQLite recovery write"), "Expected recovery file failure")
            filler.unlink()
            store.flush()
            require(not store.retrying, "Retry after freeing space failed")
        finally:
            store.close()
        check(path, 110)
        return dict(volume_mib=32, enospc=True, failures=failures, recovered=110)
    finally:
        subprocess.run(["/usr/bin/hdiutil", "detach", "-quiet", str(mount)], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full-volume", action="store_true", help="Also test a temporary 32 MiB macOS image")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        result = {stage: crash(root, stage) for stage in ("committed", "buffered", "critical", "locked")}
        result["sqlite_full"] = page_limit(root)
        if args.full_volume:
            result["volume_full"] = full_volume(root)
        result.update(sqlite=sqlite3.sqlite_version, integrity="ok", search_index="ok")
        print(json.dumps(result, indent=2))
