"""Measure the running sensor's capture counters. Never request packet data."""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone

from pynids.service.client import ApiClient


def snapshot(status, now):
    interfaces = status["interfaces"]
    if status["state"] != "running" or not interfaces:
        raise ValueError("No active capture")
    counters = {}
    for iface in interfaces:
        row = status.get("kernel", {}).get(iface, {})
        if (row.get("backend") not in ("BPF", "AF_PACKET")
                or status.get("capture_states", {}).get(iface) != "listening"
                or not -1 <= now - row.get("sampled_at", 0) <= 8):
            raise ValueError(f"Missing, inactive or stale capture counters on {iface}")
        counters[iface] = {k: row[k] for k in ("backend", "received", "dropped", "sampled_at")}
    return dict(uptime=status["uptime"], kernel=counters,
                queue_drops=status["failure_counts"].get("capture queue drops", 0))


def difference(start, end):
    if (start["kernel"].keys() != end["kernel"].keys()
            or end["uptime"] < start["uptime"] or end["queue_drops"] < start["queue_drops"]):
        raise ValueError("Capture session changed during measurement")
    interfaces = {}
    for iface, first in start["kernel"].items():
        last = end["kernel"][iface]
        received = last["received"] - first["received"]
        dropped = last["dropped"] - first["dropped"]
        elapsed = last["sampled_at"] - first["sampled_at"]
        if first["backend"] != last["backend"] or min(received, dropped) < 0 or elapsed <= 0:
            raise ValueError(f"Counter reset or stalled on {iface}")
        interfaces[iface] = dict(received=received, dropped=dropped, seconds=round(elapsed, 2),
                                 drop_percent=round(100*dropped/received, 5) if received else None)
    return dict(interfaces=interfaces, queue_drops=end["queue_drops"] - start["queue_drops"])


def measure(seconds, interval):
    if interval < 10 or seconds < interval:
        raise ValueError("Require seconds >= interval >= 10")
    client = ApiClient()

    def read():
        return snapshot(client.get("/api/summary")["status"], time.time())

    started = datetime.now(timezone.utc).isoformat()
    initial = previous = read()
    start = time.monotonic()
    rows = []
    for offset in range(interval, seconds + interval, interval):
        target = min(offset, seconds)
        if 0 < seconds - target < 10:
            continue
        time.sleep(max(0, start + target - time.monotonic()))
        current = read()
        rows.append(difference(previous, current))
        previous = current
    return dict(started_utc=started, elapsed=round(time.monotonic()-start, 2), initial=initial,
                final=previous, total=difference(initial, previous), intervals=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--interval", type=int, default=30)
    options = parser.parse_args()
    print(json.dumps(measure(options.seconds, options.interval), indent=2))
