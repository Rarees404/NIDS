"""Sensor diagnostics. Keys identify pipeline stages, never packet contents."""
from __future__ import annotations

import threading
import time
from collections import Counter, deque
from typing import Dict


class FailureCounts:
    """Session totals and recent failures, shared across capture threads."""

    RECENT_SECONDS = 60

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: Counter = Counter()
        self._buckets = deque(maxlen=self.RECENT_SECONDS)
        self._kernel: Dict[str, dict] = {}

    def kernel_sample(self, iface: str, backend: str, received: int = 0, dropped: int = 0,
                      buffer_size=None):
        """Accumulate deltas across socket reopenings. Unknown is distinct from zero."""
        with self._lock:
            row = self._kernel.setdefault(iface, {"received": 0, "dropped": 0})
            row["backend"] = backend
            row["buffer_size"] = buffer_size
            row["received"] += received
            row["dropped"] += dropped
            row["sampled_at"] = time.time()
        if dropped:
            self.record("kernel capture drops", dropped)

    def kernel_stats(self) -> dict:
        with self._lock:
            return {k: dict(v) for k, v in self._kernel.items()}

    def queue_sample(self, iface: str, depth: int, peak: int):
        with self._lock:
            row = self._kernel[iface]
            row["queue_depth"] = depth
            row["queue_peak"] = max(peak, row.get("queue_peak", 0))

    def record(self, stage: str, count: int = 1) -> None:
        with self._lock:
            self._counts[stage] += count
            second = int(time.monotonic())
            if not self._buckets or self._buckets[-1][0] != second:
                self._buckets.append((second, Counter()))
            self._buckets[-1][1][stage] += count

    def snapshot(self) -> dict:
        with self._lock:
            cutoff = int(time.monotonic()) - self.RECENT_SECONDS
            recent = Counter()
            for second, bucket in reversed(self._buckets):
                if second <= cutoff:
                    break
                recent.update(bucket)
            return {
                "totals": dict(self._counts),
                "recent": sorted(recent),
                "recent_counts": dict(recent),
            }
