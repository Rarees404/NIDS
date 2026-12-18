"""Reproducible queue pressure test with a timed, in-memory Ethernet source."""
from __future__ import annotations

import json
import random
import threading
import time
from unittest.mock import patch

from scapy.all import Ether, IP, TCP

from benchmarks.run import frame
from pynids.engine import BUILTIN_RULES, DetectionEngine
from pynids.sniffer import sniff_live


class Bursts:
    """Deliver 15 batches of 9,000 frames over 60 seconds without network I/O."""

    def __init__(self, stop):
        rng = random.Random(12)
        self.payloads = [rng.randbytes(1460) for _ in range(128)]
        self.header = frame(IP(src="192.0.2.1", dst="192.0.2.2") /
                            TCP(sport=51800, dport=443, flags="PA") / self.payloads[0])[:54]
        self.stop = stop
        self.n = self.remaining = 0
        self.start = time.monotonic()

    @staticmethod
    def select(sockets, timeout):
        source, = sockets
        delay = source.start + source.n // 9000 * 4 - time.monotonic()
        if delay > 0:
            source.stop.wait(min(delay, timeout))
            return []
        if source.n >= 135000:
            source.stop.set()
            return []
        source.remaining = 9000
        return sockets

    def recv_raw(self):
        i = self.n
        self.n += 1
        self.remaining -= 1
        # The decoder reads the sequence field. This synthetic input never
        # reaches a network and does not model checksum validation.
        data = self.header[:38] + (i*1460).to_bytes(4, "big") + self.header[42:] + self.payloads[i % 128]
        return Ether, data, 1700000000 + i / 2250

    def buffered_frames(self):
        return self.remaining

    def close(self):
        pass


def run():
    sensor = DetectionEngine({}, rules_path=BUILTIN_RULES)
    stop = threading.Event()
    source = Bursts(stop)
    with patch("pynids.sniffer._listen", return_value=source):
        sniff_live("test", sensor.process_packet, stop_event=stop, drain_on_stop=True,
                   failures=sensor.failures)
    stats = sensor.stats
    return dict(seconds=round(time.monotonic()-source.start, 2), offered=source.n,
                processed=stats["packets_processed"], queue_peak=stats["kernel"]["test"]["queue_peak"],
                failures=stats["failures"]["totals"], reassembly=stats["reassembly"])


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    if result["failures"] or result["offered"] != 135000 or result["processed"] != result["offered"]:
        raise SystemExit(1)
