"""Short, isolated live capture check. Retain only aggregate health counters."""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from pynids.engine import BUILTIN_RULES, DetectionEngine
from pynids.sniffer import sniff_live


def run():
    sensor = DetectionEngine({}, rules_path=BUILTIN_RULES)
    stop = threading.Event()
    interfaces = ("en0", "lo0")
    with ThreadPoolExecutor(max_workers=len(interfaces)) as pool:
        ready = {iface: threading.Event() for iface in interfaces}
        tasks = [pool.submit(sniff_live, iface, sensor.process_packet,
                             failures=sensor.failures, stop_event=stop, on_ready=event.set,
                             drain_on_stop=True)
                 for iface, event in ready.items()]
        try:
            if not all(event.wait(5) for event in ready.values()):
                for task in tasks:
                    if task.done():
                        task.result()
                raise RuntimeError("Capture did not start")
            start = time.monotonic()
            stop.wait(60)
        finally:
            stop.set()
        for task in tasks:
            task.result()
    stats = sensor.stats
    return dict(seconds=round(time.monotonic()-start, 2), kernel=stats["kernel"],
                failures=stats["failures"]["totals"], packets=stats["packets_processed"],
                reassembly=stats["reassembly"])


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
