# PyNIDS validation report

## Live packet loss

**Installed service after tuning.** The [90-second verification](installed.json) measured 82,998 frames on en0 and 2,017 on lo0. Both 512 KiB BPF sockets reported zero new kernel drops. The sensor recorded zero queue drops, abandoned gaps or TCP limit events. All 77 signatures were active. The peak queue depths since restart were 296 and 19 respectively. This is a short observation during normal use. Traffic differed across the windows below.

Run `python -m benchmarks.live --seconds 600 --interval 30` from the checkout to sample the running daemon. It checks for stale counters, changing interfaces and resets. The rate is the change in BPF drops divided by the change in received frames. Queue losses are tracked separately.

| Running daemon before tuning | en0 received / dropped | lo0 received / dropped | Queue drops |
|---|---:|---:|---:|
| [10 minutes](live.json) during downloads and load tests | 594,870 / 1,580 (0.266%) | 18,315 / 49 (0.268%) | 0 |
| [2 minutes](quiet.json) after downloads and load tests | 169,741 / 2,988 (1.760%) | 9,970 / 0 | 0 |

The second window still had substantial traffic. The first window's worst en0 interval lost 729 of 28,631 frames. The original BPF sockets used 65,535 bytes per interface. This Mac accepted a 524,288-byte buffer on each new socket.

For a separate capture with packaged rules on en0 and lo0, run `sudo .venv/bin/python -m benchmarks.capture` on macOS. This 60-second check keeps only aggregate counters. It leaves the running daemon in place and omits the daemon's attribution, external feeds, output and dashboard work.

* [Larger buffer alone](buffered.json) recorded zero kernel drops across 135,566 frames. The 10,000-frame queue dropped 19,745 frames, and 8,204 were unaccounted for when the test stopped without draining. All ten TCP limit events hit the 1 MiB lookahead.
* [Updated reader, queue and matcher](tuned.json) inspected all 12,844 frames with zero reported kernel or queue drops and zero TCP limit events. The en0 queue peaked at 2,610 frames. The revised test drains queued frames at the end. Traffic was lighter in this window. It cannot establish the improvement under equal live load.

The queue now holds up to 32,768 frames and 32 MiB of frame data per interface. TCP reassembly joins sequential bytes queued beyond a hole. A required ASCII literal can rule out a payload regex before the more expensive full match. Full matching still applies whenever the literal is present or no safe literal is available. The following endurance and IoT-23 measurements preceded those capture and matcher changes.

The [controlled burst test](burst.json) fed 15 bursts of 9,000 Ethernet frames into the revised capture queue, one burst every four seconds. The engine inspected all 135,000 frames in 60.13 seconds with a peak queue depth of 8,988 and no reported drops or reassembly failures. Reproduce with `python -m benchmarks.burst`. This uses 1,460-byte random payloads in one TCP direction. An in-memory source replaces the socket. It tests queue capacity and processing speed independently of kernel loss.

## Endurance

The [15-minute run](endurance.json) used `python -m benchmarks.run --seconds 900` with full SQLite synchronization. It processed 5,620,736 frames in 900.09 seconds, averaging 6,245 packets/s. SQLite stored all 175,648 expected alerts and passed its integrity check. Peak process RSS was 105.7 MiB. No processing failures, storage drops or sampled retries were recorded.

The mean of the first six 10-second intervals was 6,895 packets/s. The last six averaged 5,986 packets/s, a 13.2% decline. Live capture, dataset downloads and replay overlapped some of this run. The cause of the decline is unresolved. The synthetic traffic mix and excluded services are described under Load and storage below.

## Labeled network traffic

The [IoT-23 dataset from the Stratosphere Laboratory](https://www.stratosphereips.org/datasets-iot23) provides independent Zeek connection labels. The six selected captures cover 876,544 packets and 195,388 scored TCP/UDP flows. Selection favored smaller publicly available captures. The run used packaged rules and default detectors without downloaded threat feeds. See the [flow scores and SHA-256 digests](iot23.json).

| Scenario | Packets | Flagged malicious / scored malicious | Flagged benign / scored benign |
|---|---:|---:|---:|
| 3 Muhstik | 496,959 | 1,266 / 151,567 | 49 / 3,329 |
| 4 Philips Hue | 21,664 | — | 2 / 452 |
| 8 Hakai | 23,623 | 2 / 8,222 | 0 / 2,181 |
| 20 Torii | 50,156 | 0 / 16 | 0 / 3,193 |
| 21 Torii | 50,277 | 0 / 14 | 0 / 3,271 |
| 34 Mirai | 233,865 | 1,646 / 21,220 | 14 / 1,923 |

**3 of 5 malicious scenarios** had at least one correctly flagged flow. Both Torii scenarios were missed. Across the six captures, precision was 97.82%, recall 1.61% and the false-positive rate 0.453%. Most of the malicious flows belong to repeated scans. A detector can warn once about a sequence of connections. This strict measure credits only the connection whose packet triggered a warning. A warning can also coincide with a labeled connection for an unrelated reason. These results describe this sample and scoring method only.

The scorer starts a fresh engine per capture. It maps each packet to a unique bidirectional TCP or UDP tuple within the labeled time interval, allowing two microseconds of rounding. It marks a flow once if any packet triggered a MEDIUM or higher detection before alert deduplication. Of 876,544 packets, 755,554 matched a label. The scorer excluded 1,208 non-TCP/UDP labels, two unmatched flow labels and two unmatched alerting packets. The Mirai capture recorded one abandoned TCP gap.

To reproduce, use the [individual scenarios](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/) and save each scenario's `bro/conn.log.labeled` as `N.log` and the matching Ethernet capture as `N.pcap`. For 4 use `CTU-Honeypot-Capture-4-1` and decompress the XZ file. For the others use `CTU-IoT-Malware-Capture-N-1`. Keep the data outside the repository. The replay is offline and reports aggregate counts.

```bash
python -m benchmarks.iot23 /path/to/inputs 3 4 8 20 21 34
```

### Follow-up with persistent TCP heartbeat detection

The [second replay](behavior.json) used the same six captures and label files, verified against the SHA-256 digests in the first report. The detector was developed after reviewing the misses, so these captures are a regression benchmark. An independent evaluation on unseen networks is still needed.

| MEDIUM or higher | Baseline | Updated |
|---|---:|---:|
| Malicious scenarios with at least one flagged malicious flow | 3 / 5 | 5 / 5 |
| Torii flows flagged in scenarios 20 and 21 | 0 / 30 | 5 / 30 |
| All malicious flows flagged | 2,914 / 181,039 | 2,919 / 181,039 |
| Benign flows flagged | 65 / 14,349 | 65 / 14,349 |

The heartbeat detector produced 16 MEDIUM events on labeled C&C traffic. Five added coverage on long-lived Torii sessions, two in scenario 20 and three in scenario 21. Detection took 795–813 seconds from the labeled start. The remaining 25 Torii flows went unflagged. Neither scenario had a MEDIUM or higher alert on its 6,464 benign flows combined. A Philips Hue heartbeat raised one LOW alert without a confirmed opening handshake. The Mirai capture still had one abandoned TCP gap.

Overall flow recall was 1.61%, precision 97.82% and the false-positive rate 0.453%. Scenario coverage measures whether an operator gets any warning about a labeled malicious flow. The replay scores triggering flows and does not establish that all traffic in a campaign will be identified. The offline engine has no local process attribution, external feeds or live program-risk correlation.

The [repeat burst test](behavior-burst.json) with the new detector processed all 135,000 frames in 60.17 seconds. Peak queue depth was 8,959 frames. The in-memory source reported no drops or reassembly failures.

After reloading the installed daemon, both interfaces were listening with the heartbeat detector active and 77 rules loaded. The [one-minute live check](behavior-live.json) measured 18,358 frames on en0 and 1,365 on lo0. Both reported zero new kernel drops. The queue reported zero drops and the recent failure counters were empty at the end. This short window does not predict loss under heavier traffic.

## Recovery

Run `python -m benchmarks.recovery` on a POSIX host. The optional `--full-volume` test on macOS creates, mounts, fills and detaches a disposable 32 MiB disk image. It checks the mount and volume size before writing. There is no live database parameter. Expected SQLite errors are logged to stderr. See [recovery results](recovery.json).

| Fault | Outcome |
|---|---|
| Test writer killed after commit | All 125 alerts recovered |
| Test writer killed before flush | 100 committed alerts recovered, 25 buffered HIGH alerts lost |
| Critical alert followed by immediate writer termination | All 125 recovered, including the preceding buffered rows |
| Writer killed after a lock prevented commit | 100 committed plus 25 recovered from the failed batch snapshot |
| Eight simulated interrupted final WAL writes | Only the 100 previously committed alerts visible, no partial batch |
| SQLite page limit | All 110 recovered after reopening with space available |
| Actual ENOSPC on the disk image | Both the database write and the snapshot failed. All 110 recovered after freeing space with the writer still alive |

Every case verifies exact alert IDs, SQLite integrity and the full-text search index. The test stops only child processes. It models loss of the final write by cutting copies of the WAL at eight offsets, preserving the prior commit. It does not power-cycle the computer or simulate device firmware, reordered sector writes or a failing disk. [SQLite's WAL documentation](https://www.sqlite.org/wal.html) describes commit synchronization. Unflushed rows and unsaved changes to an earlier recovery snapshot remain at risk if the writer dies. Critical events trigger a flush subject to the same storage backoff when the database is unavailable.

## Regression fixtures

Run in the project virtual environment from the repository root. The basic offline run generates labeled traffic locally.

```bash
python -m benchmarks.run
python -m benchmarks.run --seconds 180
```

To include the three real protocol samples in [results.json](results.json), download the following files from the [Wireshark sample capture collection](https://wiki.wireshark.org/samplecaptures) into a separate directory. The harness verifies each SHA-256 before replay. No sample packet contents are included in this repository.

| File | Workload | Expected outcome |
|---|---|---|
| [dns.cap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/dns.cap) | DNS lookups, 38 packets | No MEDIUM or higher alert |
| [http.cap](https://wiki.wireshark.org/uploads/27707187aeb30df68e70c8fb9d614981/http.cap) | HTTP request and reply, 43 packets | No MEDIUM or higher alert |
| [v6-http.cap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/v6-http.cap) | IPv6 HTTP, 55 packets | No MEDIUM or higher alert |

```bash
python -m benchmarks.run --samples /path/to/samples --seconds 180 > local-results.json
```

## Interpretation

Each case starts a fresh engine with the packaged signatures and a fixed test domain and IP list. The twelve generated cases pair positive and negative examples for DNS, fragmented DNS, segmented HTTP, reordered HTTP with retransmission, TCP service use and UDP destination reputation. Positive cases require the expected detection ID at MEDIUM or higher. Negative cases fail on any MEDIUM or higher alert. A case counts once regardless of packet count. Other IDs on positive examples are listed for review. The return code is nonzero for missed cases, false positives, reported processing failures, database count differences or integrity failures.

The included run recorded 6 true positives, 9 true negatives and no mismatches. The public captures are treated as ordinary protocol examples. These small regression datasets do not estimate field precision, recall against real attacks or the false-positive rate on a particular network.

## Score a deployment dataset

Use `python -m benchmarks.run --dataset /path/to/labels.json` for a separate report on local PCAP or PCAPNG files. This mode runs the default detectors and packaged signatures without artificial indicators or downloaded feeds. The report includes relative filenames and observed detection IDs. Keep captures and labels outside the repository.

Place the manifest alongside the captures. Use one independently labeled scenario per file. Set `expected` to a detection ID for a positive case or `null` for ordinary traffic. For example, a dataset with a labeled Telnet connection and an ordinary browsing session could use this manifest.

```json
[
  {"file": "telnet.pcap", "expected": "SIG-CRED-002"},
  {"file": "browsing.pcapng", "expected": null}
]
```

An optional `sha256` string pins each file. Empty captures, duplicate file paths and missing labels fail the run. Include both positive and negative cases, keep tuning and evaluation data separate, and review unexpected detection IDs on positive cases. Capture-level scores cannot distinguish individual incidents in a long mixed trace.

## Load and storage

The timed run cycles 512 pre-encoded Ethernet frames through raw decoding, the engine and a temporary SQLite database, with deduplication disabled. It mixes DNS, HTTP requests and TCP acknowledgments. One frame in 32 should produce a threat-intelligence alert. It measures elapsed wall time including final flush, complete ten-second intervals, process peak RSS and SQLite integrity. A separate regression test forces a writer lock across shutdown and verifies idempotent recovery.

On the test ARM64 Mac with Python 3.9.6, 1,170,944 packets took 180.02 seconds. The average was 6,505 packets/s. All 36,592 expected alerts reached SQLite and the integrity check passed. The first complete interval measured 7,016 packets/s and the last measured 6,117. Peak process RSS was 110.1 MiB. This is a local throughput observation with a synthetic traffic mix. Socket capture, a full external intelligence cache, process attribution, notifications, incident correlation backends and concurrent dashboard use were outside this test. Use longer runs on deployment hardware for capacity planning.
