# PyNIDS — Deep Technical Documentation

> **Version:** 1.0.0 · **License:** MIT · **Python:** ≥ 3.9

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Architecture at a Glance](#2-architecture-at-a-glance)
3. [Directory Structure](#3-directory-structure)
4. [Packet Capture Layer — `sniffer.py`](#4-packet-capture-layer--snifferpy)
5. [Protocol Dissector — `protocols/dissector.py`](#5-protocol-dissector--protocolsdissectorpy)
6. [Flow Tracker — `flow/tracker.py`](#6-flow-tracker--flowtrackerpy)
7. [Detection Engine — `engine.py`](#7-detection-engine--enginepy)
8. [Detection Subsystems](#8-detection-subsystems)
   - 8.1 [Signature Detection](#81-signature-detection)
   - 8.2 [Anomaly Detection](#82-anomaly-detection)
   - 8.3 [Behavioral Detection](#83-behavioral-detection)
   - 8.4 [Stealth / X-Ray Detection](#84-stealth--x-ray-detection)
9. [Threat Intelligence — `intel/threat_intel.py`](#9-threat-intelligence--intelthreat_intelpy)
10. [Alert System](#10-alert-system)
    - 10.1 [Alert Model](#101-alert-model)
    - 10.2 [Alert Manager](#102-alert-manager)
    - 10.3 [Output Backends](#103-output-backends)
    - 10.4 [X-Ray Live Dashboard](#104-x-ray-live-dashboard)
11. [CLI — `cli.py`](#11-cli--clipy)
12. [Configuration Reference](#12-configuration-reference)
13. [Rule Language Reference](#13-rule-language-reference)
14. [Data Flow — End-to-End Packet Journey](#14-data-flow--end-to-end-packet-journey)
15. [Test Suite](#15-test-suite)
16. [Design Decisions & Trade-offs](#16-design-decisions--trade-offs)
17. [Version 2: Always-On Service, Enrichment & Response](#17-version-2-always-on-service-enrichment--response)
18. [Host Inspection: Programs, Persistence, IP Dossiers, LAN, Claude Investigation](#18-host-inspection-programs-persistence-ip-dossiers-lan-claude-investigation)

---

## 1. Project Overview

PyNIDS is an **enterprise-grade, pure-Python Network Intrusion Detection System** built on top of [Scapy](https://scapy.net/). It monitors network traffic either from a live interface or a pre-recorded PCAP file, and raises structured security alerts by running every packet through a multi-layer detection pipeline.

### Core capabilities

| Capability | Implementation |
|---|---|
| Live packet capture | Buffered BPF on macOS, Scapy `AF_PACKET` on Linux, raw frames decoded with `struct`, bounded thread-safe queue |
| PCAP/PCAPNG replay | Scapy `PcapReader` |
| Protocol dissection | Pure-Python HTTP/DNS/TLS/SSH/SMTP parsers |
| Stateful flow tracking | In-memory 5-tuple connection table with TCP state machine |
| Signature detection | Declarative YAML rule language with threshold gating |
| Statistical anomaly detection | EWMA volumetric spikes, port-scan, brute-force |
| Behavioral detection | DNS tunneling, HTTP attacks, data exfiltration, C2 beaconing |
| Stealth / X-Ray detection | WebRTC IP leaks, QUIC/HTTP-3, WebSockets, localhost probes, beacons, DNS prefetch storms, third-party trackers — everything the browser hides from DevTools |
| Threat intelligence | CIDR/domain IOC feeds (YAML), checked every packet |
| Alert management | Deduplication, suppression allowlists, multi-vector correlation |
| Output backends | Console (Rich), JSON (rotating file), SQLite, Syslog, **X-Ray live dashboard** |
| Hot-reload | Rules can be swapped atomically at runtime without stopping the engine |
| CLI | Click + Rich, six commands: `live`, `pcap`, `xray`, `query`, `stats`, `validate` |

---

## 2. Architecture at a Glance

```
Network Interface / PCAP File
          │
          ▼
  ┌───────────────────┐
  │   Sniffer Layer   │   sniffer.py
  │  (BPF socket /    │   • Captures raw frames
  │   PcapReader)     │   • Decodes into meta dict
  └────────┬──────────┘
           │ meta dict (src_ip, dst_ip, protocol, payload_bytes, …)
           ▼
  ┌───────────────────────────────────────────────────────┐
  │                  DetectionEngine                       │  engine.py
  │                                                       │
  │  1. dissect(meta)    ──► Protocol Dissector           │
  │     (HTTP/DNS/TLS/SSH/SMTP + STUN, QUIC, WebSocket)   │
  │  2. flow_tracker.update(meta) ──► Flow Table          │
  │  3. _run_threat_intel(meta, layer7)                   │
  │  4. for detector in [Signature, Anomaly×3,            │
  │                       Behavioral×4, Stealth×7]:       │
  │        detector.analyze(meta, layer7, flow)           │
  └────────┬──────────────────────────────────────────────┘
           │ List[Alert]
           ▼
  ┌───────────────────┐
  │   AlertManager    │   alerts/manager.py
  │  • Dedup          │
  │  • Suppress       │
  │  • Correlate      │
  └────────┬──────────┘
           │
     ┌─────┼──────────┬───────────┬───────────┐
     ▼     ▼          ▼           ▼           ▼
  Console  JSON    SQLite      Syslog     XRayDashboard
  (Rich)   file    database    server     (Rich Live)
```

The engine is **single-threaded and synchronous** by design — predictable, testable, and debuggable. The only concurrency is in the sniffer layer itself: a reader thread drains the capture socket and hands raw frames to the engine thread via a bounded `queue.Queue`, so a busy engine never stalls the kernel buffer.

---

## 3. Directory Structure

```
PyNIDS/
├── pyproject.toml                  # Build config, dependencies, CLI entry point
├── configs/
│   ├── default.yaml                # Minimal fallback config
│   └── enterprise.yaml             # Full config with all tuneable parameters
├── rules/
│   ├── sample_rules.yaml           # Minimal rule example
│   └── enterprise_rules.yaml       # Link to pynids/rules/default_rules.yaml (77 tuned rules, loaded by default)
├── intel/
│   ├── known_bad_ips.yaml          # CIDR-based bad IP feed
│   └── malicious_domains.yaml      # Domain/suffix blocklist feed
├── tests/
│   ├── conftest.py                 # Shared fixtures (engine, mock packets, …)
│   ├── test_alert_manager.py
│   ├── test_anomaly.py
│   ├── test_behavioral.py
│   ├── test_engine.py
│   ├── test_flow.py
│   ├── test_protocols.py
│   ├── test_rules.py
│   ├── test_signature.py
│   └── test_stealth.py             # Stealth parsers, detectors, X-Ray dashboard
└── pynids/                         # The installable package
    ├── __init__.py                 # Version, quick-start docstring
    ├── cli.py                      # Click CLI (live, pcap, query, validate)
    ├── config.py                   # YAML config loader + defaults merger
    ├── detectors.py                # Convenience re-exports
    ├── engine.py                   # DetectionEngine orchestrator
    ├── rules.py                    # Rule loader shim
    ├── sniffer.py                  # Packet capture + meta normalisation
    ├── alerts/
    │   ├── model.py                # Alert dataclass, Severity, AlertType enums
    │   ├── manager.py              # AlertManager (dedup/suppress/correlate/dispatch)
    │   └── outputs/
    │       ├── console.py          # Rich-formatted terminal output
    │       ├── json_file.py        # Rotating JSON-lines file
    │       ├── sqlite_out.py       # SQLite persistence + query API
    │       ├── syslog_out.py       # UDP/TCP syslog forwarding
    │       └── xray_dashboard.py   # Rich Live multi-panel X-Ray dashboard
    ├── detection/
    │   ├── base.py                 # BaseDetector abstract class
    │   ├── signature.py            # YAML rule engine
    │   ├── anomaly.py              # EWMA, PortScan, BruteForce detectors
    │   ├── behavioral.py           # DNS tunneling, HTTP attacks, Exfil, Beaconing
    │   └── stealth.py              # WebRTC leak, Localhost probe, QUIC, WebSocket,
    │                               #   Beacon, DNS prefetch, Tracker detectors
    ├── flow/
    │   └── tracker.py              # FlowTracker + Flow dataclass
    ├── intel/
    │   └── threat_intel.py         # ThreatIntel IOC loader & lookup
    └── protocols/
        ├── dissector.py            # HTTP, DNS, TLS, SSH, SMTP parsers + STUN/QUIC routing
        └── stealth.py              # STUN/TURN, QUIC, WebSocket, beacon parsers
```

---

## 4. Packet Capture Layer — `sniffer.py`

### 4.1 `decode_frame(frame, link, ts) → dict` and `packet_to_meta(pkt) → dict`

`decode_frame` turns the raw bytes of one captured frame into a **normalised metadata dictionary** that all downstream components consume. It is a small `struct`-based parser for Ethernet (incl. 802.1Q/QinQ VLAN tags), BSD loopback/`utun` (`DLT_NULL`), Linux cooked capture and raw IP, then IPv4 / IPv6 (extension headers, fragments), TCP, UDP, ICMP and ICMPv6 echo. The IP total length is honoured, so Ethernet padding never leaks into `payload_bytes`.

`packet_to_meta` does the same for a Scapy packet (PCAP replay, tests) by decoding `bytes(pkt)`, so replay and live capture see identical dicts.

**Why not use Scapy's dissection?** Two reasons:

1. **Correctness.** Scapy decodes the protocols it knows (DNS, mDNS, NTP, NetBIOS/SMB…) into its own layers and leaves no `Raw` payload, so the engine's DNS dissector, DNS tunnelling detector, malicious-domain intel, DNS-based tracker detection and hostname learning would never see a single live DNS packet.
2. **Speed.** Building Scapy objects costs ~105 µs per packet and `len(pkt)` re-serialises the packet. The raw decoder costs ~3 µs; the whole live path (decode → engine → live stats) measures ~23 µs per packet, roughly 44 000 packets/s per core, versus ~5 500 before.

| Key | Type | Description |
|---|---|---|
| `timestamp` | `float` | Unix epoch of capture time |
| `protocol` | `str` | `'tcp'`, `'udp'`, `'icmp'`, `'icmpv6'`, `'other'` |
| `src_ip` | `str` | Source IP (v4 or v6 string) |
| `dst_ip` | `str` | Destination IP |
| `src_port` | `int \| None` | Source TCP/UDP port (None for ICMP) |
| `dst_port` | `int \| None` | Destination TCP/UDP port |
| `tcp_flags` | `int` | Bitmask of TCP flags (0 for non-TCP) |
| `payload_bytes` | `bytes` | Application-layer payload (may be empty) |
| `ip_ttl` | `int \| None` | IP TTL / Hop Limit |
| `ip_tos` | `int \| None` | IP ToS / DSCP byte |
| `packet_len` | `int` | Total captured packet length in bytes |

The function is intentionally **non-throwing**: non-IP packets (ARP, pure Ethernet) return a dict with most fields set to `None`. The engine handles `None` gracefully throughout.

### 4.2 `sniff_live(iface, engine_callback, bpf_filter, packet_queue_size, raw_callback, stop_event, on_ready, failures, drain_on_stop)`

```
Reader thread ("bpf-en0")                  Calling thread
──────────────────────────────────────────────────────────────────
select(socket, 0.5 s)                      while not stopped:
for each buffered frame:                     link, frame, ts = queue.get(0.2 s)
  raw_callback(frame, ts, linktype)          engine_callback(decode_frame(…))
  queue.put_nowait((link, frame, ts)) ────►
  (counted + dropped if queue full)
```

- On macOS the reader requests 512 KiB before binding each BPF socket, checks the size accepted by the kernel and iterates through all frames in a read. Scapy provides the fallback socket and Linux `AF_PACKET`. No Scapy packet objects are created on the live path.
- Each interface queues at most 32,768 frames and 32 MiB of frame data by default. Metadata and Python objects use additional memory. The isolated capture benchmark sets `drain_on_stop` to finish queued inspection after closing the measurement window.
- `raw_callback` receives each raw frame with its timestamp and pcap link type (the rolling PCAP recorder uses it).
- The calling thread decodes and runs the engine; it raises `OSError` if the reader dies (interface removed), which the daemon turns into a retry.
- The reader discards frames when the queue is full. It counts every such drop and logs the first and every thousandth. A separate sampler reads macOS BPF or Linux AF_PACKET socket counters every two seconds and at reader exit. `status.kernel` carries session totals by interface and marks unsupported backends unavailable. These counters do not cover upstream network loss.
- The authenticated `/api/summary` response includes `status.capture_states` per interface, `status.failure_counts` since startup, `status.recent_failure_counts` over the last 60 one-second buckets and `status.warnings`. A reader can be starting, listening, retrying or denied. Capture errors retain the last five entries. The socket opening successfully clears the retry warning even on a quiet link.
- Processing, output, recording and queue failures produce warnings for 60 seconds after the most recent occurrence. SQLite retry warnings persist until buffered writes succeed. The widget gets only a `degraded` boolean for these diagnostics. The public `/api/health` endpoint reports API liveness.
- On `KeyboardInterrupt` the sniffer is stopped cleanly and the final drop count is logged.

Requires **root/administrator privileges** (raw socket access).

### 4.3 `replay_pcap(pcap_path, engine_callback) → int`

Reads packets sequentially from a PCAP or PCAPNG file via Scapy's `PcapReader`. No threading, no queue — purely sequential. Returns the total packets processed.

**Use case:** offline forensics, CI/CD testing, benchmarking the detection pipeline without a network interface.

---

## 5. Protocol Dissector — `protocols/dissector.py`

### 5.1 `dissect(meta) → dict` (the `layer7` dict)

The dissector's job is to produce a **supplementary `layer7` dict** for each packet, containing parsed application-layer fields. It uses the destination and source ports to infer the application protocol and then delegates to a protocol-specific parser.

Port routing table:
| Ports | Protocol | Parser |
|---|---|---|
| 53 (src or dst) | DNS | `_parse_dns` |
| 80, 8080, 8000, 8008 | HTTP | `_parse_http` (+ WebSocket / beacon flags) |
| 443, 8443 | TLS | `_parse_tls_client_hello` |
| 22 | SSH | `_parse_ssh_banner` |
| 25, 465, 587 | SMTP | `_parse_smtp` |

In addition, **before** any port-based routing, every UDP datagram is run through two **port-independent probes** (`protocols/stealth.py`):

1. `is_stun(payload)` — checks the STUN magic cookie at offset 4. If it matches, `_parse_stun` is called and `layer7["stun"]` is populated.
2. `is_quic(payload)` — checks the long-header bit pattern + version field. Successful matches populate `layer7["quic"]`.

This is essential: WebRTC and HTTP/3 routinely fly over arbitrary UDP ports (3478, 19302, 50000+, 443, …) and a port-only router would miss them.

The `layer7` dict is keyed by `app_proto` plus a protocol-specific nested dict. All parsers are purely defensive (wrapped in `try/except`) — a malformed packet that causes a parser exception simply returns an empty dict, and detection continues.

### 5.2 HTTP Parser (`_parse_http`)

Decodes the payload as UTF-8 (with error replacement), extracts:
- **Request line**: method, URI, HTTP version
- **Response line**: status code, reason
- **Headers**: host, user-agent, content-type, content-length, referer
- **Security heuristics** (boolean flags used by `HttpAttackDetector` and signature rules):

| Flag | Regex Pattern | Description |
|---|---|---|
| `sqli_suspect` | `union select`, `drop table`, `1=1`, `sleep(`, `benchmark(`, etc. | SQL injection signatures |
| `xss_suspect` | `<script`, `javascript:`, `onerror=`, `document.cookie`, `fromCharCode` | XSS payloads |
| `path_traversal_suspect` | `../`, `..\`, `%2e%2e` | Directory traversal attempts |
| `scanner_ua` | nikto, sqlmap, nmap, masscan, burpsuite, nuclei, nessus, …  | Known scanner user-agents |

### 5.3 DNS Parser (`_parse_dns`)

Manually decodes the binary DNS wire format:
- Transaction ID, QR flag, opcode, RCODE, answer count
- Question section: query name (with pointer decompression), query type
- **Tunneling metadata** for `DnsTunnelingDetector`:
  - `name_entropy`: Shannon entropy (bits/byte) of the lowercased query name
  - `name_length`: total character length of the domain name
  - `subdomain_depth`: count of `.` separators (label depth)

DNS pointer recursion is guarded with a `visited` set to prevent infinite loops on malformed packets.

### 5.4 TLS ClientHello Parser + JA3 (`_parse_tls_client_hello`)

Parses the binary TLS record for `ClientHello` (handshake type `0x01`):
- TLS version advertised by the client
- **SNI** (Server Name Indication) extracted from extension type `0x0000`
- Cipher suite list (GREASE values `0xXAXA` excluded)
- Extensions list, elliptic curves, EC point formats

**JA3 fingerprint** computation:
```
ja3_str = f"{client_version},{ciphers_dash_sep},{extensions_dash_sep},{curves},{ec_formats}"
ja3 = md5(ja3_str)
```

JA3 hashes can be matched in signature rules against known malware client fingerprints (e.g., Cobalt Strike, Metasploit).

### 5.5 SSH Banner Parser (`_parse_ssh_banner`)

Extracts software name and protocol version from the SSH banner line:
```
SSH-{proto_version}-{software} {comments}
```
Useful for detecting old or vulnerable SSH software versions via signature rules.

### 5.6 SMTP Parser (`_parse_smtp`)

Extracts: `EHLO`/`HELO` hostname, `MAIL FROM`, `RCPT TO`, and `AUTH` mechanism from SMTP command streams. Supports phishing/spam detection and unusual mail routing via signature rules.

### 5.7 Stealth-Protocol Parsers (`protocols/stealth.py`)

This module powers the **X-Ray** detection layer. It contains four pure-Python decoders for transports that the browser's DevTools Network tab does **not** show.

#### `parse_stun(payload) → dict`  (RFC 5389 / RFC 8489)

A complete STUN/TURN message decoder.

- **Magic cookie check** at offset 4 (`0x2112A442`) acts as a port-independent classifier.
- Walks the TLV attribute list and decodes:
  - `XOR-MAPPED-ADDRESS` (type `0x0020`) — IPv4 and IPv6, with the full RFC 5389 §15.2 XOR scheme (port XORed with the upper 16 bits of the magic cookie; IPv6 address XORed with magic ‖ transaction-ID).
  - `XOR-RELAYED-ADDRESS` (type `0x0016`) — TURN-allocation responses.
  - `MAPPED-ADDRESS` (type `0x0001`) — legacy plain-text address.
  - `SOFTWARE` (type `0x8022`) — server identity string.
  - `USERNAME` (type `0x0006`) — short-term-credential username.
- Output keys: `message_type`, `txid`, `is_response`, `is_error`, `is_turn`, `software`, `addresses`, `mapped_address`.

#### `parse_quic(payload) → dict`  (RFC 9000 long-header probe)

- Checks the **long-header bit pattern** `0b11xxxxxx` at byte 0 (the long-header bit and the fixed bit) before reading the 32-bit version field.
- Recognises QUIC v1 (`0x00000001`), v2 (`0x6B3343CF`), draft-29 (`0xFF00001D`), version-negotiation (`0x00000000`), and Quicly drafts.
- Extracts long-header packet type (Initial / 0-RTT / Handshake / Retry), Destination Connection ID, and Source Connection ID.
- Output keys: `version`, `version_code`, `packet_type`, `dcid`, `scid`.

#### `is_websocket_upgrade(http_info) → bool`

Returns true when the dissected HTTP request carries `Upgrade: websocket` **and** `Connection: upgrade` (case-insensitive). Used by the dissector to add `websocket_upgrade: true` to the `http` dict and consumed by the `WebSocketDetector`.

#### `is_beacon_request(http_info) → bool`

Heuristic that flags fire-and-forget HTTP requests typical of `navigator.sendBeacon` and 1×1 tracking pixels:

- POSTs ≤ 1500 bytes with a beacon-family `Content-Type` (`text/plain`, `application/json`, `application/x-www-form-urlencoded`, or empty) **and** no `Accept` header.
- GETs whose path matches a curated hint list (`/beacon`, `/collect`, `/__utm.gif`, `/pixel`, `/cdn-cgi/rum`, …) or `*.gif?…` URLs that are clearly tracking pixels.

#### `classify_ip(ip) → str`

Convenience wrapper around `ipaddress` that returns one of `'loopback'`, `'private'`, `'link_local'`, `'multicast'`, `'public'`, `'unknown'`. The X-Ray dashboard uses it to colour-code leaked addresses, and the `LocalhostProbeDetector` uses it as its primary gate.

---

## 6. Flow Tracker — `flow/tracker.py`

### 6.1 Flow Identification

The `FlowTracker` maintains an in-memory **connection table** keyed on the canonical 5-tuple `(proto, lower_endpoint, higher_endpoint)` — endpoints are sorted so that A→B and B→A map to the **same flow entry** (bidirectional tracking). The table key is the tuple itself; the `flow_id` carried by alerts is its MD5, computed once when the flow is created rather than for every packet.

```python
ep1 = (src_ip, src_port)
ep2 = (dst_ip, dst_port)
low, high = sorted([ep1, ep2])
key = (proto, low, high)                                  # table key
flow_id = md5(f"{proto}:{low[0]}:{low[1]}:{high[0]}:{high[1]}")   # stable id for alerts
```

### 6.2 Who opened the connection

`Flow.src_ip / src_port` is the **initiator** (the client), which is normally the sender of the first packet. Capture can start mid-conversation, so the first packet seen may be the server's. The tracker corrects for that when the flow is created:

| First packet seen | Initiator |
|---|---|
| TCP SYN (no ACK) | The sender |
| TCP SYN-ACK | The **receiver** (the sender is answering) |
| Anything else from a port below 1024 to a port of 1024 or above | The **receiver** (a reply from a well-known service) |
| Anything else | The sender |

When the initiator was worked out this way, `initiator_inferred` is `True`. Detectors that count connection attempts (port scan, beaconing) and the volumetric detector compare the packet's source with `flow.src_ip`, so a server's answer is never mistaken for an attempt or a flood by the server.

### 6.3 `Flow` Dataclass

| Field | Description |
|---|---|
| `flow_id` | MD5 of canonical 5-tuple |
| `protocol` | `'tcp'`, `'udp'`, `'icmp'` |
| `src_ip / src_port` | Initiating endpoint (see 6.2) |
| `dst_ip / dst_port` | Responding endpoint |
| `state` | `NEW → ESTABLISHED → CLOSING → CLOSED` |
| `start_time / last_seen` | First/last packet timestamps |
| `packet_count` / `packets_from_src` | Packets in both directions / sent by the initiator |
| `byte_count` / `bytes_from_src` | Payload bytes in both directions / sent by the initiator |
| `tcp_flags_seen` | Bitmask union of all TCP flags seen in this flow |
| `history` | Flag and data history, one letter per first occurrence: `S` syn, `H` syn-ack, `A` ack, `D` data, `F` fin, `R` reset. Upper case = initiator, lower case = responder. A normal session reads `ShADdFf` |
| `initiator_inferred` | The client was worked out from flags / ports |
| `app_proto`, `server_name`, `app` | Set by the engine: dissected protocol, SNI / Host / DNS name, owning program |

Computed properties:
- `duration`: `last_seen - start_time`
- `avg_packet_size`: `byte_count / packet_count`
- `bytes_to_src`, `packets_to_src`: the responder's share
- `outcome`: what became of the connection

| `outcome` | Meaning |
|---|---|
| `attempt` | SYN sent, nothing came back (filtered port, dead host) |
| `rejected` | The responder answered the SYN with a reset (closed port) |
| `established` | Handshake completed, still open |
| `reset` | Torn down by a reset after the handshake |
| `closing` / `closed` | One side / both sides finished |
| `active` | Non-TCP traffic, or TCP without flag information |

`to_dict()` returns a JSON-safe snapshot; `FlowTracker.snapshot(limit, sort)` and `counts()` serve the dashboard's **Flows** tab through `/api/flows`.

### 6.4 TCP State Machine

```
NEW (SYN seen, no ACK) → ESTABLISHED (ACK seen while NEW)
                       → CLOSING (one side sent FIN) → CLOSED (both sides sent FIN)
any state → CLOSED (RST)
```

### 6.5 New conversation on a known 5-tuple

A 5-tuple can be reused. Without care, the second conversation would be added to the first one's counters and, having `packet_count > 1`, would be invisible to every detector that counts "the first packet of a flow". The tracker starts a **fresh flow** when:

* **TCP:** a bare SYN arrives on a flow that is `CLOSING` or `CLOSED` (the port pair was reused). SYN retransmissions on a `NEW` flow do not restart it.
* **Other protocols:** a packet arrives after more than `udp_session_gap` seconds of silence (default 60, `flow.udp_session_gap`, 0 disables). Periodic UDP check-ins on fixed ports therefore count as separate connections for the beacon detector.

`FlowTracker.total_flows` counts every flow ever created.

### 6.6 Memory Management

The tracker runs garbage collection every 30 seconds (lazy, event-driven):
1. All flows idle beyond `idle_timeout` seconds are deleted; closed TCP flows are deleted after `closed_linger` seconds (60).
2. If the table still exceeds `max_flows`, the **oldest** flows (by `last_seen`) are evicted until the table is within capacity.

Idle time is measured on the packet clock, so replaying an old capture does not expire every flow at once. Default limits: `max_flows=100 000`, `idle_timeout=300 s`.

---

## 7. Detection Engine — `engine.py`

`DetectionEngine` is the **central orchestrator** that wires the capture layer to all detection subsystems. It exposes a single public method `process_packet(meta)` that constitutes the entire detection pipeline.

### 7.1 Initialisation

On construction the engine:
1. Reads `config` dict (from `configs/*.yaml`) to configure all subsystems.
2. Creates a `FlowTracker`.
3. (Optionally) loads `ThreatIntel` feeds.
4. Creates an `AlertManager` with the configured dedup / suppression / correlation settings.
5. Instantiates **all detectors in order** (cheapest / most likely to fire first):
   - `SignatureDetector` — loaded from the rules YAML
   - `AnomalyDetector` — EWMA volumetric
   - `PortScanDetector` — horizontal & vertical
   - `BruteForceDetector` — credential-service attack detection
   - `DnsTunnelingDetector`
   - `HttpAttackDetector`
   - `DataExfiltrationDetector`
   - `BeaconingDetector`
   - **Stealth pack** (gated by `stealth.enabled`, default `true`):
     - `WebRtcLeakDetector`
     - `LocalhostProbeDetector`
     - `QuicHttp3Detector`
     - `WebSocketDetector`
     - `BeaconDetector`
     - `DnsPrefetchDetector`
     - `TrackerDetector` (gated by `stealth.trackers_enabled`)

### 7.2 `process_packet(meta) → List[Alert]`

```python
with self._lock:                      # Thread-safe packet counter
    self._packets_processed += 1
    layer7 = dissect(meta)            # Step 1: enrich meta with L7 fields
    flow = self._flow_tracker.update(meta)  # Step 2: update flow table
    ti_alerts = self._run_threat_intel(meta, layer7)  # Step 3: IOC check
    for detector in self._detectors:
        for alert in detector.analyze(meta, layer7, flow):  # Step 4
            alerts.append(alert)

for alert in alerts:
    self._alert_manager.add(alert)    # Step 5: dedup/suppress/dispatch
return alerts
```

The lock covers steps 1–4 to ensure each packet is fully processed before the statistics counter advances. Step 5 (alert dispatch) happens outside the lock so slow output backends cannot cascade delays back into the packet processing path.

### 7.3 Rule files and hot-reload

`rules_path` is one file or a list of files. `load_rule_files()` merges them in order: a rule in a later file **replaces** the rule with the same `id`, and an entry without `match` is a partial override merged over the earlier rule (`{id: X, enabled: false}`, `{id: X, severity: LOW}`). The primary file is required. Later files are optional.

The daemon passes two files (`daemon.rule_files()`):

1. the main set — `daemon.rules: builtin` (default, `engine.BUILTIN_RULES` = `pynids/rules/default_rules.yaml`), a path, or `none`;
2. `rules.yaml` in the data directory, for per-machine overrides. It is listed even when absent, so creating it later is picked up.

At startup the engine keeps valid rules and reports errors. Invalid overrides leave the base rule in place. The primary file must have a nonempty `rules` list. Within each file, IDs must be unique.

The daemon calls `reload_rules()` every 30 seconds. The engine checks file metadata, parses and validates the changes, then installs the merged rules under the packet lock. A successful reload clears threshold state and the daemon broadcasts a `rules` event. A rejected edit leaves all active rules, counters and thresholds intact. Inspect `problems` and `reload_rejected` in `/api/rules` for details. The engine retries on the next file change. The previous working copy lives in memory only.

### 7.4 What the engine adds to alerts

After the detectors run, every alert that concerns a connection (it has a `dst_ip` or a `flow_id`) receives:

* `flow_id`, if the detector did not set one;
* `context["flow"]`: `initiator`, `responder`, `state`, `outcome`, `history`, `packets`, `bytes_out`, `bytes_in`, `duration`, `app_proto`, `server_name`.

The flow itself is annotated as packets arrive (`app_proto`, `server_name` from TLS SNI / QUIC SNI / HTTP Host / DNS name, `app` from process attribution).

### 7.5 Introspection

| Member | Returns |
|---|---|
| `stats` | See below |
| `rules()` | `{"files", "rules": [{id, description, severity, mitre, tags, threshold, status, hits, last_hit}], "problems", "reload_rejected", "detectors"}`. `status` is `active`, `disabled` or `error` |
| `flows(limit, sort)` | Connection-table snapshot; `sort` is `recent`, `bytes`, `duration` or `packets` |
| `flow_counts()` | Flows by protocol and state, plus `total` ever created |

```python
{
    "uptime_seconds": float,
    "packets_processed": int,
    "packets_per_second": float,
    "active_flows": int,
    "total_flows": int,
    "rules": int,            # compiled signature rules
    "rule_problems": int,    # problems with the latest attempted load
    "reload_rejected": bool,
    "failures": {"totals": dict, "recent": list},
    "alert_stats": {
        "total_seen": int,
        "total_suppressed": int,
        "total_deduplicated": int,
        "total_emitted": int,
    }
}
```

---

## 8. Detection Subsystems

All detectors extend `BaseDetector` and implement a single method:

```python
def analyze(self, meta: dict, layer7: dict, flow: Optional[Flow]) -> Iterable[Alert]:
    ...
```

### 8.1 Signature Detection

**File:** `detection/signature.py`  
**Class:** `SignatureDetector`

#### Compilation

`compile_rules(rules)` turns each rule into a `CompiledRule` once, at load: the `match` tree becomes a chain of closures, regexes are compiled, CIDR lists parsed, `in` lists turned into sets, and severity, confidence and threshold validated. It returns `(compiled, problems)`. A rule that fails is **left out and described in `problems`** (logged as a warning, shown on the dashboard's Detections tab), so one typo never disables the rest of the set. Rules with `enabled: false` are skipped. A second rule with an already-used `id` is rejected.

`validate_rules(rules)` (used by `pynids validate`) adds checks for a missing `id` and unknown keys.

#### Rule Evaluation

For each packet, every compiled rule is evaluated:

1. **Payload pre-filter.** A rule that can only match when the packet carries data (its `match` requires `payload_bytes` or a `layer7.*` field through a positive operator) is skipped without evaluation on packets with no payload and no dissected fields. Most packets are bare ACKs.
2. The compiled predicate runs. If it fails → no alert.
3. If a `threshold` block is present → the hit is recorded under the rule's tracking key. Below `count` hits within `seconds` → no alert yet. On reaching it the alert fires and the counter **starts over**, so a sustained burst alerts once per `count` hits.
4. An `Alert` of type `SIGNATURE` is emitted, with the flow id and this evidence:

| Evidence key | Content |
|---|---|
| `matched` | The leaf conditions that were true: `field`, `op`, `expected`, and the `actual` value (for payloads, a printable excerpt around the match) |
| `threshold` | `hits`, `seconds`, `required`, `window`, `tracked_by` (only for threshold rules) |
| `payload_preview`, `payload_len` | First 256 payload bytes and the total length |
| `layer7` | Dissected fields, without the raw header dump, JA3 string and cipher lists |
| `rule` | The rule's `why`, `response` and `references`, used by the plain-English guide |

`rule_stats()` returns every loaded rule with its status, hit count and last hit.

#### Condition Evaluator

| Node Type | Syntax | Semantics |
|---|---|---|
| AND combinator | `all: [node, node, …]` | All children must match |
| OR combinator | `any: [node, node, …]` | At least one child must match |
| NOT combinator | `not: node` | Inverts the child |
| Leaf condition | `{field: X, op: OP, value: V}` | Apply operator |
| Shorthand | `{key: value, key2: value2}` | Implicit AND of equality checks |

`_eval_node(node, meta, layer7, flow=None)` is the uncompiled, recursive form of the same logic (used by tests and for explaining a match).

#### Field Addressing

- Plain names (`src_ip`, `dst_port`, `protocol`, `payload_bytes`, `tcp_flags`, `ip_ttl`) → resolved from the `meta` dict.
- `layer7.<proto>.<field>` → resolved from the `layer7` dict. Example: `layer7.http.user_agent`, `layer7.http.headers.authorization`, `layer7.dns.query_name`, `layer7.tls.sni`, `layer7.tls.ja3`.
- Computed fields:

| Field | Value |
|---|---|
| `payload_len` | Bytes of application payload in this packet |
| `tcp.syn` | `true` for a connection attempt: SYN set, ACK clear. `None` for non-TCP |
| `tcp.synack`, `tcp.ack`, `tcp.fin`, `tcp.rst` | Flag tests |
| `tcp.null`, `tcp.xmas` | No flags at all / FIN+PSH+URG together (stealth scans) |
| `direction` | `outbound`, `inbound`, `local`, `transit`; `None` without enrichment (PCAP replay) |
| `src_scope`, `dst_scope` | `public`, `private`, `loopback`, `link_local`, `multicast` |
| `context.<key>` | Enrichment: `app`, `process`, `remote_host`, `country`, `signature`, `system_process` … |
| `flow.new` | First packet of its flow |
| `flow.packets`, `flow.bytes`, `flow.bytes_out`, `flow.bytes_in`, `flow.duration`, `flow.state` | The flow so far |

Note that Python's `ipaddress` classes the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) as private, so they have scope `private`.

#### Operator Reference

| Operator | Applies to | Semantics |
|---|---|---|
| `eq` | any | Exact equality |
| `ne` | any | Not equal |
| `lt / gt` | numeric | Less/greater than |
| `lte / gte` | numeric | Less/greater than or equal |
| `in` | any | Value is in list |
| `not_in` | any | Value is not in list (a missing field does not match) |
| `contains` | text, bytes, list | Substring, or list membership |
| `not_contains` | text, bytes, list | Negated `contains` (a missing field does not match) |
| `startswith` / `endswith` | text, bytes | Prefix / suffix |
| `regex` | text, bytes | `re.search`, case-insensitive |
| `cidr` | IP address | Inside a network, or any of a list of networks |
| `exists` | any | Field is present and not None |

**Bytes.** Text operators read a payload as Latin-1, one character per byte, so anchors (`^`, `$`) and offsets mean what they say. In a rule value, `\xNN` stands for one raw byte: `'\xffSMB\x72'` matches the SMBv1 negotiate header, and regexes can use `\x7fELF` directly. The payload is decoded at most once per packet.

#### Threshold Gating

```yaml
threshold:
  count: 5            # Must match N times …
  seconds: 30         # … within this sliding window
  track_by: src_ip    # src_ip (default) | dst_ip | pair | flow | global
```

Per `(rule_id, tracking key)`, a `deque[float]` of match timestamps is maintained and old entries are expired on each check. The alert fires when `len(bucket) >= count`, after which the bucket is cleared. Timestamps are packet time, so thresholds behave the same in PCAP replay.

#### Message templates and rule documentation

`message: "FTP password sent in cleartext to {dst_ip}"` replaces `{field}` placeholders with the packet's values (any addressable field; a missing one renders as `?`). Without `message`, the `description` is used. `why`, `response` and `references` travel in the alert's evidence and become the explanation and first next step in the alert drawer.

#### The built-in ruleset

`pynids/rules/default_rules.yaml` holds 77 rules in ten groups. The groups are `SIG-REC` (reconnaissance), `SIG-EXP` (exploitation), `SIG-EXE` (shells and download cradles on the wire), `SIG-CRED` (credentials in cleartext), `SIG-LAT` (remote access and exposed services), `SIG-C2` (command and control, tunnelling, mining, tool transfer), `SIG-EXF` (exfiltration), `SIG-IMP` (amplification) `SIG-POL` (outdated protocols) and `SIG-TLS` (certificate findings). The rules follow these principles.

* **A port number alone is never an attack.** Port rules match the opening SYN only (one alert per connection, never on a reply whose ephemeral port happens to be 6667) and name the direction or scope that makes the connection reportable.
* **No duplicates of the behavioural detectors.** SQL injection, XSS, path traversal and scanner user-agents are left to `HttpAttackDetector`.
* **Confidence reflects how often the pattern is benign.**

### 8.2 Anomaly Detection

**File:** `detection/anomaly.py`

#### `AnomalyDetector` — EWMA Volumetric Spike Detection

Maintains per-source-IP state:
- A **sliding window** of per-`window_seconds` packet counts (deque, maxlen=60 windows)
- An **Exponentially Weighted Moving Average** (EWMA) of packet rates

On each packet from `src_ip`:
1. Increment the count for the current time window.
2. Update EWMA: `rate_ewma = α * current_rate + (1-α) * rate_ewma`
3. Compute the sample **standard deviation** over all stored window rates.
4. Alert if `current_rate > ewma + σ * stddev` AND `current_count > 5` (minimum volume guard).

**MITRE:** `T1498` (Endpoint Denial of Service)

**Key parameters (enterprise.yaml):**
| Parameter | Default | Effect |
|---|---|---|
| `ewma_alpha` | 0.3 | Smoothing: higher → adapts faster to new baseline |
| `sigma_threshold` | 3.5 | How many std devs above mean = anomalous |
| `window_seconds` | 10 | Counting slice width |

#### `PortScanDetector` — Horizontal & Vertical Scan

Maintains per-source-IP `_ScanState`:

**Horizontal scan (host sweep):** one source probes the **same port** across many destination IPs.
- Track `{dst_port → set of dst_ips}` with a first-seen timestamp per port.
- Alert when `len(dst_ips) >= horizontal_threshold` within `horizontal_window` seconds.
- **MITRE:** `T1046`

**Vertical scan (port scan):** one source probes **many ports** on the same destination.
- Track `{dst_ip → set of dst_ports}` with a first-seen timestamp per target.
- Alert when `len(dst_ports) >= vertical_threshold` within `vertical_window` seconds.
- **MITRE:** `T1046`

Per-port and per-target alert suppression (`horiz_alerted` / `vert_alerted` sets) prevents alert storms within a window.

**Key parameters (enterprise.yaml):**
| Parameter | Default |
|---|---|
| `horizontal_threshold` | 15 unique dst IPs |
| `horizontal_window` | 60 s |
| `vertical_threshold` | 12 unique dst ports |
| `vertical_window` | 60 s |
| `slow_window` | 900 s |
| `attempt_timeout` | 5 s |

**Failed connections (slow scans)**
- TCP attempts that are reset or go unanswered for `attempt_timeout` seconds are remembered for `slow_window` seconds.
- Alert when one source has failed against `vertical_threshold` ports of one host, or `horizontal_threshold` hosts on one port, however slowly. Evidence carries `method: failed_connections`.

#### `BruteForceDetector` — Credential Service Attack

Monitors connection **attempts** to authentication services: only the first packet of a flow counts, and for TCP only a SYN without ACK, so the packets inside one busy SSH session never add up. Maintains a `deque[float]` of timestamps per `(src_ip, dst_ip, dst_port)` key.

Alert condition: `len(bucket_within_window) >= threshold`

Severity depends on direction: attempts **against this machine** are **HIGH** ("Brute force on SSH"); many connections **from this Mac** to a remote service are **MEDIUM** ("Many SSH connections"), because that is usually tooling such as git over SSH.

**Default watched ports:** 21 (FTP), 22 (SSH), 23 (Telnet), 25 (SMTP), 110 (POP3), 143 (IMAP), 389 (LDAP), 636 (LDAPS), 3389 (RDP), 5900 (VNC), 8080 (HTTP alt).

**MITRE:** `T1110`

### 8.3 Behavioral Detection

**File:** `detection/behavioral.py`

#### `DnsTunnelingDetector` — Covert Channel via DNS

DNS tunneling tools (iodine, dnscat2) encode binary data as base62/hex in subdomain labels, producing extremely long and high-entropy domain names.

Alert fires when **any** of:
- `name_entropy >= entropy_threshold` (default 3.5 bits)
- `name_length >= length_threshold` (default 50 chars)
- `subdomain_depth >= depth_threshold` (default 5 labels)

Confidence is proportional to how far each metric exceeds its threshold.

**MITRE:** `T1071.004`

#### `DgaDetector` — Bursts of Failed Lookups

Malware that locates its command server with a domain-generation algorithm asks for dozens of pseudo-random names; nearly all of them do not exist, so the resolver answers `NXDOMAIN` again and again.

The detector looks at DNS **responses** with `rcode == 3` and attributes them to the client (the packet's destination). Per client it keeps a sliding window of `(time, registered domain, full name)` and alerts when the window holds `dga_nxdomain_threshold` (default 12) **distinct registered domains** within `dga_window` (default 60 s), at most once per window.

Not counted: single-label names (search-suffix expansion, Chrome's random start-up probes), private zones (`.local`, `.arpa`, `.lan`, `.home`, `.internal`, `.corp` …), and service-discovery names. One broken domain retried many times is one domain.

Severity: **HIGH** when the failing names look machine-generated (mean entropy of the registered label ≥ 3.0 bits and mean length ≥ 10), otherwise **MEDIUM**. The alert's `src_ip` is the client and its evidence lists up to 15 sample names.

**MITRE:** `T1568.002`

#### `HttpAttackDetector` — Web Application Attacks

Reads the boolean heuristic flags precomputed by `_parse_http` and maps them to severity-graded alerts:

| Heuristic | Severity | MITRE |
|---|---|---|
| `sqli_suspect` | CRITICAL | T1190 |
| `xss_suspect` | HIGH | T1059.007 |
| `path_traversal_suspect` | HIGH | T1083 |
| `scanner_ua` | LOW | T1595 |

#### `DataExfiltrationDetector` — Large Outbound Flows

Watches `flow.byte_count` on each packet. When a single flow exceeds `threshold_bytes` (default 10 MiB), a HIGH-severity alert is raised with the flow's full byte/packet statistics.

Each flow ID is tracked in `_alerted_flows` so the alert fires at most once per flow.

**MITRE:** `T1041`

#### `BeaconingDetector` — C2 Periodic Check-in

Maintains a deque (max 30 entries) of connection timestamps per `(src_ip, dst_ip, dst_port)` tuple. Once at least `min_connections` (default 6) samples are collected:

1. Compute **inter-arrival intervals** between consecutive timestamps.
2. Compute the **coefficient of variation**: `CV = stddev / mean`
3. A CV < `cv_threshold` (default 0.20) → the traffic is highly regular → beaconing suspected.

Low CV = very consistent timing = machine, not human.

Only **new connections to public internet addresses** count. Skipped by design: loopback, link-local and private-LAN destinations (AirPlay receivers, printers, DHCPv6 housekeeping), multicast/broadcast, DNS/NTP/mDNS ports, and macOS system daemons. A daemon is "system" when its executable lives under `/System/`, `/usr/libexec/`, `/usr/sbin/` or `/sbin/`, the SIP-protected system volume malware cannot write to. `/usr/bin` is deliberately excluded because `curl`, `python` and `nc` there can be driven by anything.

Severity: **MEDIUM** when the server has a hostname learned from DNS/SNI (mail sync, update checks, telemetry); **HIGH** when the app polls a **bare IP it never looked up**, the more C2-like pattern.

Confidence: `max(0, 1.0 - cv / cv_threshold)` — a CV of 0 gives confidence 1.0.

**MITRE:** `T1071`

### 8.4 Stealth / X-Ray Detection

**File:** `detection/stealth.py`

The DevTools "Network" tab is a curated view: it shows the renderer's own `fetch`/`XHR` calls and very little else. The stealth pack surfaces every category of activity the browser performs **outside** that view, so the operator finally sees what their machine is doing on their behalf.

All stealth detectors emit `BEHAVIORAL` alerts with `rule_id` strings starting with `STEALTH-…`, so they sit naturally alongside the rest of the alert ecosystem and can be persisted, queried, suppressed, and correlated identically.

#### `WebRtcLeakDetector` — STUN / TURN IP-leak surveillance

For every UDP datagram dissected as STUN, the detector inspects `XOR-MAPPED-ADDRESS` (binding response) and `XOR-RELAYED-ADDRESS` (TURN allocation):

- If the leaked address is `loopback` / `private` / `link_local` → **HIGH** severity `STEALTH-WEBRTC-LEAK`. This is the textbook "WebRTC IP leak" that bypasses VPN/proxy tunnels.
- If the leaked address is `public` → **LOW** severity `STEALTH-WEBRTC-REFLEXIVE` (the browser still revealed the user's public IP to a third-party STUN server outside any visible page traffic).
- If the message is a Binding Request with no mapped address yet → **LOW** severity `STEALTH-WEBRTC-STUN` (or `STEALTH-WEBRTC-TURN` for TURN methods) — purely informational, useful for the dashboard's "WebRTC peers" panel.

**MITRE:** `T1592.004` (Gather Victim Host Information: Identify Network Configuration)

#### `LocalhostProbeDetector` — Browser-side fingerprinting

Detects the well-documented technique of webpages probing `127.0.0.1` (and RFC1918 ranges) to fingerprint locally-running developer tools, password managers, malware-analysis sandboxes, etc.

The detector is gated tightly to avoid false-positive storms. Severity depends on **who opened the connection** (from process attribution):

| Initiator | Single probe | Port sweep (`scan_threshold` distinct ports in `scan_window`) |
|---|---|---|
| Browser (confirmed) | **HIGH** loopback / **MEDIUM** LAN | **CRITICAL** |
| Unidentified (closed before the socket table was sampled) | **MEDIUM** loopback / **LOW** LAN, rate-limited | **HIGH**, ephemeral destination ports not counted |
| Native app | silent | **HIGH**, ephemeral destination ports not counted |

Ignored entirely:

- Anything but a **TCP SYN without ACK** (genuine connection initiations). UDP only counts when a browser sends it: web pages can't send raw UDP, and the LAN broadcasts/discovery chatter it would otherwise flag come from the OS.
- **Local IPC pairs**: both ports ephemeral (≥ 49152) and within 4 of each other, i.e. a program connecting to a socket it opened a moment earlier.
- PyNIDS's own API/dashboard port, broadcast/multicast destinations, and quiet OS ports on private subnets (`mDNS:5353`, `dhcp:67/68`, `https:443` to the gateway…).
- Repeats of the same `(app, destination, port)` within `repeat_cooldown` (1 h). The next alert reports how many attempts were suppressed, so timer-driven health checks show up once rather than every few minutes.

Evidence includes `initiator` and `target_app` (the program listening on the probed port, when known).

**MITRE:** `T1046` (Network Service Discovery)

#### `QuicHttp3Detector` — HTTP/3 endpoint surfacing

Emits a single `STEALTH-QUIC-INITIAL` alert per unique `(src_ip, dst_ip, dst_port)` whenever a QUIC long-header **Initial** packet is observed. Subsequent packets of the same connection are silently swallowed. This gives the X-Ray panel a clean list of HTTP/3 endpoints without flooding the alert stream.

**MITRE:** `T1071.001`

#### `WebSocketDetector` — Long-lived bi-directional channels

When the dissector sets `layer7.http.websocket_upgrade = true`, this detector emits a `STEALTH-WEBSOCKET` alert carrying `host`, `path`, and (truncated) `user_agent` in the evidence dict.

#### `BeaconDetector` — `navigator.sendBeacon` and tracking pixels

Triggered by the `layer7.http.beacon_suspect` flag set by the dissector. Emits a `STEALTH-BEACON` alert with the full request line and content metadata. Severity is **LOW** because beacons are pervasive; the detector's value is **visibility**, not severity.

#### `DnsPrefetchDetector` — Page-load DNS storms

Maintains a per-`src_ip` deque of `(timestamp, query_name)` samples within a sliding `window_seconds` (default 5 s). When the deque holds at least `burst_threshold` (default 8) **distinct** names, a `STEALTH-DNS-PREFETCH` alert is emitted with up to 20 of the unique hosts in the evidence. A cool-down equal to the window prevents alert flooding while the burst is ongoing.

This is the fingerprint of `<link rel="dns-prefetch">` / `<link rel="preconnect">` browser hints firing the moment a page starts loading — none of which appear in DevTools.

#### `TrackerDetector` — Built-in third-party tracker list

Maintains a curated dictionary of ~60 well-known analytics / advertising / RUM domains (Google Analytics, Meta Pixel, DoubleClick, Hotjar, FullStory, Sentry RUM, Datadog RUM, Segment, Mixpanel, Amplitude, …). The detector matches on three signal sources, in priority order:

1. TLS SNI (`layer7.tls.sni`)
2. HTTP `Host` (`layer7.http.host`)
3. DNS query name (`layer7.dns.query_name`, requests only)

Domain matches are **suffix-based** — `doubleclick.net` matches `stats.g.doubleclick.net` but not `notdoubleclick.net`. Each `(src_ip, host)` is reported at most once via a `_reported` set, keeping the stream concise.

The domain list is overridable: pass a custom `domains={"my.tracker.example": "Internal"}` dict to the constructor.

#### Summary of stealth rule IDs

| Rule ID | Default Severity | MITRE | Detector |
|---|---|---|---|
| `STEALTH-WEBRTC-LEAK` | HIGH | T1592.004 | `WebRtcLeakDetector` |
| `STEALTH-WEBRTC-REFLEXIVE` | LOW | T1592.004 | `WebRtcLeakDetector` |
| `STEALTH-WEBRTC-STUN` | LOW | T1071 | `WebRtcLeakDetector` |
| `STEALTH-WEBRTC-TURN` | LOW | T1071 | `WebRtcLeakDetector` |
| `STEALTH-LOCALHOST-PROBE` | HIGH (loopback) / MEDIUM (private) | T1046 | `LocalhostProbeDetector` |
| `STEALTH-LOCALHOST-SCAN` | CRITICAL | T1046 | `LocalhostProbeDetector` |
| `STEALTH-QUIC-INITIAL` | LOW | T1071.001 | `QuicHttp3Detector` |
| `STEALTH-WEBSOCKET` | LOW | T1071.001 | `WebSocketDetector` |
| `STEALTH-BEACON` | LOW | T1071.001 | `BeaconDetector` |
| `STEALTH-DNS-PREFETCH` | LOW | T1071.004 | `DnsPrefetchDetector` |
| `STEALTH-TRACKER` | LOW | T1071.001 | `TrackerDetector` |

---

## 9. Threat Intelligence — `intel/threat_intel.py`

### Feed Format

**`intel/known_bad_ips.yaml`:**
```yaml
entries:
  - cidr: "185.220.101.0/24"
    category: tor_exit
    severity: MEDIUM
    description: "Known Tor exit relay range"
  - cidr: "198.51.100.1/32"
    category: c2
    severity: HIGH
    description: "Known C2 server"
```

**`intel/malicious_domains.yaml`:**
```yaml
entries:
  - domain: "malware-c2.example"
    category: c2
    severity: HIGH
    description: "Active C2 domain"
  - domain: ".dyndns.org"        # leading dot = suffix match
    category: dyndns
    severity: MEDIUM
    description: "Dynamic DNS often used for C2"
```

### Lookup Behaviour

- **IP lookup (`check_ip`):** `ipaddress.ip_address(ip) in network` — supports both exact `host/32` and CIDR range matching. First-match wins.
- **Domain lookup (`check_domain`):** case-folded, trailing dot stripped. Entries starting with `.` match any subdomain (suffix patterns). For example, `.dyndns.org` matches `www.evil.dyndns.org`.

The engine calls both `check_ip(src_ip)` and `check_ip(dst_ip)`, plus `check_domain(dns.query_name)` on every dissected DNS packet.

Each match generates a `THREAT_INTEL` alert at the severity specified in the feed, carrying `matched_indicator` and `category` in the evidence.

---

## 10. Alert System

### 10.1 Alert Model

**File:** `alerts/model.py`

Every detection result is an `Alert` dataclass with these fields:

| Field | Type | Description |
|---|---|---|
| `alert_id` | `str` | UUID4, unique per alert instance |
| `timestamp` | `float` | Unix time of the triggering packet or host event |
| `alert_type` | `AlertType` | `SIGNATURE`, `ANOMALY`, `BEHAVIORAL`, `THREAT_INTEL`, `CORRELATION` |
| `severity` | `Severity` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `message` | `str` | Human-readable description |
| `src_ip / dst_ip` | `str?` | Endpoint addresses |
| `src_port / dst_port` | `int?` | Endpoint ports |
| `protocol` | `str?` | Transport protocol |
| `rule_id` | `str?` | Matched rule ID (signature alerts) |
| `flow_id` | `str?` | Flow's MD5 key |
| `confidence` | `float` | 0.0 (speculative) → 1.0 (certain) |
| `tags` | `List[str]` | Taxonomy tags, e.g. `['recon', 'portscan']` |
| `mitre_technique` | `str?` | MITRE ATT&CK technique ID, e.g. `T1046` |
| `evidence` | `dict` | Arbitrary key/value payload for analysis |

`Severity` supports comparison operators (`>=`, `<=`, etc.) using an ordinal `numeric` property.

`Alert.dedup_key` combines the detection ID, source and destination IPs, destination port and protocol. For threat intelligence matches it also includes the matched indicator.

#### Plain-English guide — `alerts/guide.py`

`describe(alert_dict)` returns what a non-specialist needs to read an alert, written from the alert's own evidence and context (which app, which host, how often):

| Key | Example |
|---|---|
| `summary` | "Microsoft Outlook contacts outlook.office365.com every 16 minutes, very regularly." |
| `meaning` | What this kind of event is, its common benign causes, and when it would matter |
| `verdict` | `Usually harmless` · `Privacy` · `Worth checking` · `Act now` |
| `next_steps` | Concrete actions, e.g. "Run `sudo lsof -nP -iTCP:1337` when it happens" |
| `details` | Readable evidence rows (`("Interval", "every 16 minutes")`, `("Listening app", "node")`) |

The API attaches it as `about` to every alert (`/api/alerts`, `/api/alerts/<id>`, the live SSE stream), and the brief used by the widget carries `summary` and `verdict`. The dashboard drawer shows it above the connection details (full alert JSON is collapsed below), the event list shows the summary and verdict pill, the menu bar shows them with the full explanation on hover, and macOS notifications use the summary as the banner text and the verdict as the subtitle. It is local and instant; "Explain with Claude" remains the deeper, per-event analysis.

### 10.2 Alert Manager

**File:** `alerts/manager.py`

The `AlertManager` is the last gate before output. Every alert produced by the detection engine flows through these stages:

#### Stage 1: Severity Gate
Drop the alert if `alert.severity < min_severity`.

#### Stage 2: Suppression Allowlist
`_SuppressionEntry` checks `(rule_id, src_cidr)` pairs. `rule_id = "*"` suppresses all alerts from that CIDR.

#### Stage 3: Deduplication
Repeated keys within `dedup_window` seconds of the first alert (default 60 seconds) increment its in-memory duplicate count. A higher severity passes through immediately. Both deduplication and correlation use event time, including during PCAP replay.

#### Stage 4: Correlation
A source that reaches `correlation_threshold` distinct qualifying detections within `correlation_window` seconds generates a CRITICAL correlation alert. The latest contributing event supplies its timestamp. Slightly out-of-order arrivals are inserted chronologically. Events older than the source's current window are omitted from correlation.

Not every alert counts as a vector. Left out: `STEALTH-*` privacy telemetry, alerts below MEDIUM, hygiene findings (tag `policy`), and host baseline events (tags `host_risk`, `new_program`, `baseline`, `new_device`). Three of those in two minutes is an ordinary afternoon, not a coordinated attack.

The correlation alert's evidence carries `chain` (the latest alert of each contributing detection, oldest first, with time, severity, technique and message) and `tactics` (the ATT&CK tactics they span, in order of appearance), which the dashboard renders as an attack chain. Each new chain step also carries its alert ID for investigation. A correlation has no single destination and never authorizes a firewall action.

The daemon evaluates automatic response after suppression and deduplication, before snapshots sent to SQLite, the live API and notifications. For threat intelligence and HIGH or CRITICAL alerts, `context.response` records the decision and reason. Status values are `skipped`, `failed`, `simulated`, `existing` and `blocked`. This is a historical decision. Check Protection for current blocks. Exact outbound C2, malware and botnet IP matches require full confidence and at least HIGH severity, with CRITICAL as the default. Older configurations listing correlation still require a direct IP match on a separate threat-intelligence event. Downloaded IP feeds expire for enforcement after 48 hours. A simulation never writes the live block ledger.

The menu bar app registers a native Investigate action. An authenticated poll advertises availability for 12 seconds. The daemon falls back to its plain banner after eight seconds without acknowledgement. The action opens `#events/<uuid>` using the existing local sign-in flow. The evidence bundle includes up to 50 directly linked records, with unavailable and additional IDs listed separately. Fetching the bundle requires the usual API authentication and does not request external analysis.


#### Stage 5: Dispatch
The manager calls each registered output outside its lock. An exception in one output increments its failure counter and the remaining outputs still receive the alert.

### 10.3 Output Backends

All backends extend `BaseOutput` and must implement `emit(alert)`. They are registered with `alert_manager.register_output(backend)`.

| Backend | File | Description |
|---|---|---|
| `ConsoleOutput` | `outputs/console.py` | Rich-formatted, color-coded terminal output. Severity color map: CRITICAL=red bold, HIGH=red, MEDIUM=yellow, LOW=cyan. Optional evidence display. |
| `JsonFileOutput` | `outputs/json_file.py` | Appends `alert.to_dict()` as a JSON line. Rotates at `max_bytes` with `backup_count` archives. |
| `SQLiteOutput` | `outputs/sqlite_out.py` | Stores alerts in the `alerts` table. Provides a `query()` method for the `pynids query` CLI command. |
| `SyslogOutput` | `outputs/syslog_out.py` | Forwards alerts to a remote syslog server over UDP or TCP. RFC-5424 compatible. |
| `XRayDashboard` | `outputs/xray_dashboard.py` | Multi-panel Rich Live terminal dashboard for stealth-class alerts. See § 10.4. |

The daemon registers two more outputs:

| Backend | File | Description |
|---|---|---|
| `IncidentTracker` | `alerts/incidents.py` | Files each security-relevant alert (kinds `threat`, `attack`, `host`, `localhost`, or anything HIGH and above) under an incident. The subject is a program (host findings), the registered domain of a DNS query, or the remote address; alerts about the same subject stay in one incident until it has been quiet for `incidents.gap_minutes`. Tables `incidents` (subject, first / last alert, worst severity, status, note) and `incident_alerts` (alert → incident) live in the alerts database. Tactics, rules, apps and indicators are computed from the member alerts on every read. Closing an incident makes the next alert about its subject open a new one. Stored alerts are filed once at first start (`backfill`). |
| `ReputationOutput` | `soc/reputation.py` | Queues the remote IP, host names, cleartext URL and program path of alerts at or above `lookups.min_severity` for `Reputation`, which asks the workbench sources that give a verdict (VirusTotal, AbuseIPDB, OTX, GreyNoise, URLhaus, ThreatFox, MalwareBazaar). Unattended, only sources with a stored API key are used; per indicator once an hour, `lookups.reputation_per_hour` indicators an hour, 80% of a source's free daily quota, and a failing source is skipped for 15 minutes. A `malicious` verdict from VirusTotal (3+ engines), AbuseIPDB (75%+) or abuse.ch raises an `INTEL-REPUTATION` threat-intel alert once a week per indicator, with the original alert's context: HIGH from one source, CRITICAL when two agree. |

API routes: `GET /api/incidents` (filters `since`, `until`, `status`, `min_severity`, `tactic`, `technique`, `rule`, `entity`), `GET` / `POST /api/incidents/<id>` (detail; set `status` or `note`), `GET /api/reputation?type=&value=` (what is already known, never a new request), `POST /api/reputation` (ask the sources now). `/api/alerts` also takes `tactic=` and `detector=`.

### 10.4 X-Ray Live Dashboard

**File:** `alerts/outputs/xray_dashboard.py`

`XRayDashboard` is the visual centrepiece of `pynids xray`. It is a regular `BaseOutput` that the `AlertManager` dispatches every alert to, but instead of printing each event as a single line it **maintains an in-memory model of every category of stealth event** and renders the model into a multi-panel layout that refreshes several times per second.

#### Architecture

```
AlertManager.add(alert)
        │
        ▼
emit(alert)  ──► classify (kind ∈ {webrtc, localhost, quic, websocket,
        │                          tracker, beacon, prefetch, other})
        │       update per-panel state under self._lock
        │
Background "xray-render" thread (daemon):
   while not stop_event:
       sleep(1 / refresh_hz)
       Live.update(self._render())
```

The render thread reads the same protected state that `emit()` writes; both sides hold `self._lock` (an `RLock`) for the brief duration of their data accesses. Rendering itself happens **outside** the lock — Rich computes the layout from the snapshot it just read, not from the live data structures.

#### Layout

```
┌─ banner — name, interface, uptime, hidden-event counters ─┐
├──────────────────────────┬─────────────────────────────────┤
│ WebRTC / IP leaks        │ Localhost / private probes      │
├──────────────────────────┼─────────────────────────────────┤
│ QUIC / HTTP-3 endpoints  │ WebSocket sessions              │
├──────────────────────────┴─────────────────────────────────┤
│ Trackers · Beacons · Prefetch                              │
├────────────────────────────────────────────────────────────┤
│ Live event stream — newest at the bottom                   │
└────────────────────────────────────────────────────────────┘
```

| Panel | Aggregation key | Surfaces |
|---|---|---|
| **WebRTC / IP leaks** | `(src_ip, dst_ip, leaked_ip)` | Newest leaks first; private/loopback IPs highlighted in bold red, public reflexive addresses in cyan |
| **Localhost / private probes** | `(src_ip, dst_ip, dst_port)` | Probes coloured by destination class; full port list shown when a `STEALTH-LOCALHOST-SCAN` lands |
| **QUIC / HTTP-3** | `(src_ip, dst_ip)` | One row per destination with version detected and packet count |
| **WebSocket sessions** | `(src_ip, host)` | Host + path + count |
| **Trackers · Beacons · Prefetch** | `(src_ip, host)` | Top-8 trackers by hit count plus running beacon and prefetch totals |
| **Live event stream** | rolling deque (200) | Last 25 events shown chronologically |

#### Constructor parameters

| Parameter | Default | Purpose |
|---|---|---|
| `iface` | `"?"` | Cosmetic banner label (set to the interface or `pcap:<file>` by the CLI). |
| `refresh_hz` | `6.0` | Render rate; 4–6 Hz feels live without flicker. |
| `max_stream` | `200` | Cap on the rolling event deque. |
| `max_per_panel` | `12` | Rows kept (and panel height seed) for the four top panels. |
| `console` | `None` | Inject a `rich.console.Console` (used in tests with `record=True`). |

#### Lifecycle

`start()` creates a `rich.live.Live` in `screen=True` mode (alternate-buffer fullscreen) and spawns the daemon render thread. `close()` sets the stop event, joins the render thread, performs a final paint, and stops the `Live` so the previous terminal contents are restored cleanly.

The CLI's `pynids xray` command always wraps both calls in a `try/finally` so the user's terminal is never left in a corrupted state.

---

## 11. CLI — `cli.py`

Built with [Click](https://click.palletsprojects.com/) and [Rich](https://github.com/Textualize/rich). Entry point: `pynids` (defined in `pyproject.toml`).

All three capture commands load the packaged rules by default. Use `--rules FILE` for a replacement or `--rules none` for no signatures. The `pcap` command fails if the specified rules are invalid.

### `pynids live`
```
pynids live --iface en0 --rules rules/enterprise_rules.yaml \
            [--bpf "not port 22"] [--config configs/enterprise.yaml] \
            [--sqlite alerts.db] [--output text|json] \
            [--min-severity LOW|MEDIUM|HIGH|CRITICAL] [--verbose]
```
Captures live traffic. Blocks until Ctrl-C. Prints session stats on exit.

### `pynids pcap`
```
pynids pcap --file capture.pcap --rules rules/enterprise_rules.yaml \
            [--sqlite alerts.db] [--output json]
```
Replays and analyses a PCAP file. Prints packet throughput and stats on completion.

### `pynids xray`
```
pynids xray --iface en0 \
            [--bpf "..."] [--pcap capture.pcap] \
            [--also-localhost / --no-localhost] [--loopback-iface lo0] \
            [--refresh 6.0] [--json-log xray.jsonl] [--sqlite alerts.db] \
            [--config configs/enterprise.yaml] [--rules rules/...]
```

Runs the full detection pipeline with the stealth pack enabled and replaces the per-line console output with the multi-panel **X-Ray live dashboard** (`XRayDashboard`).

Implementation notes:

- Forces `cfg["stealth"]["enabled"] = true` regardless of config defaults.
- Builds a fresh `AlertManager` with `dedup_window=0` so the dashboard can show every event verbatim. The `correlation_threshold` is intentionally raised out of reach (999) — multi-vector correlation is meaningless for a privacy-monitoring view.
- When `--also-localhost` is set (default) **and** the primary interface is not the loopback, a second `sniff_live` thread is started on the loopback device so the dashboard can detect browser-initiated connections to `127.0.0.1`, which never leave the host's main NIC.
- `--pcap` runs `replay_pcap()` to completion and then keeps the dashboard alive (a sleep loop) until the user hits Ctrl-C. This lets the operator read the result without the terminal screen being torn down immediately.
- `--json-log` and `--sqlite` register additional `BaseOutput` backends in parallel with the dashboard, so the same events are simultaneously persisted.
- All capture is gracefully torn down in a `try/finally` that calls `dashboard.close()` and `alert_manager.close()`.

Requires **root/administrator privileges** when sniffing live (raw socket access). PCAP replay runs without privileges.

### `pynids query`
```
pynids query --db alerts.db [--min-severity HIGH] \
             [--src-ip 10.0.0.5] [--type signature] [--limit 50] [--json]
```
Queries the SQLite alert database. Renders a Rich table or JSON lines.

### `pynids validate`
```
pynids validate rules/enterprise_rules.yaml
pynids validate configs/enterprise.yaml --type config
```
Validates a rules or config YAML file, printing a per-rule error summary.

### `pynids --version`
Prints the installed version and exits.

---

## 12. Configuration Reference

**File:** `configs/enterprise.yaml` (all keys shown with defaults)

```yaml
anomaly:
  ewma_alpha: 0.3          # EWMA smoothing factor (0–1)
  sigma_threshold: 3.5     # Std devs above mean → alert
  window_seconds: 10       # Counting window width

scan:
  horizontal_threshold: 15 # Unique dst IPs on same port
  horizontal_window: 60    # Window (seconds)
  vertical_threshold: 12   # Unique dst ports on same host
  vertical_window: 60

brute_force:
  threshold: 8             # Connection attempts before alert
  window: 30               # Sliding window (seconds)
  ports: [21, 22, 23, 25, 110, 143, 389, 636, 3389, 5900, 8080]

behavioral:
  dns_entropy_threshold: 3.5      # Shannon entropy ≥ → suspicious DNS
  dns_length_threshold: 50        # Query name chars ≥ → suspicious
  exfil_threshold_bytes: 10485760 # Flow bytes ≥ → exfil alert (10 MiB)
  beacon_min_connections: 6       # Sample size before beaconing analysis
  beacon_cv_threshold: 0.20       # CV ≤ → beaconing alert

stealth:
  enabled: true                   # Master switch for the whole stealth pack
  trackers_enabled: true          # Match against the built-in tracker domain list
  scan_threshold: 5               # Distinct localhost ports → scan alert
  scan_window: 30.0               # Sliding window for localhost-scan check (s)
  dns_prefetch_threshold: 8       # Distinct DNS lookups in burst window
  dns_prefetch_window: 5.0        # Burst window in seconds

flow:
  max_flows: 100000        # Max concurrent tracked flows
  idle_timeout: 300        # Inactivity seconds before flow expiry

intel:
  enabled: true
  bad_ips_file: intel/known_bad_ips.yaml
  malicious_domains_file: intel/malicious_domains.yaml

alert_manager:
  dedup_window: 60
  correlation_window: 120
  correlation_threshold: 3
  min_severity: LOW
  suppression: []
  # suppression:
  #   - rule_id: "SIG-LAT-001"
  #     src_cidr: "10.10.0.0/16"

outputs:
  console:
    enabled: true
    min_severity: LOW
    show_evidence: false
  json_file:
    enabled: false
    path: /var/log/pynids/alerts.json
    max_bytes: 10485760
    backup_count: 10
  sqlite:
    enabled: false
    path: /var/db/pynids/alerts.db
  syslog:
    enabled: false
    host: localhost
    port: 514
    protocol: udp
```

---

## 13. Rule Language Reference

Rules are defined in YAML under the top-level `rules:` key.

### Full Rule Schema

```yaml
rules:
  - id: "SIG-LAT-002"             # Required. Unique string identifier.
    description: "Remote Desktop connection from the internet"
    message: "RDP connection attempt from internet host {src_ip} to {dst_ip}"  # Optional template
    severity: HIGH                 # LOW | MEDIUM | HIGH | CRITICAL
    confidence: 0.9                # Float 0.0–1.0 (default 1.0)
    mitre: "T1021.001"             # MITRE ATT&CK technique ID
    tags: [lateral_movement, rdp]  # Free-form taxonomy tags
    match:                         # Required. Condition tree.
      all:
        - {field: tcp.syn, op: eq, value: true}
        - {field: dst_port, op: eq, value: 3389}
        - {field: src_scope, op: eq, value: public}
    threshold:                     # Optional. Rate gate.
      count: 5
      seconds: 30
      track_by: src_ip             # src_ip | dst_ip | pair | flow | global
    why: "Shown as the explanation in the alert drawer."
    response: "Shown as the first next step."
    references: ["https://attack.mitre.org/techniques/T1021/001/"]
    enabled: true                  # false switches the rule off
    action: alert                  # Reserved for future use (currently ignored).
```

Unknown keys are reported by `pynids validate`. See section 8.1 for operators, computed fields, byte matching and thresholds.

### Addressable Fields

| Field Name | Source | Example Value |
|---|---|---|
| `src_ip` | meta | `"192.168.1.10"` |
| `dst_ip` | meta | `"10.0.0.1"` |
| `src_port` | meta | `54321` |
| `dst_port` | meta | `22` |
| `protocol` | meta | `"tcp"` |
| `tcp_flags` | meta | `18` (SYN+ACK) |
| `ip_ttl` | meta | `64` |
| `payload_bytes` | meta | `b"GET / HTTP/1.1\r\n..."` |
| `layer7.http.method` | layer7 | `"POST"` |
| `layer7.http.uri` | layer7 | `"/admin?id=1 OR 1=1"` |
| `layer7.http.user_agent` | layer7 | `"nikto/..."` |
| `layer7.http.sqli_suspect` | layer7 | `true` |
| `layer7.http.xss_suspect` | layer7 | `true` |
| `layer7.http.scanner_ua` | layer7 | `true` |
| `layer7.dns.query_name` | layer7 | `"evil.example.com"` |
| `layer7.dns.query_type` | layer7 | `"TXT"` |
| `layer7.dns.name_entropy` | layer7 | `4.2` |
| `layer7.tls.sni` | layer7 | `"malware-c2.example"` |
| `layer7.tls.ja3` | layer7 | `"abc123..."` |
| `layer7.ssh.software` | layer7 | `"OpenSSH_7.2"` |
| `layer7.http.headers.<name>` | layer7 | `layer7.http.headers.authorization` → `"Basic dXNlcjpwYXNz"` |
| `layer7.dns.is_response`, `layer7.dns.rcode_name` | layer7 | `false`, `"NXDOMAIN"` |
| `payload_len`, `tcp.syn`, `direction`, `src_scope`, `dst_scope`, `flow.*`, `context.*` | computed | see section 8.1 |

---

## 14. Data Flow — End-to-End Packet Journey

```
1. NIC / PCAP  ──► packet_to_meta()
                       │
                       │  meta = {timestamp, src_ip, dst_ip, protocol,
                       │          src_port, dst_port, tcp_flags,
                       │          payload_bytes, ip_ttl, ip_tos, packet_len}
                       ▼
2.                 dissect(meta)
                       │
                       │  • UDP first → is_stun()? is_quic()?  (port-independent)
                       │  • else port-routed → HTTP/DNS/TLS/SSH/SMTP
                       │  • layer7 = {
                       │      app_proto: "http",
                       │      http: {uri, method, sqli_suspect: true,
                       │             websocket_upgrade?, beacon_suspect?},
                       │      stun?: {message_type, mapped_address: {…}},
                       │      quic?: {version, packet_type, dcid, scid},
                       │      …
                       │    }
                       ▼
3.             flow_tracker.update(meta)
                       │
                       │  flow = Flow(byte_count=14000, state=ESTABLISHED, …)
                       ▼
4a.            threat_intel.check_ip(src_ip)    → ThreatEntry | None
4b.            threat_intel.check_ip(dst_ip)    → ThreatEntry | None
4c.            threat_intel.check_domain(dns.query_name) → ThreatEntry | None
                       │  → [THREAT_INTEL Alert] if matched
                       ▼
5.             SignatureDetector.analyze(meta, layer7, flow)
                       │  → evaluates the compiled rules; e.g. matches SIG-EXP-005
                       │  → [SIGNATURE Alert | severity=CRITICAL]
                       ▼
6.             AnomalyDetector.analyze(meta, …)
7.             PortScanDetector.analyze(meta, …)
8.             BruteForceDetector.analyze(meta, …)
9.             DnsTunnelingDetector.analyze(meta, layer7, …)
10.            HttpAttackDetector.analyze(meta, layer7, …)
11.            DataExfiltrationDetector.analyze(meta, …, flow)
12.            BeaconingDetector.analyze(meta, …)
13.            WebRtcLeakDetector.analyze(meta, layer7.stun, …)
14.            LocalhostProbeDetector.analyze(meta, …)
15.            QuicHttp3Detector.analyze(meta, layer7.quic, …)
16.            WebSocketDetector.analyze(meta, layer7.http, …)
17.            BeaconDetector.analyze(meta, layer7.http, …)
18.            DnsPrefetchDetector.analyze(meta, layer7.dns, …)
19.            TrackerDetector.analyze(meta, layer7.{tls,http,dns}, …)
                       │
                       │  alerts = [Alert(SIGNATURE, CRITICAL, …),
                       │            Alert(BEHAVIORAL, HIGH, "STEALTH-WEBRTC-LEAK"), …]
                       ▼
20.            AlertManager.add(alert) for each alert
                   A. Severity gate → pass
                   B. Suppression check → not suppressed
                   C. Dedup check → first occurrence, not duplicate
                   D. Dispatch to ConsoleOutput / JsonFileOutput /
                      SQLiteOutput / XRayDashboard
                   E. Update correlation window → no correlation yet
                       │
                       ▼
21.            Terminal / JSON file / SQLite / Syslog / X-Ray dashboard
```

---

## 15. Test Suite

**Location:** `tests/`  
**Runner:** pytest (`pytest -v --tb=short`)

| Test File | Covers |
|---|---|
| `test_alert_manager.py` | Dedup, suppression (CIDR), correlation, severity gate |
| `test_anomaly.py` | EWMA spike detection, port-scan (h+v), brute-force |
| `test_behavioral.py` | DNS tunneling, HTTP attacks, data exfil, beaconing |
| `test_engine.py` | Full pipeline with mock packets, hot-reload |
| `test_flow.py` | Flow creation, TCP state machine, GC / max_flows eviction |
| `test_protocols.py` | HTTP/DNS/TLS/SSH/SMTP parsers with crafted payloads |
| `test_rules.py` | Rule loading from YAML |
| `test_signature.py` | Rule evaluation, operators, threshold gating, dot-notation fields |
| `test_stealth.py` | STUN encode/decode round-trip, QUIC long-header recognition, WebSocket / beacon heuristics, every stealth detector with canonical positive/negative inputs, X-Ray dashboard ingest classification, render-doesn't-raise smoke tests |

Total: **139 tests** (105 pre-existing + 34 stealth).

**Fixtures (`conftest.py`):**
- `make_meta(**kwargs)` — factory for a minimal packet meta dict
- `make_engine()` — full `DetectionEngine` instance with enterprise config
- Various TCP/HTTP/DNS packet fixtures

**Coverage:** run with `pytest --cov=pynids --cov-report=term-missing`

---

## 16. Design Decisions & Trade-offs

| Decision | Rationale |
|---|---|
| **Single-threaded engine** | Simplifies all detector state management. No locking needed inside detectors. The capture queue decouples I/O from processing. |
| **Plain Python dicts for meta/layer7** | Zero-copy, easily serialised, testable without Scapy. Enables pure-Python unit tests. |
| **Pure-Python protocol parsers** | No dependency on Scapy's (expensive) deep-dissection in the hot path. Scapy is only used at the capture boundary. |
| **EWMA for anomaly detection** | Lightweight (O(1) per packet per source). Adapts to legitimate traffic growth without manual baseline tuning. |
| **CV-based beaconing** | Works regardless of the actual beacon interval (fast or slow). Low memory per tracked tuple. |
| **Canonical flow keys (sorted endpoints)** | Bidirectional tracking with no extra overhead — replies naturally update the same flow entry. |
| **Lazy GC on flow table** | Avoids a background thread. GC runs at most every 30 s, amortising its cost across many packets. |
| **YAML rule language** | Human-writable, diffable, auditable by non-developers. Hot-reloadable without code changes. |
| **Bounded capture queue** | Prevents unbounded memory growth under traffic bursts at the cost of dropping packets. |
| **Alert dedup keyed on (rule|type, src, dst, port)** | Suppresses alert storms from sustained attacks without losing the first occurrence. |
| **Correlation as a meta-alert** | Lets SIEM consumers treat multi-vector attacks as a single high-priority event. |
| **Port-independent STUN / QUIC probes** | WebRTC and HTTP/3 routinely use random high UDP ports; classifying by magic-cookie / long-header bits rather than port is the only way to catch them reliably. |
| **Stealth detectors emit `BEHAVIORAL` alerts with `STEALTH-…` rule IDs** | Reuses the entire alert-management, persistence, and querying ecosystem instead of inventing a parallel pipeline. The X-Ray dashboard is just another `BaseOutput`. |
| **X-Ray dashboard runs on a daemon render thread** | Decouples render rate from packet rate. The engine's hot path remains dedup-free and deterministic; the dashboard re-renders at a fixed Hz no matter how busy the wire is. |
| **Dual sniffer (main NIC + loopback) in `pynids xray`** | Loopback packets never traverse the primary interface, so a second `sniff_live` thread on `lo`/`lo0` is required to detect browser-side localhost probes. |
| **Hash-indexed threat intel** | Live feeds bring thousands of indicators. IPs are indexed per (version, prefix length) and domains by exact name and label suffix, so a lookup costs ~4 µs whatever the feed size. |
| **Passive hostname learning instead of reverse DNS** | DNS answers, SNI, and Host headers name the service the machine *meant* to reach; PTR records return opaque CDN node names and cost a network round trip. |
| **Process attribution by (transport, local port)** | Ports are unique per transport on a host, including `0.0.0.0` UDP binds used by QUIC; the socket table is snapshotted off-thread so packet lookup is a dict access. |

---

## 17. Version 2: Always-On Service, Enrichment & Response

Version 2 turns PyNIDS from a foreground CLI into a background service with native macOS
front ends. Everything below runs only on live traffic from the local machine.

### 17.1 New modules

| Module | Responsibility |
|---|---|
| `protocols/quic_crypto.py` | RFC 9001/9369 Initial key derivation, header-protection removal, AES-GCM decryption, CRYPTO-frame parsing, multi-packet ClientHello reassembly |
| `protocols/dissector.py` (`_TlsRecordAssembler`) | Buffers a TLS ClientHello record split across TCP segments (post-quantum key shares exceed one MSS) |
| `enrich/process.py` | `ProcessResolver`: background psutil socket snapshots → `(proto, local_port) → {pid, process, app, exe, user}`; mappings survive 5 min after socket close |
| `enrich/hostnames.py` | `HostnameCache`: bounded LRU IP → hostname from DNS answers, TLS/QUIC SNI, HTTP Host |
| `enrich/geo.py` | `GeoResolver` over DB-IP City/ASN Lite `.mmdb`; `download_databases()` |
| `enrich/__init__.py` | `Enricher.packet_context()` → `{direction, remote_ip, app, process, pid, remote_host, country, city, lat, lon, asn, org}` |
| `intel/feeds.py` | Feed registry, parsers, atomic JSON cache, `load_into()`, `load_trackers()`, `load_doh()` |
| `detection/stealth.py` (`DohDetector`) | Encrypted-DNS sessions by SNI, port 853, or HTTPS to known resolver IPs |
| `alerts/classify.py` | Maps alerts to UI "kinds" (threat, attack, webrtc, localhost, doh, tracker, beacon, websocket, quic, prefetch) |
| `response/pf.py` | `PfBlocker` (pf anchor `com.apple/250.PyNIDS`, table `<pynids_block>`, JSON ledger, expiry, guard rails) and `AutoBlockPolicy` output |
| `response/notify.py` | `NotificationOutput`: coalesced macOS banners posted into the console user's session via `launchctl asuser` |
| `ai/explain.py` | Claude Opus 5 alert explanations (official `anthropic` SDK, server-side refusal fallback, untrusted-data framing) |
| `service/live.py` | `LiveState`: packet observer + alert output; per-app and per-endpoint accounting, rate history, 60-minute timeline, SSE fan-out |
| `service/api.py` | Stdlib `ThreadingHTTPServer` API + dashboard; Host allowlist, token, Origin check |
| `service/daemon.py` | Assembles engine, enrichment, outputs, API, capture threads, feed refresh, interface watchdog |
| `service/launchd.py` | LaunchDaemon plist install / uninstall / restart |
| `service/recorder.py` | Rolling PCAP ring for the key-log decryption workflow |
| `web/dashboard.html` | Single-file dashboard (vanilla JS + SVG charts, d3-geo map) |
| `cli_service.py` | `daemon`, `status`, `open`, `intel`, `geoip`, `block`, `ai`, `keylog`, `decrypt`, `app` |
| `macos/src/` | SwiftUI menu bar app + WidgetKit extension, built by `macos/build.sh` with `swiftc` |

### 17.2 Packet journey (v2)

```
sniff_live(en0) ─┐
sniff_live(lo0) ─┴─► DetectionEngine.process_packet(meta)
                      1  dissect()            ← TLS reassembly, QUIC decryption, DNS answers
                      1b Enricher.packet_context() → context
                      2  FlowTracker.update()
                      3  threat intel         ← IP, DNS name, TLS/QUIC SNI
                      4  detectors            ← 16 including DohDetector
                         alert.context = context
                         LiveState.observe_packet(meta, layer7, context)
                      5  AlertManager.add() → LiveState · SQLiteOutput · NotificationOutput · AutoBlockPolicy
```

### 17.3 Local API

| Route | Auth | Purpose |
|---|---|---|
| `GET /` | — | Dashboard (token injected) |
| `GET /api/health` | — | Liveness |
| `GET /api/widget` | — | Counts + latest alert headline for the sandboxed widget |
| `GET /api/summary` | token | Counts by kind/severity, rates, top apps, status, threat level |
| `GET /api/alerts?limit&min_severity&kind&q&app&since&until` | token | History from SQLite (FTS5 search) |
| `GET /api/alerts?…&rule=<id>&mitre=<technique>` | token | The same, filtered to one rule id or ATT&CK technique (exact match) |
| `GET /api/alerts/export?format=jsonl\|csv&…` | token | Download the alerts matching the same filters (up to 1000). CSV cells that could be read as formulas are neutralised |
| `GET /api/alerts/{id}` | token | One alert |
| `GET /api/flows?limit&sort&q&state` | token | The live connection table: `{counts, flows, total}`. `sort` is `recent`, `bytes`, `duration` or `packets`; `state` filters by outcome or state |
| `GET /api/rules` | token | Loaded signature rules with status, hit counts and compile problems; rule files; detector names |
| `GET /api/detections` | token | Session totals: alerts by ATT&CK tactic and technique, by rule / detector, and by offending address |
| `GET /api/apps`, `/api/remotes`, `/api/timeline` | token | Live traffic views |
| `GET /api/stream` | token (query) | Server-Sent Events: `alert`, `tick`, `block`, `unblock`, `intel`, `rules` |
| `GET/POST /api/blocks`, `DELETE /api/blocks/{ip}` | token + Origin | pf blocks |
| `POST /api/explain/{id}` | token + Origin | Claude explanation (cached in `explanations` table) |
| `GET /api/intel`, `POST /api/intel/update` | token (+ Origin) | Feed status / refresh and hot-reload |
| `POST /api/notifications` | token + Origin | Pause / resume banners |
| `POST /api/notifications/poll` | native token header + Origin check | Menu bar delivery and acknowledgement by alert ID |
| `GET /api/alerts/<id>?bundle=1` | authenticated | Export the recorded alert, linked records and current blocks |

### 17.4 Files on disk

| Path | Contents |
|---|---|
| `/Library/LaunchDaemons/com.pynids.daemon.plist` | launchd job |
| `/Library/Application Support/PyNIDS/config.yaml` | Daemon config |
| `…/events.db` | Alerts (+ `explanations` table), WAL mode |
| `…/intel/*.json` | Cached feeds |
| `…/geoip/*.mmdb` | DB-IP databases |
| `…/api-token` | API token (0644) |
| `…/anthropic-key` | Claude API key (0600) |
| `…/blocklist.json` | Block ledger |
| `…/rules.yaml` | Optional overrides and additions to the built-in signature rules (merged by `id`, hot-reloaded) |
| `…/captures/*.pcap` | Rolling capture window (only with `--record`) |
| `/Library/Logs/PyNIDS/daemon.log` | Daemon log |

### 17.5 Known limits

* The very first packet of a brand-new connection can be unattributed if the socket opened
  and closed between two socket-table snapshots (1.5 s apart).
* SNI cannot be read when Encrypted Client Hello is used; the alert then carries the outer
  public name and `ech: true`.
* The desktop widget refreshes on WidgetKit's schedule (the menu bar app nudges it when
  events arrive); the menu bar and dashboard are the live views.
* The menu bar app is ad-hoc signed. It runs on the Mac that built it; distributing it
  needs a Developer ID signature and notarization.

---

## 18. Host Inspection: Programs, Persistence, IP Dossiers, LAN, Claude Investigation

Packets say *what* happened; `pynids/host/` says *who* did it and whether to trust them.

### 18.1 Modules

| Module | Role |
|---|---|
| `host/codesign.py` | `SignatureChecker` runs `codesign -dv` + `codesign --verify` (not `--strict`, which rejects harmless layouts in signed apps such as Teams) on a background thread, cached per (path, size, mtime). `lookup()` never blocks. `path_risk()` judges the location; `assess()` combines both into flags and a 0–3 risk. Dev-tool locations (Homebrew, `.venv`, `.nvm`, `node_modules` …) don't count as untrusted, because ad-hoc linker signatures are normal there |
| `host/connections.py` | psutil socket table + `nettop` user-space flows (with remote endpoints). UDP sockets on ephemeral ports (≥ 49152) with no peer are client sockets, not listeners |
| `host/persistence.py` | Reads every LaunchAgent / LaunchDaemon plist; `PersistenceIndex.for_program()` maps an executable (or anything in its `.app` bundle) to the jobs that start it |
| `host/dossier.py` | `IpLookup`: PTR, RDAP (`rdap.org`) and Shodan InternetDB, concurrently, cached 24 h in `ip_lookups` (events DB). Never sent for non-global addresses. `LookupPrefetch` (alert output) queues automatic lookups per `lookups.mode`, capped at 40/hour |
| `host/lan.py` | `LanInventory` from `arp -an` + hostname cache, persisted in `lan_devices`; `LAN-NEW-DEVICE` after the learning window. `run_nmap()` (`-sV --top-ports 200`) only for private / link-local / own addresses |
| `host/inspector.py` | `HostInspector` joins everything for the API, CLI and Claude tools. The connection table is single-flight cached (3 s); programs are grouped by outermost `.app` bundle |

### 18.2 Detectors (`detection/hostrisk.py`)

* **`ProcessRiskDetector`**: once per executable, on its first outbound packet to a public IP after its signature is known. The enricher adds `exe` and `signature` to every packet context.
* **`BaselineDetector`** with `BaselineStore` (`baseline` table): silent for `baseline_learning_hours`; afterwards `HOST-NEW-PROGRAM` for unseen executables and `BASELINE-NEW-COUNTRY` for non-browser apps known longer than the learning window.
* **`C2Correlator`** emits `HOST-C2-LIKELY` through `AlertManager.add` at most once per client, program and server per six hours. It requires two distinct kinds of evidence from periodic traffic, program risk and server reputation. Cached InternetDB tags and direct threat intelligence count as one reputation signal. A newly observed program and an unconfirmed DNS name supply context only. A DNS question, JA3 fingerprint or unanswered inbound probe cannot implicate the peer. The alert links to its supporting events by ID.

### 18.3 Allowlist (`alerts/allowlist.py`)

"Mark as expected" rules (`kind`, `rule_id`, `app`, `host` with subdomain match, `ip`) in
`allowlist.json`, applied through the new `AlertManager.add_filter()` hook before dedup and
outputs. A rule with only `kind: threat` or `kind: attack` is refused as too broad.

### 18.4 Claude

* `ai/explain.py` uses `claude-opus-5-5` with `output_config.effort: high` (Opus 5.5 defaults to `medium`) and server-side `fallbacks: "default"`. The daemon passes `host_context` (program signature + launch items, IP dossier) with the alert.
* `ai/investigate.py` is a manual tool-use loop (max 14 turns) over eight strict, read-only tools backed by `HostInspector`. The full `response.content` is appended each turn (append-only history); tool failures go back as `is_error` results; tool output is capped at 24 kB and framed as untrusted data in the system prompt. Only one investigation runs at a time (`409` otherwise).

### 18.5 API additions

`GET /api/attention`, `/api/connections`, `/api/program?exe=`, `/api/dossier/<ip>[?external=1&refresh=1]`,
`/api/launch-items`, `/api/devices`, `POST /api/devices/scan`, `GET|POST /api/allowlist`,
`DELETE /api/allowlist/<id>`, `POST /api/investigate`, `GET /api/apps/<name>`, `GET /api/baseline`,
and unauthenticated `GET /static/<file>` for the vendored map libraries (flat allowlist of
`.js` / `.json` names). The server's listen backlog is raised to 128, because the dashboard
opens more parallel requests than socketserver's default of 5.

---

## 19. Visibility: Streams, the Local Network, Intel Fingerprints, Attachments

### 19.1 Stream continuity

| Piece | Where | What it does |
|---|---|---|
| `tcp_seq` | `sniffer.py` | TCP sequence number in every packet's meta |
| `_HttpRequestAssembler` | `protocols/dissector.py` | Buffers an HTTP request until its headers (and up to 4 KiB of body) have arrived; the packet that completes it carries the parsed request, earlier ones `{"partial": true}` |
| `StreamWindow` | `flow/stream.py` | Per TCP direction: follows sequence numbers, flags `tcp_retransmit`, and hands the engine the last `flow.stream_window_bytes` of plaintext before each in-order segment (`meta["stream_prefix"]`) |
| Window matching | `detection/signature.py` | A rule with `contains` / `regex` on `payload_bytes` that misses the packet alone is retried on *previous bytes + packet*; it fires only if the match needs the new packet. Evidence carries `reassembled: true` |

Before dissection, `flow/reassembly.py` groups fragments by interface, VLAN stack, endpoints, IP version, identifier and protocol. It rejects ambiguous overlaps, duplicate fragments contribute no new bytes and the completed datagram is decoded once. The raw recorder retains original frames. The bounds are 1,024 datagrams, 128 parts per datagram, 8 MiB of waiting fragment payload and 30 seconds in packet time.

TCP reconstruction tracks 8,192 directions with a 16 MiB shared waiting payload budget, 128 queued ranges per direction and a 1 MiB lookahead. Consecutive bytes beyond a hole extend the last queued range. The `tcp_limits` counters distinguish range count, memory pressure and lookahead distance. An abandoned gap and an exceeded limit can refer to the same event. Reassembly handles sequence wrap, buffered overlaps, FIN with data and retransmissions. Ordered bytes are delivered incrementally to dissection. The signature window independently limits cross-segment pattern history. An observed SYN anchors sequence tracking. Without one, the first data segment is the starting point. Conflicting queued bytes or exceeded bounds discard the affected state and increment diagnostics. Retransmitted bytes are excluded from flow byte totals.

`status.reassembly` reports completed datagrams, TCP gaps filled, retransmits and waiting bytes. The authenticated summary also carries `feed_health` with unavailable sources, stale caches and failed attempts. Per-feed details are available at `/api/intel`. The daemon uses twice the configured refresh interval for freshness, with a 12-hour fallback when automatic refresh is disabled. Local CLI cache inspection uses 12 hours.

The [validation report](benchmarks/README.md) covers live capture, load, labeled IoT-23 traffic, crash and disk-full tests, generated cases and Wireshark samples.

### 19.2 Beaconing

Repeated connections are grouped by capture interface, VLAN stack, client, program when known, transport, destination service and verified DNS name or address. Gaps beyond 3× the median interval can be set aside. The maximum gap is `behavioral.beacon_max_interval`.

`HeartbeatDetector` also follows up to 8,192 persistent TCP connections. The default `behavioral.heartbeat_min_pairs` is 8, clamped to 6–32 when enabled. Zero disables it. It looks for paired exchanges of 2–256 bytes within three seconds, at least 15 seconds apart over at least three minutes. Every gap must be within 12% of the median period, which cannot exceed 300 seconds. Per-direction sizes may vary by two bytes or 20% of the median, whichever is larger. Any change of owner or stream starts fresh. Missing opening packets reduce priority to LOW. Loss, irregular polling, coalesced segments, long idle periods and missing process attribution can interrupt a series.

The authenticated `GET /api/detections` response includes `callbacks`. Each row links to the highest-priority alert for a program, client, server, port and protocol and counts payload bytes observed after the first alert. Retransmitted and empty packets add nothing. Rows are session-local and capped at the 256 most recently alerted combinations. The dashboard and `pynids callbacks --json` read the same data.

### 19.3 Local network — `detection/lan.py`

The sniffer decodes ARP frames (`protocol: "arp"`, addresses under `meta["arp"]`), Ethernet addresses (`src_mac` / `dst_mac`), ICMP type and code, and IPv6 router advertisements; the dissector decodes DHCP (`layer7.dhcp`).

| Rule | Fires when | Severity |
|---|---|---|
| `LAN-ARP-GATEWAY` | The default gateway's IP answers from a different MAC | HIGH |
| `LAN-ARP-CONFLICT` | An address changes MAC twice within 5 minutes | MEDIUM |
| `LAN-ARP-MULTI` | One MAC answers for `arp_claim_threshold` addresses in a minute | HIGH |
| `LAN-ARP-SWEEP` | One MAC asks for `arp_sweep_threshold` addresses in a minute | LOW |
| `detector:ping_sweep` | One source pings 20 hosts in a minute | MEDIUM |
| `LAN-DHCP-ROGUE` | Two DHCP servers answer within `rogue_window` seconds | HIGH |
| `LAN-RA-ROUTER` | Two IPv6 routers advertise within `rogue_window` seconds | MEDIUM |

The gateway comes from the routing table (`route -n get default` / `ip route`) and from DHCP answers seen on the wire. A DHCP ACK resets what was learned, so joining another network that reuses the same addresses is not reported.

### 19.4 Threat intelligence

`ThreatIntel` also indexes listed pages (`add_url` / `check_url`), JA3 client fingerprints and certificate SHA-1s (`add_fingerprint`, `check_ja3`, `check_cert`). The engine additionally checks the JA3 of every ClientHello, the SHA-1 of every server certificate it can read, CNAME targets in DNS answers, and `Host` + path of plaintext HTTP requests. A listed address whose connection attempt was never answered raises `INTEL-INBOUND-PROBE` at LOW instead of the listed severity. Feed list: see `intel/feeds.py`.

### 19.5 Indicators and attachments

`soc/ioc.py` adds the types `cidr`, `wallet` (Bitcoin, Ethereum), `filepath` and `regkey`, and reads `ip:port` as an address whose `original` keeps the port. `soc/mail/filetype.py` inflates PDF streams, lists and triages members of ZIP / gzip / tar archives to `MAX_DEPTH` levels, and returns the URLs, email addresses and public IPs found in a file's content (`urls`, `iocs`); `soc/mail/analyze.py` reports them as links "inside attachment" and as indicators, together with the SHA-256 of every nested file.

