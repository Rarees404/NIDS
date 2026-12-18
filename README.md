<div align="center">

# 🛡️ PyNIDS

### Network intrusion detection, privacy X-Ray, and a SOC analyst toolkit for your Mac

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](#-license)
[![Version](https://img.shields.io/badge/version-2.0.0-orange.svg)]()
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)]()
[![Tests](https://img.shields.io/badge/tests-pytest-brightgreen.svg)]()

PyNIDS watches your Mac's real network traffic and tells you, in plain language, what is
going on. It catches attacks and connections to known-malicious servers. It also shows
what browsers and apps do quietly behind your back: trackers, WebRTC IP leaks, webpages
port-scanning your machine, DNS hidden inside HTTPS, and more. For every connection you see
**which app** made it and **where in the world** it went.

Every alert comes with a **plain-English explanation**: what happened, whether it is
usually harmless, and what to do. It runs as an always-on background service, with a
**web dashboard**, a **menu bar app** (stop, resume, or quit from there), a **desktop
widget**, **native notifications**, one-click **blocking**, and optional
**"Explain with Claude"** for a deeper look at any alert.

For analysts, it adds an **investigation workbench** and a **forensic email analyser**.
Look up any IP, domain, URL or hash across a dozen threat-intel sources and pivot through
the results. Take a phishing email apart safely, where every finding points to the exact
raw lines it is based on. A **Thunderbird add-on** sends messages in one click.

</div>

---

## Contents

0. [Quick start](#-quick-start)
1. [What you get](#-what-you-get)
2. [Requirements](#-requirements)
3. [Installation (step by step)](#-installation-step-by-step)
4. [Everyday use](#-everyday-use)
5. [Updating & restarting](#-updating--restarting)
6. [Understanding the alerts](#-understanding-the-alerts)
7. [How it works](#-how-it-works)
8. [Blocking, Claude & decryption](#-blocking-claude--decryption)
9. [SOC analyst tools: Investigate & Email](#-soc-analyst-tools-investigate--email)
10. [Configuration](#-configuration)
11. [Command reference](#-command-reference)
12. [Privacy & security](#-privacy--security)
13. [Troubleshooting](#-troubleshooting)
14. [Uninstall](#-uninstall)
15. [For developers](#-for-developers)

---

## ⚡ Quick start

Already have Python 3.9+ and git? These five commands get you a running PyNIDS:

```bash
git clone https://github.com/Rarees404/NIDS.git ~/NIDS && cd ~/NIDS
python3 -m venv .venv && source .venv/bin/activate
pip install --upgrade pip && pip install -e ".[all]"
sudo .venv/bin/pynids daemon install      # background service (asks for your password)
pynids open                               # dashboard at http://127.0.0.1:8787
```

Then open the **Investigate** or **Email** tab in the dashboard's top bar. The full
walkthrough, with what each step does and how to check it worked, is in
[Installation](#-installation-step-by-step).

---

## ✨ What you get

### Detection

| | |
|---|---|
| **Attacks & anomalies** | Port scans and host sweeps, brute force (SSH, RDP, VNC, mail …), SQL injection / XSS / path traversal, DNS tunnelling, C2 beaconing, large uploads, unsolicited traffic floods, DGA-style bursts of failed DNS lookups, and 77 tuned, MITRE-tagged signature rules (exploits, reverse shells, cleartext credentials, exposed services, C2 and tunnelling, crypto-mining, amplification, suspicious TLS certificates). Slow scans are caught through the connections that were refused or never answered, and payload signatures can span consecutive TCP segments |
| **Local network attacks** | ARP spoofing (your router's address answering from a different device, two devices fighting over one address, one device answering for many), ARP and ping sweeps, a second DHCP server, and a second IPv6 router: the ways someone on the same Wi-Fi gets between you and the internet |
| **Live threat intelligence** | Every IP, DNS name, DNS alias (CNAME), TLS/QUIC hostname, TLS client fingerprint (JA3), server certificate and plaintext web address is checked against about 50,000 indicators: abuse.ch Feodo and SSLBL, C2IntelFeeds, Spamhaus DROP, Emerging Threats, blocklist.de, OpenPhish, and every Tor relay and exit, refreshed every 6 hours. A listed address that only knocks and gets no answer is a LOW note, not an alarm |
| **Correlation** | Several different attack signatures from one source become a single CRITICAL "multi-vector attack" alert that lists the contributing detections in order and the ATT&CK tactics they span. Low-severity notes, hygiene findings and baseline events don't count |
| **Incidents** | Alerts about the same address, domain or program are kept together as one incident: a timeline, the ATT&CK tactics it spans, every indicator involved, and a status (open, acknowledged, closed) with your notes. One port scan is one row, not forty |
| **Automatic reputation** | The IPs, domains, URLs and program hashes behind notable alerts are checked with VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise and abuse.ch as soon as you add a free API key for them. A confirmed-malicious answer raises its own HIGH or CRITICAL alert. Only the SHA-256 of a program is sent, never the file |
| **Connection tracking** | Every flow is followed both ways: who really opened it (even when capture starts mid-conversation), how it ended (open, no answer, refused, reset, closed), bytes and packets in each direction, and the TCP flag history. These facts are attached to every alert |
| **Untrusted programs** | Every program that reaches the internet has its code signature checked (Apple, App Store, Developer ID, ad-hoc, unsigned, or tampered) and its location judged (`/tmp`, hidden folders, `/Users/Shared`, Downloads …). Homebrew, pip, npm and other dev-tool locations are recognised, so ordinary developer tools stay quiet |
| **Likely command-and-control** | Review regular connections and small, repeated exchanges inside one TCP session. A CRITICAL alert requires two kinds of evidence from timing, program risk and server reputation for the same client and server, scoped to the program when known. |
| **Baseline** | Learns this Mac for a day, then flags change: a program using the network for the first time, or an app suddenly talking to a new country (browsers excluded) |
| **Persistence** | Every LaunchAgent / LaunchDaemon is listed with the program it starts and that program's signature; untrusted programs are linked to the launch item that keeps restarting them |
| **Your network** | Devices on your LAN (from the neighbour table, named via mDNS), with an alert when a new one joins and optional `nmap` identification |

### Privacy X-Ray: what DevTools doesn't show you

| | |
|---|---|
| **WebRTC IP leaks** | STUN responses that reveal your private or public IP, even behind a VPN |
| **Localhost probing** | Webpages port-scanning `127.0.0.1` or your LAN to fingerprint installed software |
| **Trackers** | 4,000+ ad, analytics, fingerprinting, and crypto-mining domains (Disconnect list) |
| **Encrypted DNS** | DNS-over-HTTPS / TLS / QUIC sessions that bypass your system resolver |
| **QUIC / HTTP-3, WebSockets, beacons, prefetch storms** | Background connections that never show up in the browser's Network tab |

### Fast, accurate capture

* **Raw-frame decoder.** Packets are read straight from the kernel's BPF socket and decoded with a small built-in parser (Ethernet, VLAN, loopback/`utun`, IPv4/IPv6, TCP/UDP/ICMP). About 23 µs per packet end to end, roughly 44,000 packets/s per core, 8× faster than before.
* **Every DNS packet is seen.** Scapy used to swallow DNS and mDNS into its own layers, so DNS-based detection, tracker matching, and hostname learning missed live traffic. They now see all of it.

### Visibility inside encrypted traffic

* **QUIC decryption.** PyNIDS decrypts the first packet of every HTTP/3 connection (RFC 9001) to read which site it is for. Your data stays encrypted; only the handshake is read.
* **TLS reassembly, on any port.** Modern post-quantum handshakes are split across several packets. PyNIDS stitches them back together to read the hostname, ALPN, the TLS version really offered, and whether Encrypted Client Hello is in use. The handshake is recognised by its bytes, so TLS on 8080, 4443 or 9001 is read just like 443.
* **Server certificates.** Up to TLS 1.2 the server's reply is read too: negotiated version and cipher, JA3S, and the certificate's subject, issuer, names, validity and fingerprints. PyNIDS checks it against the name the client asked for and flags self-signed, expired, mismatching and known attack-tool certificates. (TLS 1.3 encrypts the certificate, so there only the version and JA3S are visible.)
* **Hostnames everywhere.** IPs are turned back into names using the DNS answers and handshakes your Mac already sees, not reverse DNS.

### Context on every event

* **Which app.** Every connection is tagged with the app that made it. Helper processes are folded into their app ("Google Chrome Helper" → "Google Chrome", WebKit → "Safari / WebKit"). Safari and WhatsApp use Apple's user-space network stack, which normal socket tools can't see, so PyNIDS also reads macOS's `nettop`.
* **Where.** Country, city, and network owner (ASN) from the free offline DB-IP database.

### Ways to see it

| | |
|---|---|
| **Web dashboard** | `http://127.0.0.1:8787`: a "needs your attention" summary, every live connection and the program behind it, what's exposed, a grouped event stream with JSON / CSV export, detections mapped to MITRE ATT&CK, the live flow table, per-app traffic, a world map, LAN devices, launch items, blocking, and Ask Claude. Dark console theme by default (the sun button switches to light), keyboard shortcuts throughout. Works offline: nothing is loaded from a CDN |
| **Menu bar app** | Shield icon that changes colour with the threat level; popover with stats, a throughput graph, recent alerts, and busiest apps |
| **Desktop widget** | Small / medium / large. Headlines what needs attention *in the last hour*, or "All clear" |
| **Notifications** | macOS banners for HIGH and CRITICAL alerts; bursts are grouped into one banner |
| **Terminal** | `pynids status`, and the live full-screen `pynids xray` dashboard |

### Plain-English alerts

Every alert carries a short guide, written from that alert's own evidence (which app, which host, how often):

* **Summary.** *"Microsoft Outlook contacts outlook.office365.com every 16 minutes, very regularly."*
* **Verdict.** `Usually harmless` · `Privacy` · `Worth checking` · `Act now`
* **What it means** and **what to do next**, with concrete commands where useful.

It's generated locally and instantly, with no network calls. The dashboard, menu bar, widget, and notifications all show it.

### SOC analyst toolkit

| | |
|---|---|
| **Investigate** | One search box for IPs, domains, URLs, file hashes, email addresses, ASNs and CVEs (defanged input welcome). Up to 13 sources answer in parallel: VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, urlscan.io, URLhaus, ThreatFox, MalwareBazaar, Shodan InternetDB, RDAP/WHOIS, DNS, Certificate Transparency, and what *this Mac* saw. Each source shows a verdict, a summary, pivots, and its untouched raw response |
| **Bulk extraction** | Paste a whole alert, ticket or threat report. Every indicator is extracted, de-duplicated, and ready to copy defanged, export as CSV, or investigate: addresses (with their port), network ranges, domains, URLs, emails, hashes, CVEs, crypto wallets, file paths and registry keys |
| **Pivoting** | Click any value in any result (resolved IP, name server, payload hash, certificate name) to investigate it. Your pivot trail stays visible |
| **Email forensics** | Drop an `.eml`, paste raw source, or send from Thunderbird. The original is stored unchanged and identified by its SHA-256. A lossless MIME parser decodes every part and records the raw lines behind each header, part and finding |
| **Phishing checks** | SPF/DKIM/DMARC and alignment, a display name hiding another address, Reply-To mismatches, look-alike and punycode domains, link text that lies about the target (SafeLinks/Proofpoint unwrapped), hidden HTML, forms, tracking pixels, invisible characters |
| **Attachment triage** | Real file type vs. extension, double extensions, right-to-left-override names, macros, encrypted archives (with contents), PDF active content, RTF exploits, HTML smuggling, shortcuts that launch a command, plus hashes, hex and strings. PyNIDS looks inside: compressed PDF streams, archives within archives (ZIP, gzip, tar), and the links and addresses buried in a document or binary. Nothing is ever executed |
| **Raw viewer** | The exact message source with colour-coded header groups, MIME boundaries, hidden zones, folded base64, clickable indicators, and invisible characters made visible |
| **Integrations** | Thunderbird add-on ("Analyze in PyNIDS"), VS Code `.eml` highlighting, and `pynids investigate` / `pynids mail analyze` in the terminal |

### Response

* **Blocking** through macOS's built-in `pf` firewall, from the dashboard, menu bar, or CLI. Optionally automatic for confirmed threats, with guard rails and expiry.
* **Explain with Claude.** One click sends a single alert to Claude, together with what PyNIDS knows about the program and server, for a deeper, case-specific analysis.
* **Ask Claude.** Ask a question ("is anything on my Mac suspicious right now?") and Claude investigates with read-only tools: connections, programs, signatures, launch items, alerts, IP lookups.
* **Mark as expected.** Silence an app + host, a kind of alert for one app, or a rule, straight from the alert. Undo any time under Protection.
* **IP dossier.** Click any IP for everything PyNIDS saw plus reverse DNS, RDAP (owner, abuse contact) and Shodan InternetDB (open ports, tags, CVEs).
* **HTTPS decryption workflow.** Launch a browser that logs its TLS keys, record traffic, and list the decrypted requests.

---

## 📋 Requirements

* **macOS 14 (Sonoma) or newer.** Linux works for the CLI tools; the background service, menu bar app, and widget are macOS-only.
* **Python 3.9+.** The one that comes with macOS is fine.
* **Admin password.** Capturing packets and managing the firewall need `sudo`.
* **Xcode Command Line Tools** for the menu bar app and widget: `xcode-select --install`. Full Xcode is *not* needed.
* Optional: an **Anthropic API key** for "Explain with Claude", and **Wireshark** (`brew install --cask wireshark`) for the decryption workflow.

---

## 🚀 Installation (step by step)

Open **Terminal** (Applications → Utilities → Terminal) and follow the steps in order.
Lines starting with `#` are comments; you don't type them.

### 0. Check the prerequisites

```bash
python3 --version        # needs 3.9 or newer
git --version            # if macOS offers to install the developer tools, accept
xcode-select -p          # prints a path if the Command Line Tools are installed
```

If `xcode-select -p` prints an error, run `xcode-select --install` and wait for the
installer to finish. It provides `git`, and the compiler for the menu bar app.

### 1. Get the code and install it

```bash
git clone https://github.com/Rarees404/NIDS.git ~/NIDS   # download the project
cd ~/NIDS                                                # go into it

python3 -m venv .venv          # create a private Python environment in ~/NIDS/.venv
source .venv/bin/activate      # use it in this Terminal window (your prompt shows "(.venv)")
pip install --upgrade pip      # macOS ships an old pip that can't install this project
pip install -e ".[all]"        # PyNIDS + GeoIP + Claude support
```

Check it worked: `pynids --help` lists the commands.

> **Every new Terminal window** needs `cd ~/NIDS && source .venv/bin/activate` before
> plain `pynids …` commands work. With `sudo`, always use the full path
> `sudo .venv/bin/pynids …` instead.

### 2. Start the background service

```bash
sudo .venv/bin/pynids daemon install
```

This starts PyNIDS now and at every boot. It watches your active connection (Wi-Fi,
Ethernet, or VPN, and it follows you when you switch) plus `lo0` for localhost probing.
Threat-intel feeds download automatically on first start.

> Use the full path `.venv/bin/pynids` with `sudo`, because `sudo` doesn't see your
> virtual environment. Commands without `sudo` can just use `pynids` while the venv is active.

### 3. Turn on the world map (recommended)

```bash
sudo .venv/bin/pynids geoip download       # free DB-IP Lite databases, about 70 MB
sudo .venv/bin/pynids daemon restart
```

### 4. Open the dashboard

```bash
pynids open            # opens http://127.0.0.1:8787
pynids status          # one-screen summary in the terminal
```

### 5. Install the menu bar app and widget

```bash
pynids app
```

This builds the native app with the Command Line Tools, installs it to `~/Applications`,
and launches it. A shield appears in your menu bar.

**To add the widget:** right-click an empty spot on the desktop → **Edit Widgets…** → search
**PyNIDS** → pick small, medium, or large → drag it onto the desktop → **Done**.

To start the menu bar app at login: click the shield → ⚙︎ → **Launch at login**.

### 6. Enable "Explain with Claude" (optional)

1. Create an API key at [console.anthropic.com](https://console.anthropic.com) → **Settings → API Keys**, and add credit under **Billing**.
2. Save it for the daemon:

   ```bash
   sudo .venv/bin/pynids ai set-key
   ```

   Paste the key and press Enter. Nothing appears while you paste; that is intentional.

The key is stored at `/Library/Application Support/PyNIDS/anthropic-key` (mode 0600),
outside the project folder, so it is never committed to git.

### 7. Check everything is working

```bash
pynids status                               # State should read "running on en0 + lo0"
curl -s http://127.0.0.1:8787/api/health    # {"ok": true, "version": "…"}
pynids daemon logs -n 30                    # the last lines of the service log
```

The health endpoint confirms the API is reachable. Check **`pynids status`** for
the number of active signatures, current warnings and failure totals since startup.
The dashboard shows **Monitoring degraded** when an interface is unavailable, rule
loading fails, the database is retrying writes or a processing failure occurred in
the past minute. Threat severity is reported separately.

Open **Throughput → Capture and reassembly** for kernel counters per interface,
queue depth and peak, completed IP datagrams, TCP gap fills and pending bytes.
The warning banner counts the last 60 seconds. Interface and failure totals
cover the session. Kernel drops occur before the capture queue. Queue drops
mean inspection fell behind the reader. An unsupported socket reports
**unavailable**. Neither counter measures traffic that never reached the sensor.

When a segment is missing, PyNIDS waits for the missing bytes before inspecting
later data in that TCP direction. An abandoned gap can also count as a limit
event. Check **TCP limits reached** to distinguish the 1 MiB lookahead window,
128 queued ranges and the 16 MiB shared memory budget. A high count alone
does not identify the cause of the missing packets or indicate an attack.

**Protection → Threat intelligence** lists each feed as fresh, stale, missing or
invalid and flags failed refresh attempts separately. The daemon considers a
feed stale after two refresh intervals (12 hours by default). A failed refresh
keeps the previous usable cache. Check `pynids intel status` for the local cache.

**Coverage limits.** PyNIDS reassembles IPv4 and IPv6 fragments and orders TCP
segments independently in each direction. It cannot recover uncaptured bytes.
A midstream capture starts with the first observed data. Conflicting queued
overlaps, timeouts and memory limits can end reconstruction. Check the warnings
and compare incomplete captures with host or application logs.

### 8. Set up the SOC tools (optional)

The **Investigate** and **Email** tabs work straight away. These extras make them stronger.

**Free API keys for more intel sources.** In the dashboard open **Investigate → Sources & API keys**,
paste a key, and press **Save**. Keys are stored only on this Mac.

| Source | Where to get a free key | Free limit |
|---|---|---|
| VirusTotal | [virustotal.com](https://www.virustotal.com) → sign up → your profile → **API key** | 4 lookups/min, 500/day |
| AbuseIPDB | [abuseipdb.com/register](https://www.abuseipdb.com/register) → Account → **API** | 1,000 checks/day |
| AlienVault OTX | [otx.alienvault.com](https://otx.alienvault.com) → Settings → **OTX Key** | generous |
| abuse.ch (URLhaus, ThreatFox, MalwareBazaar) | [auth.abuse.ch](https://auth.abuse.ch/) → one **Auth-Key** for all three | generous |
| GreyNoise *(works without a key)* | [viz.greynoise.io/signup](https://viz.greynoise.io/signup) | higher limit with a key |
| urlscan.io *(works without a key)* | [urlscan.io/user/signup](https://urlscan.io/user/signup) | higher limit with a key |

**Thunderbird add-on.**

```bash
pynids mail thunderbird     # writes ~/Downloads/pynids-thunderbird.xpi
pynids mail token           # prints the token the add-on needs (copy it)
```

1. In Thunderbird: **☰ → Add-ons and Themes → ⚙ (gear) → Install Add-on From File…** and pick
   `~/Downloads/pynids-thunderbird.xpi`. Accept the permissions.
2. On the add-on's card choose **Options** (or **Preferences**), paste the token, leave the port
   at `8787`, press **Save**, then **Test connection**. It should say *Connected ✓*.
3. Open any message and click **Analyze in PyNIDS** in the message header toolbar, or
   right-click one or more messages in the list. The analysis opens in your browser.

**VS Code highlighting for raw emails.**

```bash
pynids mail vscode          # installs into ~/.vscode/extensions
```

Restart VS Code and open any `.eml` file. Headers are coloured by group (routing,
authentication, identity, MIME), with boundaries, encoded words, base64 blocks, links, IPs,
addresses and invisible characters highlighted. Boundaries are foldable.

### Running without the background service

The daemon is only needed for live monitoring. The analyst tools also work without it:

```bash
pynids mail analyze suspicious.eml --local      # full phishing analysis in the terminal
sudo .venv/bin/pynids xray --iface en0          # live X-Ray view, stops when you press Ctrl-C
pynids pcap --file capture.pcap                 # analyse a capture file
```

`pynids investigate` and the dashboard tabs do need the daemon running.

---

## 🧭 Everyday use

### Dashboard: `pynids open`

| Tab | What it shows |
|---|---|
| **Overview** | **Needs your attention**: the few things worth a look right now (serious alerts from the last hour, untrusted programs, exposed ports, new devices), or "All clear". **Ask Claude**. Then the counters, live throughput, events per minute, and events by kind |
| **Connections** | Every program with an open socket, riskiest first, with its signature and flags; every live connection (app, remote host, country, network owner, signature, alerts), filterable by Internet / Flagged / All; and **What's exposed**: listening ports and who can reach them. Click a program for its verified signature, SHA-256 (with a VirusTotal link), the launch items that start it, and its sockets |
| **Events** | Live stream you can filter by kind, severity, and time range, with full-text search. Similar events are grouped (×N) and the current selection downloads as JSON lines or CSV. Click one to see **What this means** and what to do, the app and program, the connection's state and traffic, **why the rule matched** (the fields and values that triggered it), the payload excerpt, the MITRE technique with a link, **Explain with Claude**, **Block IP**, **Mark as expected**, and pivots: all events for that address, the same rule, the same technique, or the flow itself |
| **Detections** | **Incidents** first: related alerts grouped per address, domain or program, most urgent on top; click one for its timeline, ATT&CK path, indicators with reputation, triage status and notes. Below that, what fired this session mapped to MITRE ATT&CK: a tactic strip in kill-chain order, the techniques seen, every rule and detector with its alert count, the addresses behind the most alerts, and the full signature ruleset with hit counts and load errors. Every tactic tile, technique and detection opens the incidents and alerts behind it |
| **Flows** | The live connection table as seen on the wire: client → server, service and server name, owning app, state (open, no answer, refused, reset, closed) with TCP flag history, packets, bytes each way and duration. Filter by text or state, sort by recency, data, duration or packets |
| **Apps** | Each app's upload and download, endpoints, alerts, hosts and countries. Click an app for its hosts, countries, remote IPs and learned "usual countries" |
| **Network** | World map of every remote endpoint (click a dot for its IP dossier) and the devices on your LAN, with optional nmap scans |
| **Protection** | Blocked IPs, rules you marked as expected, launch items, and threat-intel feed status |
| **Investigate** | The analyst workbench: look up and pivot on any indicator (see below) |
| **Email** | Forensic analysis of suspicious emails (see below) |

**Keyboard shortcuts.** Press `?` for the list. `g` then a letter jumps to a tab (`o` Overview,
`c` Connections, `e` Events, `d` Detections, `f` Flows, `a` Apps, `n` Network, `p` Protection,
`i` Investigate, `m` Email), `/` focuses the current tab's search box, `j` / `k` move through
the event stream, `Enter` opens the focused event, and `Esc` closes the drawer.

Every IP address anywhere in the dashboard is clickable and opens its dossier. The IP
dossier and every alert also have an **Investigate** button that opens the indicator in
the workbench.

### Working an incident: a walkthrough

1. Open **Detections**. The **Incidents** table lists every group of related alerts, most urgent first. The filter above it switches between this session, 24 hours, 7 and 30 days, and between active and closed incidents.
2. Or start from the ATT&CK strip: click **Credential Access**, **Command and Control** or any other lit tactic to see every incident and every alert mapped to it. Techniques and the rows of **What fired** open the same view.
3. Click an incident. The drawer shows what happened in one sentence, the ATT&CK path, the apps and programs involved, and the **timeline** of every alert. Click an alert for its evidence (matched rule conditions, payload, connection state); the back arrow returns to the incident.
4. **Indicators** lists each IP, domain, URL and hash the alerts mention, with what the reputation sources say. **Check** asks them now; internal addresses are marked and never sent.
5. Decide: **Block** the address, **Acknowledge** while you look into it, or **Close** when it is handled or harmless (new alerts about the same subject then open a new incident). Notes are saved with the incident, and **Copy report** puts a Markdown summary on the clipboard.

Incidents survive restarts and follow `daemon.retention_days`, like the alerts they are made of.

### Investigating an indicator: a walkthrough

1. Open **Investigate**, or run `pynids investigate 185.220.101.4 --web`.
2. Type or paste the indicator and press **Enter**. Defanged input like `hxxps://evil[.]com/x`
   or `1.2.3[.]4` is fine. Paste a whole report to get a list of every indicator in it instead.
3. Cards appear as each source answers. The coloured bar on top of a card is that source's
   verdict. The banner at the top combines them, e.g. *Malicious* if any source says so.
4. Open **Raw response** on any card to see exactly what the source returned. The summary
   is always checkable against it.
5. Click any value under **Pivot** to investigate it next. Use the pivot trail at the top to go back.
6. **Copy report** puts a defanged Markdown summary on your clipboard for a ticket.
   **Block** (for public IPs) adds a firewall block. **Open in…** links to 30+ other tools.

Lookups are cached (most for 6 hours). The refresh icon on a card skips the cache.

### Analysing a phishing email: a walkthrough

1. **Get the original message**, not the text you see on screen:
   * **Thunderbird:** the **Analyze in PyNIDS** button (see [step 8](#8-set-up-the-soc-tools-optional)), or *More → Save As* an `.eml`
   * **Apple Mail:** *File → Save As…* → Format: **Raw Message Source**
   * **Outlook (Mac):** drag the message to the Desktop (creates an `.eml`)
   * **Gmail:** ⋮ → **Download message** (or **Show original** → copy)
2. Drop the file on the **Email** tab, paste the source, or run `pynids mail analyze file.eml --web`.
3. **Overview** lists the findings, most severe first. Every finding has a **lines N–M** button.
   Click it to see the proof highlighted in the raw source. Below that are the sender details,
   SPF/DKIM/DMARC, and the delivery path (Received hops, oldest first).
4. **Raw source** is the message exactly as received. The left side jumps to any header or MIME
   part. Search with the box. Click any URL, IP or address to investigate it.
5. **Links** shows every URL found anywhere in the message, with its flags and the text it was
   shown as. **Attachments** shows the real type, risks, hashes, hex and strings.
6. **Body → Render safely** shows the HTML in a sandbox with every remote request blocked, so
   the sender can't tell it was opened.
7. **Indicators → Investigate all** sends every IP, domain, URL and hash to the workbench.
   **Copy report** gives a defanged summary.

The original `.eml` stays downloadable, byte-for-byte, under **Original .eml**. Its SHA-256
is shown at the top so you can prove the evidence wasn't altered.

### Menu bar

The shield's colour shows the threat level: green is all clear, yellow is notable, orange
is high severity, red is critical. The number next to it counts **high-severity alerts in
the last hour**. Click it for stats, throughput, recent alerts (each with its summary and
verdict; hover for the full explanation, or to block its IP), busiest apps, pause/resume
notifications (🔔), and **Open Dashboard** (⌘D).

The **power menu** in the popover controls PyNIDS itself:

| Item | What it does |
|---|---|
| **Stop Detection** / **Resume Detection** | Stops capturing and analysing traffic without shutting the service down. The icon turns into a ⏸ and no alerts appear. The choice survives restarts and reboots until you resume |
| **Quit PyNIDS Completely…** | Asks for your password, shuts down the background daemon (it stays off after reboot), and quits the menu bar app |
| **Start PyNIDS…** | Shown when the daemon is shut down: starts it again |
| **Quit Menu Bar App Only** | Closes the menu bar app; monitoring continues in the background |

### Widget

* **Restart the app.** Click the circular arrow beside PyNIDS and confirm **Restart**.
  The menu bar app rebuilds and reopens the app and widget from the local checkout,
  including saved changes that have not been committed. Capture keeps running by default.
  If the checkout has moved, the dialog offers to reopen the installed copy instead.
  Clicking the rest of the widget still opens the dashboard.
* **Getting updates.** Use **Update** for new commits from the remote repository.
  The widget restart uses the code already on disk. After manually changing Python
  files, select **Also reload the detection engine** in the restart dialog for
  an installed launchd service. This requires macOS administrator approval and
  briefly interrupts monitoring. Build failures are logged in
  `~/Library/Logs/PyNIDS-app-build.log`.
* **Headline.** "All clear", or how many notable (Medium or higher) alerts arrived in the last hour.
* **This session.** Trackers, leaks and probes, encrypted DNS sessions, countries reached.
* **Large size.** The latest alerts that need attention, and the busiest apps.
* It refreshes every few minutes (macOS decides exactly when). The menu bar app nudges it whenever new events arrive, and the "Updated" time shows how fresh it is. Click it to open the dashboard.

### Notifications

HIGH and CRITICAL alerts show as macOS banners, grouped into one banner if several arrive
together. The banner text is the plain-English summary, and the subtitle shows the verdict
and the app. Pause them from the menu bar or the dashboard's 🔔 button. Change the threshold in
the [config](#-configuration).

### Terminal X-Ray (no daemon needed)

```bash
sudo .venv/bin/pynids xray --iface en0
```

A full-screen live view of WebRTC leaks, localhost probes, QUIC endpoints, WebSockets,
trackers, and a rolling event stream, each tagged with its app.

---

## 🔄 Updating & restarting

### One-click updates (no terminal)

PyNIDS checks GitHub for new commits every 6 hours. When there is one:

* the **dashboard** shows an **Update** button in the top bar (or use *Check for updates* in the footer), and
* the **menu bar app** shows *"PyNIDS x.y is available"* with an **Update** button (or ⚙︎ → **Check for Updates**).

Pressing **Update** downloads the new code, installs any new dependencies, checks that it
starts, and restarts PyNIDS (monitoring pauses for a few seconds). If the menu bar app
itself changed, it rebuilds and relaunches itself. If anything fails, the previous version
is restored and the error is shown. From a terminal: `pynids update`.

Updates are only applied as a fast-forward of your checkout. If you have local commits, or
unsaved edits to files the update changes, PyNIDS says so and leaves the folder alone.
Turn the periodic check off with `updates: {check: false}` in the [config](#-configuration).

> **Releasing:** bump `version` in `pyproject.toml` **and** `__version__` in
> `pynids/__init__.py` before pushing, so users see "PyNIDS 2.1.0 is available" rather
> than just "a new version".

### Manually

After pulling new code, or whenever you want to be sure everything is current:

```bash
cd ~/NIDS
source .venv/bin/activate
git pull                                   # if updating from GitHub
pip install -e ".[all]"                    # picks up new dependencies
sudo .venv/bin/pynids daemon restart       # loads the new detection code
pynids app                                 # rebuilds the menu bar app + widget
```

Check it worked:

```bash
pynids status
curl -s http://127.0.0.1:8787/api/health   # shows the running version
```

To force the widget to refresh right away: `killall NotificationCenter`.

Config changes (see [Configuration](#-configuration)) also only need
`sudo .venv/bin/pynids daemon restart`.

---

## 🔎 Understanding the alerts

### Severity

| Level | Meaning | Notifies? |
|---|---|---|
| **Low** | Informational privacy telemetry: a tracker, a QUIC connection, a WebSocket | No |
| **Medium** | Worth knowing: encrypted DNS bypassing your resolver, a large upload, a LAN probe | No |
| **High** | Look at it: WebRTC leaking your private IP, a webpage probing localhost, a port scan, threat-intel hits | Yes |
| **Critical** | Act now: a localhost port scan by a webpage, a known botnet C2, a multi-vector attack | Yes (with sound) |

### Verdicts

Severity is how serious an event *could* be; the verdict is the plain-English call on this
particular event.

| Verdict | Meaning |
|---|---|
| **Usually harmless** | Normal behaviour for this app or this kind of event. Nothing to do unless it surprises you |
| **Privacy** | Not an attack, but something is tracking you or leaking information |
| **Worth checking** | Could be fine, could be a problem. The guide says what to look at |
| **Act now** | A known-malicious server or a clear attack. Follow the next steps |

### Kinds

`threat` (threat-intel match) · `attack` (signatures, anomalies, behavioural) · `webrtc` ·
`localhost` · `doh` (encrypted DNS) · `tracker` · `beacon` · `websocket` · `quic` · `prefetch` ·
`host` (programs & devices)

### X-Ray rule IDs

| Rule ID | What triggered it |
|---|---|
| `STEALTH-WEBRTC-LEAK` | STUN response leaked a private/loopback IP (HIGH) |
| `STEALTH-WEBRTC-REFLEXIVE` | STUN response revealed your public address (LOW) |
| `STEALTH-WEBRTC-STUN` / `-TURN` | WebRTC connectivity check or relay request (LOW) |
| `STEALTH-LOCALHOST-PROBE` | Something connected to `127.0.0.0/8` or a LAN address on an unusual port. HIGH from a browser, MEDIUM/LOW when the app couldn't be identified, silent for ordinary apps |
| `STEALTH-LOCALHOST-SCAN` | One app probed 5+ local ports within 30 s. CRITICAL for browsers, HIGH for other apps |
| `STEALTH-QUIC-INITIAL` | First HTTP/3 connection to a site (with its hostname) |
| `STEALTH-WEBSOCKET` | WebSocket upgrade handshake |
| `STEALTH-BEACON` | `navigator.sendBeacon` POST or 1×1 tracking pixel |
| `STEALTH-DNS-PREFETCH` | Burst of third-party DNS lookups (`<link rel="dns-prefetch">`) |
| `STEALTH-TRACKER` | Connection to a tracker domain (TLS/QUIC SNI, HTTP Host, or DNS) |
| `STEALTH-ENCRYPTED-DNS` | DoH / DoT / DoQ session bypassing the system resolver, or iCloud Private Relay in use (LOW) |

### Host rule IDs

| Rule ID | What triggered it |
|---|---|
| `HOST-PROCESS-RISK` | An untrusted program reached the internet: LOW when it is only unsigned outside a dev-tool location, MEDIUM when it runs from a suspicious place, HIGH when both, or when its signature is broken. Once per program |
| `HOST-NEW-PROGRAM` | A program used the internet for the first time after the 24 h learning period (MEDIUM if untrusted) |
| `BASELINE-NEW-COUNTRY` | A non-browser app contacted a country it never used before (LOW) |
| `LAN-NEW-DEVICE` | A new MAC address appeared on your local network (LOW) |
| `LAN-ARP-GATEWAY` | Your router's IP address started answering from a different MAC address: the signature of ARP spoofing (HIGH) |
| `LAN-ARP-CONFLICT` | An address changed hands twice within 5 minutes: two devices claim it (MEDIUM) |
| `LAN-ARP-MULTI` | One device answers for 5 or more addresses within a minute (HIGH) |
| `LAN-ARP-SWEEP` | One device asked for 50 or more addresses within a minute: it is mapping the network (LOW) |
| `LAN-DHCP-ROGUE` | Two DHCP servers answered within 10 minutes of each other (HIGH) |
| `LAN-RA-ROUTER` | A second IPv6 router is advertising itself (MEDIUM) |
| `INTEL-INBOUND-PROBE` | A blocklisted address tried to connect and got no answer (LOW). The full-severity alert follows only if your Mac replies |
| `BEHAVIOR-TCP-HEARTBEAT` | Small, regular two-way exchanges on one persistent outbound TCP connection (MEDIUM with the opening handshake, LOW otherwise) |
| `HOST-C2-LIKELY` | Two independent kinds of evidence for the same client and server, scoped to the program when known (CRITICAL) |

### Signature rule IDs

The built-in ruleset ([`pynids/rules/default_rules.yaml`](pynids/rules/default_rules.yaml)) is
loaded by default. Each rule explains itself in the alert drawer and can be retuned or switched
off (see [Writing signature rules](#writing-signature-rules)). The **Detections** tab lists
every rule with its hit count.

| Prefix | Covers | Examples |
|---|---|---|
| `SIG-REC-*` | Reconnaissance | Xmas / null scan packets, lookups of what-is-my-IP services, frequently abused top-level domains |
| `SIG-EXP-*` | Exploitation | Shellshock, Log4Shell (including obfuscated forms), Spring4Shell, SMBv1 negotiation, probes for `.env` / `.git` / key files, shell command injection, known IoT and web RCE paths, exploit paths for VPN gateways and edge appliances (Fortinet, Citrix, Ivanti, F5, Exchange ProxyShell), OGNL injection (Struts, Confluence), PHP-CGI argument injection, commands sent to a web shell, SSRF aimed at the cloud metadata service, out-of-band callback domains (interactsh, Burp Collaborator) |
| `SIG-EXE-*` | Shells on the wire | bash / netcat / Python reverse shells, PowerShell download cradles, a Windows prompt banner or `uid=0(root)` inside a TCP stream, `curl … \| sh` and `wget …; chmod +x` download-and-run one-liners, `osascript` password-prompt and shell commands (macOS stealers) |
| `SIG-CRED-*` | Credentials in cleartext | FTP, Telnet, HTTP Basic, password form posts, mail logins without TLS, NTLM or SMB offered to an internet host; LDAP simple binds, API keys and tokens in a cleartext URL, AWS keys / GitHub and Slack tokens / private keys leaving for the internet unencrypted |
| `SIG-LAT-*` | Remote access and exposure | SMB, RDP, SSH, VNC, WinRM, or a database / admin port reached from the internet; PsExec-style service execution |
| `SIG-C2-*` | Command and control | IRC, legacy Internet Explorer user-agents, `.onion` lookups, dynamic DNS, reverse-tunnel services, paste and file-drop sites, the Telegram Bot API, Stratum mining and mining pools, executables fetched from a bare IP or delivered over plain HTTP, TLS without a server name, SSH on odd ports, ICMP tunnels, remote-access tool relays (AnyDesk, TeamViewer, ScreenConnect, RustDesk …), the PowerShell Empire default profile |
| `SIG-EXF-*` | Exfiltration | High rate of DNS TXT queries, DNS NULL-record queries, webhook and request-capture services (webhook.site, Pipedream …), MEGA cloud storage, FTP uploads to the internet |
| `SIG-IMP-*` | Impact | NTP monlist, memcached over UDP, bursts of DNS ANY queries, a burst of direct-to-MX SMTP connections (spam bot), SSDP discovery arriving from the internet |
| `SIG-TLS-*` | TLS certificates | The default certificate of an attack framework or remote-access trojan (Cobalt Strike, AsyncRAT, Quasar, DcRat, VenomRAT, Orcus, BitRAT, Covenant), a self-signed certificate from an internet server, a certificate that does not cover the name that was requested |
| `SIG-POL-*` | Hygiene | TLS 1.0 / 1.1, SSH protocol 1, SNMP with the `public` community, TFTP, expired certificates |
| `INTEL-REPUTATION` | Reputation | An indicator behind an earlier alert (IP, domain, URL, program hash) that VirusTotal, AbuseIPDB or abuse.ch calls malicious. HIGH from one source, CRITICAL when two agree |

SQL injection, XSS, path traversal and scanner user-agents are reported by the HTTP
behavioural detector, which knows request direction, so they are not duplicated as signatures.

Other detectors worth knowing:

* **Failed-lookup bursts (DGA).** A client that gets "no such domain" for 12 or more *different* domains in a minute is flagged: MEDIUM when the names look like words, HIGH when they look machine-generated, the pattern of malware hunting for its command server. One broken domain retried many times, single-label names and private zones (`.local`, `.lan` …) don't count.
* **Brute force** counts new connection attempts only, not packets inside a session. Attempts *against your Mac* are HIGH ("Brute force on SSH"). Many connections *from your Mac* to one service are MEDIUM ("Many SSH connections"), since that's usually git over SSH or a mail client reconnecting.
* **Beaconing** (regular check-ins) is MEDIUM when the app polls a named server it looked up, and HIGH when it polls a **bare IP with no DNS lookup**, the more malware-like pattern. Check-ins are followed by host name, so a server that rotates through many addresses still adds up to one series; beacons up to a day apart are followed, and a night with the lid closed doesn't reset the count.
* **Slow scans.** Connection attempts that are refused or never answered are remembered for 15 minutes. Failing against 15 ports of one host, or 20 hosts on one port, is a scan however slowly it runs.
* **Split attacks.** An HTTP request cut across several packets is parsed once it is whole, and signature rules also match a pattern that straddles two packets, so `UNION SEL` + `ECT` is still SQL injection.
* **Disguised trackers.** A first-party-looking name that is only an alias (CNAME) for a tracker's host is reported as a tracker.

### Investigate recurring connections

Open **Detections → Recurring connections**, or run `pynids callbacks` (`--json` for scripts). Choose **Review** for the strongest alert, observed timing, connection details and any supporting alerts. Check whether the program and destination are expected. Chat clients, device controllers and VPNs also use timers.

The table tracks up to 256 program, client and service combinations this session. Sent and received counts measure later payload bytes observed on that service, including subsequent connections. Missing attribution can hide activity or combine different programs under **Unattributed**. The counters reset when the daemon restarts. Stored alerts remain in Events.

By default the heartbeat detector waits for at least eight similar exchanges spanning at least three minutes. Each side sends 2–256 bytes within three seconds of the other side. The detector stores timing and sizes. A missing DNS name or a newly observed program adds context without raising a timing alert to CRITICAL. Automatic blocking settings are unchanged.

### Built to stay quiet on a normal Mac

These detectors were tuned against real traffic so everyday use doesn't raise alarms:

* **Traffic spikes** only count traffic you *didn't* ask for (not your downloads), and only above 100 packets/s. Each 10-second window is compared with the windows before it, and alerts once.
* **Port scans** count new connection attempts only, so replies (like your router's DNS answers) and stray ACKs from connections the table has forgotten don't count. Local app-to-app traffic on loopback is ignored, and browsing many HTTPS sites isn't a "host sweep".
* **Signature rules never fire on a port number alone.** Port rules match the opening SYN only (one alert per connection, never on replies) and require a direction or address scope: SMB inside your LAN is silent, SMB to or from the internet is not.
* **Large uploads** count bytes *you send*, from 100 MiB per connection. Video and voice calls through WebRTC relays are excluded.
* **Beaconing** only looks at new connections to public internet addresses. It ignores your LAN (AirPlay, printers, NAS), loopback, service discovery, time sync, DNS, and macOS system daemons running from SIP-protected paths (`/System`, `/usr/libexec`, `/usr/sbin`).
* **Brute force** ignores the packets of an ongoing SSH or mail session.
* **Localhost probes** from ordinary apps talking to their own helpers aren't reported one by one; a scan is still caught, per app. Local IPC (a program connecting to a socket it just opened), PyNIDS's own dashboard port, and broadcasts are ignored, and the same app → port probe is reported at most once an hour (the next alert says how many repeats were skipped).
* **iCloud Private Relay** is reported once, as LOW, not as a stream of encrypted-DNS alerts.
* **ARP and DHCP** alerts forget what they learned when your Mac gets a new lease, so joining another network that reuses `192.168.1.1` isn't reported as spoofing. One address moving to a new device is a lease changing hands, not a conflict.
* **Correlation** ignores privacy telemetry, LOW-severity notes, hygiene findings and baseline events, so your own browsing or a new program never makes your Mac look like an "attacker".
* **QUIC** is reported once per site, not once per CDN server.

If something is still noisy on your network, silence it with a suppression rule (see
[Configuration](#-configuration)), or switch off a single signature rule in `rules.yaml` (see
[Writing signature rules](#writing-signature-rules)).

---

## 🧠 How it works

```
 en0 (Wi-Fi/Ethernet) ─┐
 lo0 (loopback) ───────┴─► capture ──────► raw BPF frames, decoded in-house (no Scapy objects)
                              │
                              ▼
                           dissect ──────► HTTP · DNS · TLS · QUIC · STUN · SSH · SMTP
                              │            (QUIC decrypt, TLS reassembly)
                              ▼
                           enrich ───────► app · hostname · country · ASN
                              │
                              ▼
                     flow tracking + detect ► 77 signature rules · 20 detectors · threat intel
                              │
                              ▼
                        alert manager ───► dedup · suppress · correlate · plain-English guide
                              │
                              ▼
          SQLite · live state · notifications · auto-block
                              │
                              ▼
          local API (127.0.0.1:8787) ─► dashboard · menu bar · widget
```

* **Background service.** A launchd daemon running as root (`/Library/LaunchDaemons/com.pynids.daemon.plist`). It restarts itself on crashes and on network changes. Detection can be paused without stopping the service (`POST /api/detection`, used by the menu bar app).
* **Capture.** A reader thread drains the BPF socket (`AF_PACKET` on Linux) into a bounded queue; the engine thread decodes raw frames itself. If the engine falls behind, packets are dropped and counted rather than piling up in memory.
* **Flow tracking.** [`pynids/flow/tracker.py`](pynids/flow/tracker.py) keeps one entry per conversation. A flow first seen through its SYN-ACK, or through a reply from a well-known port, is still attributed to the real client. A reused port pair (a new SYN after a close, or a UDP exchange after 60 s of silence) starts a fresh flow, so each connection is counted once by the scan, brute-force and beacon detectors. Retransmitted bytes are not counted twice, and the TLS facts of a connection (requested name, JA3, negotiated version, certificate) are kept on the flow.
* **Signature rules.** The daemon checks for changes every 30 seconds. If an edit fails validation, the previous rules and their threshold counters stay active. The Detections tab shows the problem.
* **Alert timing.** Packet alerts use the capture timestamp. Replay uses that time for duplicate suppression and correlation, so running an hour of traffic in seconds preserves the original alert windows. A higher severity or a different matched threat indicator gets through even within the duplicate window.
* **Alert guide.** [`pynids/alerts/guide.py`](pynids/alerts/guide.py) turns each alert into a summary, verdict, explanation, and next steps. The API attaches it as `about` on every alert.
* **Storage.** Alerts go to SQLite with full-text search at `/Library/Application Support/PyNIDS/events.db`. Critical alerts trigger an immediate batch flush when the writer is available. If a batch fails, PyNIDS retries and attempts to save an owner-only snapshot in `events.db.pending`. The next startup replays it by alert ID. Protect this file like the database. A full volume can prevent both writes. Abrupt termination can lose unflushed rows, and queue overflow can drop older alerts.
* **Threat intel.** Hash-indexed, so a lookup takes about 4 µs regardless of feed size. Feeds:

  | Feed | Source | Used for |
  |---|---|---|
  | `feodo` | abuse.ch Feodo Tracker | botnet C2 IPs (CRITICAL) |
  | `c2intel_ips` / `c2intel_domains` | C2IntelFeeds | command-and-control servers seen in the last 30 days (HIGH) |
  | `spamhaus_drop_v4` / `_v6` | Spamhaus DROP | hijacked / criminal netblocks (HIGH) |
  | `et_compromised` | Emerging Threats | compromised hosts used for attacks (MEDIUM) |
  | `blocklist_de` | blocklist.de | hosts reported for attacking servers (LOW) |
  | `tor_relays` / `tor_exits` | Tor Project | every Tor relay (a connection to one means Tor is in use) and exit (LOW) |
  | `openphish` | OpenPhish | phishing pages: the whole host for a site root, otherwise that exact page (HIGH) |
  | `sslbl_certs` | abuse.ch SSLBL | SHA-1 of certificates used by malware (HIGH) |
  | `sslbl_ja3` | abuse.ch SSLBL | TLS client fingerprints of malware (MEDIUM) |
  | `disconnect` | Disconnect.me | 4,000+ tracker domains |
  | `doh_domains` / `doh_ipv4` | dibdot DoH lists | encrypted-DNS resolvers |

  abuse.ch's URLhaus and ThreatFox bulk downloads now require an account key, so they are no
  longer fetched as feeds; both remain available as keyed lookups in **Investigate**.

See [`documentation.md`](documentation.md) for the full technical reference.

---

## 🛑 Blocking, Claude & decryption

### Blocking with pf

```bash
pynids block add 203.0.113.50 --ttl 3600   # block for 1 hour (0 = forever)
pynids block list
pynids block remove 203.0.113.50
```

Open a connection alert in the dashboard or hover over a high-severity alert in the
menu bar to block its peer. DNS lookups can name a listed domain while the peer is a resolver,
so the alert view omits that shortcut for DNS.

* Blocks live in the pf sub-anchor `com.apple/250.PyNIDS`, which macOS's stock `pf.conf` already loads. No system file is edited.
* Blocks **expire automatically**. `sudo .venv/bin/pynids daemon uninstall` lifts them all.
* **Never blocked:** private, loopback, link-local, and multicast addresses, your router, and your DNS servers.
* **Auto-block** is off by default. It requires a locally initiated outbound connection to an exact C2, malware or botnet address, full detector confidence and CRITICAL severity by default. TCP requires an observed opening SYN. Cached IP lists must have been fetched within 48 hours. Local IP rules are operator-managed. Domains, DNS answers, whole networks, fingerprints, inbound traffic and correlations alone stay review-only.
* **Try it first** by setting both `response.auto_block: true` and `response.dry_run: true` in the [daemon configuration](#-configuration), then restart the daemon. Review simulated decisions under **Protection** and in each alert. Dry run simulates manual blocks too. Its table stays in memory and the alert history retains the decisions.
* **Enforce** by keeping `auto_block: true`, setting `dry_run: false`, and restarting the root daemon. Check `never_block` first. The default lifetime is one hour. Repeated matches leave the original expiry intact. Use **Protection → Unblock** to lift a block early. Add a trusted IP or CIDR to `never_block` to prevent future blocks. Even an exact listing can be wrong or affect other services sharing the address.

### Investigate a notification

Install the updated menu bar app with `bash macos/build.sh --install` and allow notifications when prompted. With the app running, choose **Investigate** on a banner or click the banner itself. A burst opens the most severe alert, with ties going to the newest. The daemon falls back to a plain banner when the app is unavailable. The dashboard also groups incoming notices and offers **Investigate** while notifications are enabled.

The alert opens locally, even outside the current event filters. **Download evidence** saves JSON with the full recorded alert, guide, process and flow context where available, incident ID, response decision, linked records and current blocks attributed to the alert. **Copy local link** includes the alert ID and requires a signed-in browser. The export can contain paths, payload excerpts and network identifiers. Review it before sharing. An alert export cannot reconstruct uncaptured packets.

A new `INTEL-DNS-ANSWER` finding records the question, alias chain, returned address, resolver, TTL and list details when a DNS answer points to a HIGH or CRITICAL listed IP. It is a MEDIUM observation. Check for a subsequent connection to the returned IP. For DNS threat alerts, expected-host rules match the queried name and expected-IP rules match the returned IP. Trusting a resolver no longer silences these alerts.

### Explain with Claude

After `sudo .venv/bin/pynids ai set-key`, click **Explain with Claude** on any event, or run:

```bash
pynids ai explain <alert-id>
```

Only that one alert is sent to Claude Opus 5.5, with its evidence and context, and only when
you click. PyNIDS adds what it knows about the program (signature, launch items) and the
server (owner and reputation lookups), so Claude can tell a signed vendor app talking to its
own cloud from an unsigned binary in `/tmp` calling a bare IP. You get back:

* **Verdict:** Benign, Privacy concern, Suspicious, or Malicious
* **What happened**, **Why it matters**, and **What to do**

Explanations are cached, so asking again costs nothing. Each new explanation costs about a cent.

### Ask Claude (investigation)

Type a question in **Ask Claude** on the Overview tab, or run:

```bash
pynids ai ask "is anything on my Mac suspicious right now?"
```

Claude answers by calling read-only tools against the live daemon: overview, connections,
listening ports, a program's signature and launch items, IP dossiers, recent alerts, launch
items, and LAN devices. It **cannot** block, kill, scan, or change anything; it recommends,
and you act. The answer lists the evidence it used and, under "How Claude checked", every
tool call. A typical investigation makes 3–8 tool calls.

### Seeing inside HTTPS

```bash
pynids keylog --browser chrome                 # opens a separate Chrome profile that logs TLS keys
sudo .venv/bin/pynids daemon install --record  # keeps a rolling ~500 MB window of raw traffic
pynids decrypt                                 # lists decrypted HTTPS / HTTP-2 / HTTP-3 requests
pynids decrypt --wireshark                     # opens the latest capture in Wireshark, keys loaded
```

Works with Chrome, Brave, Edge, and Firefox (Safari doesn't support key logging). Anyone
holding the key log can decrypt that browser's traffic, so it is created readable only by
you. Delete it when you're done. Needs `tshark` (`brew install --cask wireshark`).

---

## 🕵️ SOC analyst tools: Investigate & Email

Two dashboard tabs for day-to-day analyst work. Both are passive: nothing is scanned, opened or executed.

### Investigate: IPs, domains, URLs, hashes

Paste one indicator (defanged is fine: `hxxps://evil[.]com`, `1.2.3[.]4`) or a whole alert, ticket or report. A report gets every indicator extracted into a list you can filter, copy defanged, or export as CSV.

For one indicator, every source that understands its type is asked **in parallel**, and each answers in its own card:

| Source | Key | Types |
|---|---|---|
| PyNIDS (this Mac): your feeds, traffic seen, alerts | — | all |
| RDAP (WHOIS): owner, registrar, **domain age** | — | IP, domain, ASN |
| DNS records via Google DNS-over-HTTPS (A, MX, NS, TXT/SPF, PTR) | — | IP, domain |
| Shodan InternetDB: ports, tags, CVEs | — | IP |
| GreyNoise: internet noise vs targeted | optional | IP |
| urlscan.io search (existing scans only) | optional | IP, domain, URL, SHA-256 |
| Certificate Transparency (crt.sh): certs and subdomains | — | domain |
| VirusTotal | free key | IP, domain, URL, hash |
| AbuseIPDB | free key | IP |
| AlienVault OTX | free key | IP, domain, URL, hash |
| URLhaus · ThreatFox · MalwareBazaar (abuse.ch) | one free key | URL, domain, IP, hash |

* Every card shows a verdict, a summary, tags, and the **raw response exactly as received** (copyable), so you can always check the summary against the source.
* **Pivot** from any value in a result (a resolved IP, a name server, a payload hash). The trail of pivots is kept at the top.
* **Open in…** links go to 30+ web tools (Talos, X-Force, Shodan, Censys, Hybrid Analysis, Joe Sandbox, NVD …). Nothing is sent until you click.
* **Copy report** puts a defanged Markdown summary on the clipboard for a ticket.
* Results are cached (6 h for most sources), and free-tier rate limits are respected with automatic retry.
* Add keys under **Sources & API keys**. They are stored in the data folder (0600), and the dashboard can only see whether a key is set.
* A stored key also switches on **automatic reputation checks** for that source: the indicators behind notable alerts are checked without a click, and the verdict appears on the alert, the incident, the IP dossier and the program view. See [Privacy & security](#-privacy--security) for exactly what is sent, and `lookups.reputation` to turn it off.

From the terminal: `pynids investigate 'hxxps://evil[.]com/login'` (add `--web` to open it in the dashboard, or `--json`).

### Email: phishing analysis that keeps the evidence

Drop an `.eml` file, paste the raw source, or click **Analyze in PyNIDS** in Thunderbird.

* **Nothing is lost.** The original is stored unchanged, read-only and named by its SHA-256, and every view is computed from it. Every header, MIME part and finding records its exact raw lines, so **every finding has a "lines 7–9" button** that jumps to the evidence.
* **Raw source viewer.** Headers are colored by group (routing, authentication, identity, MIME) and boundaries are marked. Hidden preamble/epilogue text is shaded red. Base64 blocks are folded until you expand them. URLs, IPs and addresses are clickable (they open Investigate). Invisible characters are shown as `⟨RLO⟩`, `⟨ZWSP⟩`, and bad bytes as `\xNN`. You can search inside it.
* **Decoding.** Handles base64 (and reports junk, padding problems and appended data), quoted-printable, uuencode, RFC 2047 encoded headers, RFC 2231 file names and every charset. Defects are reported, never silently repaired. Decoding is cross-checked against Python's email library in the tests.
* **Sender & authentication.** Shows the SPF/DKIM/DMARC verdicts and DKIM alignment. It flags a display name that hides another address, Reply-To or Return-Path mismatches, look-alike and punycode domains (`paypa1`, Cyrillic `а`), and invisible characters. The Received chain is shown as a hop table with delays and time anomalies.
* **Links from everywhere:** text, HTML attributes, CSS, PDFs and HTML attachments. SafeLinks, Proofpoint and Google redirects are unwrapped. Links are flagged for text that shows one site but goes to another, bare IPs, `user@host` tricks, shorteners, free hosting abused for phishing, and brand look-alikes.
* **Attachments, triaged in memory.** Real type from the file's bytes vs. its extension, double extensions, right-to-left override names, macros, password-protected archives (with contents), PDF active content (including hex-escaped keywords and whatever sits inside compressed streams), RTF objects, HTML smuggling, shortcuts that launch PowerShell or `cmd`, plus hashes, hex view and strings. Archives inside archives (ZIP, gzip, tar) are opened up to three levels deep and each member is triaged in turn; RAR and 7-Zip are flagged as not examined. Links, email addresses and public IPs found *inside* an attachment are listed with the message's own, along with the SHA-256 of every nested file. Downloads are saved as `.bin` only after a warning.
* **HTML preview** only on request, in a sandbox with scripts, forms, links and *all* remote content blocked, so tracking pixels never tell the sender you looked.
* **Indicators** found anywhere in the message can be investigated together in one click.

From the terminal: `pynids mail analyze message.eml` (`--local` works without the daemon).

### Thunderbird and VS Code

```bash
pynids mail thunderbird     # builds ~/Downloads/pynids-thunderbird.xpi
pynids mail token           # the token to paste into the add-on's options
pynids mail vscode          # .eml syntax highlighting for VS Code
```

Install the `.xpi` in Thunderbird from **Add-ons and Themes → ⚙ → Install Add-on From File…**. It adds **Analyze in PyNIDS** above each message and to the message-list context menu. It sends the message exactly as Thunderbird stored it, only to `127.0.0.1`.

---

## 🔧 Configuration

The daemon reads `/Library/Application Support/PyNIDS/config.yaml`, which is created on
install and fully commented (the template is
[`pynids/service/default_config.yaml`](pynids/service/default_config.yaml)). After editing,
run `sudo .venv/bin/pynids daemon restart`.

```yaml
daemon:
  interface: auto          # follow the default route, or e.g. "en0"
  loopback: true           # watch lo0 for webpages probing localhost
  api_port: 8787
  record_pcap: false       # rolling capture for `pynids decrypt`
  rules: builtin           # signature rules: builtin | none | /path/to/rules.yaml

notifications:
  enabled: true
  min_severity: HIGH       # LOW | MEDIUM | HIGH | CRITICAL
  min_interval: 15         # seconds; bursts become one banner

response:
  auto_block: false
  dry_run: false
  min_severity: CRITICAL
  ttl: 3600
  never_block: []          # extra IPs/CIDRs to protect

lookups:
  mode: alerts             # alerts | always | manual: what may be looked up without a click
  min_severity: MEDIUM
  reputation: true         # VirusTotal, AbuseIPDB, OTX, GreyNoise, abuse.ch for indicators behind alerts
  reputation_sources: []   # e.g. [virustotal, abuseipdb]; empty = every source you gave a key
  reputation_per_hour: 60  # indicators checked automatically per hour, at most

incidents:
  gap_minutes: 30          # quiet time after which the same subject starts a new incident

alert_manager:
  dedup_window: 60
  suppression:             # silence something that is noisy on your network
    - rule_id: STEALTH-QUIC-INITIAL
      src_cidr: 0.0.0.0/0

anomaly:
  min_rate_pps: 100        # never flag traffic spikes below this rate
behavioral:
  exfil_threshold_bytes: 104857600   # 100 MiB uploaded by one connection
  dga_nxdomain_threshold: 12         # distinct failing domains per client in dga_window (0 = off)
  dga_window: 60
  beacon_max_interval: 86400         # longest gap between check-ins still followed
  heartbeat_min_pairs: 8             # 6–32 pairs on one TCP connection, 0 disables
scan:
  slow_window: 900                   # refused / unanswered attempts count this long (0 = off)
flow:
  udp_session_gap: 60                # a UDP 5-tuple silent this long starts a new flow
  stream_window_bytes: 1024          # bytes kept per TCP direction to match split patterns (0 = off)
lan:
  enabled: true                      # ARP spoofing, sweeps, rogue DHCP servers and IPv6 routers

host:
  signatures: true               # check code signatures of programs on the network
  baseline: true                 # learn, then flag new programs / new countries
  baseline_learning_hours: 24
  lan_inventory: true            # devices on your network + "new device" alerts
  c2_correlation: true           # the "Likely command-and-control" alert

lookups:
  mode: alerts             # alerts | always | manual — when IPs may be looked up automatically
  min_severity: MEDIUM     # for mode "alerts"
```

Signature rules are tuned separately, in `/Library/Application Support/PyNIDS/rules.yaml`:
entries there override the built-in rules by `id` and are picked up without a restart (see
[Writing signature rules](#writing-signature-rules)).

The foreground CLI tools (`live`, `xray`, `pcap`) load packaged signatures by default.
Use `--rules FILE` to replace them or `--rules none` to disable signatures.
The daemon's local overrides apply only to the daemon. For other settings use `--config`. See
[`configs/enterprise.yaml`](configs/enterprise.yaml) for every engine setting.

---

## 📖 Command reference

| Command | What it does |
|---|---|
| `sudo pynids daemon install [--rules FILE] [--record]` | Install and start the background service |
| `sudo pynids daemon restart` | Apply code or config changes |
| `sudo pynids daemon uninstall` | Stop and remove the service, lifting all blocks |
| `pynids daemon logs [-f] [-n N]` | Show / follow the daemon log |
| `pynids status` | Health, threat level, traffic, apps, latest alert |
| `pynids open` | Open the web dashboard |
| `pynids app` | Build and install the menu bar app + widget |
| `pynids intel update` / `status` | Refresh / inspect threat-intel feeds |
| `sudo pynids geoip download` | Download the GeoIP databases |
| `pynids geoip lookup IP` | Look up one address |
| `pynids block add/remove/list/flush` | Manage pf blocks |
| `sudo pynids ai set-key` | Store your Anthropic API key |
| `pynids ai explain ALERT_ID` | Explain an alert with Claude |
| `pynids ai ask "QUESTION"` | Let Claude investigate this Mac (read-only tools) |
| `pynids connections [--flagged] [--all] [--app NAME]` | Live connections with program, signature and risk flags |
| `pynids listening` | Listening ports and who can reach them |
| `pynids program PATH` | Signature, SHA-256, launch items and sockets of one executable |
| `pynids launch-items [--flagged]` | LaunchAgents / LaunchDaemons and the programs they start |
| `pynids lookup IP [--local]` | IP dossier: what PyNIDS saw, plus RDAP / reverse DNS / InternetDB |
| `pynids investigate VALUE [--web] [--json]` | Look up an IP / domain / URL / hash / email / ASN / CVE across all intel sources |
| `pynids mail analyze FILE.eml [--web] [--local]` | Phishing analysis of a raw email |
| `pynids mail thunderbird` / `token` / `vscode` | Thunderbird add-on, its token, VS Code .eml highlighting |
| `pynids devices [--scan IP]` | Devices on your LAN; identify one with nmap |
| `pynids allow list/add/remove` | Manage "Mark as expected" rules |
| `pynids keylog [--browser …]` | Launch a browser that logs TLS keys |
| `pynids decrypt [PCAP…] [--wireshark]` | List decrypted requests from recorded traffic |
| `sudo pynids xray --iface en0` | Live terminal X-Ray dashboard |
| `sudo pynids live --iface en0 [--rules FILE\|builtin\|none]` | Classic IDS output to the terminal |
| `pynids pcap --file capture.pcap [--rules FILE\|builtin\|none]` | Analyse a capture file |
| `pynids query --db FILE` / `pynids stats --db FILE` | Search / summarise a SQLite alert database |
| `pynids validate FILE` | Check a rules or config file. Rules are compiled: bad operators, regexes, CIDRs, thresholds and unknown keys are reported |

Every command has `--help`. Use `.venv/bin/pynids` with `sudo`.

<details>
<summary><b>More detail on <code>live</code>, <code>xray</code>, <code>pcap</code>, <code>query</code></b></summary>

```bash
sudo .venv/bin/pynids live \
  --iface en0 \
  --rules builtin \           # or a path to your own rules file
  --config configs/enterprise.yaml \
  --bpf "not port 22" \
  --sqlite alerts.db \
  --output text \            # text | json
  --min-severity MEDIUM \
  --verbose

sudo .venv/bin/pynids xray --iface en0 --json-log xray.jsonl
sudo .venv/bin/pynids xray --iface eth0 --loopback-iface lo      # Linux

pynids pcap --file capture.pcap --rules builtin --output json \
  | jq 'select(.severity=="CRITICAL")'

sudo .venv/bin/pynids query --db "/Library/Application Support/PyNIDS/events.db" --min-severity HIGH
```

</details>

---

## 🔐 Privacy & security

* **Everything stays on your Mac.** The only outbound requests are feed and GeoIP downloads, IP lookups, reputation checks with the providers you added a key for, and, only when you ask, Claude.
* **IP lookups are limited on purpose.** Reverse DNS, RDAP and Shodan InternetDB lookups tell those services (and, for reverse DNS, whoever runs the IP's zone, possibly an attacker) that you are interested in an address. By default they run automatically only for IPs in MEDIUM-or-worse alerts (at most 40 an hour) and when you click **Look up**; private addresses are never sent. Set `lookups.mode: manual` to only look up on request.
* **nmap scans are refused for internet hosts.** Only private / link-local addresses and this Mac can be scanned, and only when you click.
* **The API listens on `127.0.0.1` only**, and a malicious webpage can't use it:
  * a **Host-header allowlist** blocks DNS-rebinding attacks
  * a **random token** is required for every data route
  * an **Origin check** protects every action that changes something
  * **no CORS headers** are sent, so other origins can't read responses
* **`/api/widget`** is the only open route, because the sandboxed widget can't read the token. It returns counts and alert headlines only.
* **Investigate and Email are passive.** Lookups go only to the sources listed in the dashboard (private IPs are never sent), when you investigate, plus the automatic reputation checks described next. Emails are parsed in memory. Nothing in them is opened, rendered, fetched or run unless you click **Render safely** (sandboxed, no network) or **Download .bin**.
* **Automatic reputation checks are opt-in per provider.** For alerts at or above `lookups.min_severity`, the remote IP, domain, URL (without its query string) and the SHA-256 of the program involved are sent to the reputation sources **you have stored an API key for**, and to no others. Without keys nothing is sent. Private addresses and internal names never leave, each indicator is asked about at most once an hour, at most 60 indicators an hour, and automatic checks stay under 80% of a provider's free daily quota. `lookups.mode: manual` or `lookups.reputation: false` switches them off; the **Check** buttons in the dashboard still work.
* **The Thunderbird add-on** is the only non-dashboard origin the API accepts, only for submitting a message, and it still needs the token.
* **Secrets live outside the repo**, in `/Library/Application Support/PyNIDS/`, and `.gitignore` also blocks keys, key logs, captures, and databases.

### Files on disk

| Path | Contents |
|---|---|
| `/Library/LaunchDaemons/com.pynids.daemon.plist` | Background service definition |
| `/Library/Application Support/PyNIDS/config.yaml` | Your settings |
| `…/events.db` | Alert history, plus the learned baseline, LAN devices, and cached IP lookups |
| `…/intel/`, `…/geoip/` | Cached feeds, GeoIP databases |
| `…/api-token`, `…/anthropic-key` | API token (0644), Claude key (0600) |
| `…/blocklist.json` | Active blocks and why |
| `…/allowlist.json` | Rules you marked as expected |
| `…/rules.yaml` | Optional: your overrides and additions to the built-in signature rules |
| `…/paused` | Present while detection is stopped from the menu bar |
| `…/soc-keys.json` | API keys for Investigate sources (0600) |
| `…/evidence/email/` | Analysed emails, stored unchanged and read-only, named by SHA-256 |
| `…/captures/` | Rolling capture (only with `--record`) |
| `/Library/Logs/PyNIDS/daemon.log` | Daemon log |
| `~/Applications/PyNIDS.app` | Menu bar app + widget |

---

## 🩺 Troubleshooting

| Problem | Fix |
|---|---|
| **Monitoring degraded** | Check `pynids status` and `pynids daemon logs -n 50`. For capture retries, verify the interface and filter. For queue drops, check the traffic rate and CPU load. For database retries, check free disk space and competing writers. Session totals remain visible after recovery. |
| `pip install -e .` fails with *"setup.py not found … editable mode"* | Old pip. Run `pip install --upgrade pip`, then install again |
| `sudo: pynids: command not found` | `sudo` doesn't see the venv. Use `sudo .venv/bin/pynids …` |
| Dashboard says **"Capture needs root"** | The daemon isn't running as root. Run `sudo .venv/bin/pynids daemon install` |
| `pynids status` says **not running** | Check `pynids daemon logs -n 50`, then `sudo .venv/bin/pynids daemon restart` |
| **Widget not in the gallery** | Run `pynids app` again, open the app once, then `killall NotificationCenter` and reopen **Edit Widgets** |
| Widget shows **"Not running"** | The daemon is down. See above |
| Menu bar shows ⏸ **"Stopped · not detecting"** | Detection was stopped. Click the shield → power menu → **Resume Detection** |
| Daemon won't start after **Quit PyNIDS Completely** | Quitting disables the service. Use **Start PyNIDS…** in the menu bar app, or `sudo launchctl enable system/com.pynids.daemon` then `sudo .venv/bin/pynids daemon restart` |
| "Many SSH connections" alerts while using git | Expected at MEDIUM when your Mac opens lots of SSH connections quickly. Add a suppression rule for the rule/destination if it's noisy |
| Widget numbers look stale | It refreshes every few minutes. Check the "Updated" time, or run `killall NotificationCenter` |
| World map is empty | Run `sudo .venv/bin/pynids geoip download` and restart. The map outline also needs internet access |
| Many **"Unattributed"** connections | Very short-lived connections can close before they're matched. Run `sudo .venv/bin/pynids daemon restart` to make sure the latest attribution code is loaded |
| **Explain with Claude** errors | Invalid key → `sudo .venv/bin/pynids ai set-key`. Rate limit → wait a minute. Also check your credit balance |
| Too many alerts of one kind | Add a suppression rule (see [Configuration](#-configuration)) or raise `notifications.min_severity` |
| `git commit` says *"Author identity unknown"* | `git config --global user.name "…"` and `git config --global user.email "…"` |
| `pynids: command not found` | Activate the venv in this window: `cd ~/NIDS && source .venv/bin/activate` |
| An Investigate card says **Needs an API key** | Add a free key under **Investigate → Sources & API keys** (see [step 8](#8-set-up-the-soc-tools-optional)) |
| A card says **Rate limited** | The free tier's per-minute limit was reached. The card retries by itself when the limit resets |
| crt.sh card **failed (HTTP 502/503)** | crt.sh is often overloaded. Press the card's refresh icon a minute later |
| Email shows **"No headers found"** | You pasted the visible text, not the source. Save or export the raw message (see the walkthrough above) |
| Thunderbird says **"PyNIDS isn't reachable"** | The daemon isn't running (`pynids status`), or the port in the add-on options isn't `8787` |
| Thunderbird says **token is wrong** / HTTP 401 | Copy a fresh token with `pynids mail token` into the add-on options. Reinstalling the daemon creates a new one |
| Dashboard doesn't show the new tabs after updating | `sudo .venv/bin/pynids daemon restart`, then reload the page |

---

## 🧹 Uninstall

```bash
sudo .venv/bin/pynids daemon uninstall                 # stops the service, lifts all blocks
rm -rf ~/Applications/PyNIDS.app                        # menu bar app + widget
sudo rm -rf "/Library/Application Support/PyNIDS" /Library/Logs/PyNIDS   # data, keys, analysed emails, logs
rm -rf ~/.vscode/extensions/pynids.pynids-eml-1.0.0      # VS Code .eml highlighting
```

Remove the Thunderbird add-on from **Add-ons and Themes → PyNIDS Email Analysis → Remove**.

---

## 🧪 For developers

### Keep keys out of git

Run this once in every clone:

```bash
git config core.hooksPath .githooks
```

It turns on two hooks backed by `scripts/check_secrets.py`. `pre-commit` refuses a commit that
adds something shaped like an API key, token or private key, or a file that holds secrets
(`soc-keys.json`, `anthropic-key`, `.env`, `*.pem` …) even with `git add -f`. `pre-push` scans
every commit about to leave the machine, so a commit made with `--no-verify` is still stopped.

```bash
python3 scripts/check_secrets.py --all             # scan every tracked file
python3 scripts/check_secrets.py --range --all     # scan the whole history
```

A deliberate fake (a test fixture) is let through by putting `secret-scan: allow` on its line.

### Tests

See the [validation report](benchmarks/README.md) for live kernel loss, endurance,
labeled IoT-23 traffic, crash recovery and disk exhaustion results. The packaged
detectors missed both Torii scenarios in this evaluation. Use additional sources
of evidence when investigating unusual activity.

```bash
pip install -e ".[dev,all]"
pytest
pytest tests/test_tuning.py               # rule engine, built-in ruleset, flow tracking, DGA, analyst API
pytest tests/test_soc.py tests/test_mail.py   # just the SOC workbench and email analyser
pytest --cov=pynids --cov-report=term-missing
```

The email tests include a corpus of deliberately broken and malicious messages. A
cross-check builds varied messages with Python's own `email` package and asserts that every
part decodes to identical bytes. Investigate sources are tested against recorded responses, so
the suite never needs network access or API keys.

Tests use real protocol test vectors (for example the RFC 9001 QUIC keys) and cover every
detector, the raw-frame decoder, the plain-English guides, pausing detection, the
false-positive regressions above, the API security checks, pf guard rails, and the Claude
request shape.

### Project layout

```
pynids/
├── engine.py            detection pipeline
├── sniffer.py           live capture (raw BPF frames + decoder) / PCAP replay
├── protocols/           HTTP, DNS, TLS (client + server side), QUIC (+ decryption), STUN, SSH, SMTP, DHCP
├── detection/           signature, anomaly, behavioural (incl. DGA), local-network (ARP, DHCP), X-Ray (stealth) detectors
├── rules/               default_rules.yaml: the built-in signature ruleset
├── flow/                connection table: direction, state, per-side counters; stream window for split patterns
├── enrich/              app attribution (psutil + nettop), hostnames, GeoIP
├── host/                code signatures, socket table, launch items, IP dossiers, LAN inventory
├── intel/               threat intel index + live feeds
├── alerts/              alert model, manager, plain-English guide, MITRE catalogue, incidents, outputs (SQLite, JSON, syslog, terminal)
├── response/            pf blocking, macOS notifications
├── ai/                  Explain with Claude, Ask Claude (investigation agent)
├── soc/                 Investigate (indicators, sources, workbench), automatic reputation checks, and mail/ (lossless MIME parser, phishing analysis, evidence store)
├── integrations/        Thunderbird add-on, VS Code .eml grammar
├── service/             daemon, local API, live stats, launchd, PCAP recorder
├── web/dashboard.html   web dashboard (app/: theme, Detections + Flows, Investigate + Email tabs; vendor/: offline map libraries)
├── cli.py, cli_service.py
macos/
├── src/                 SwiftUI menu bar app + WidgetKit widget
├── build.sh             builds both with the Command Line Tools only
└── swiftbar/            alternative SwiftBar menu bar plugin
configs/  rules/  intel/  tests/     (rules/enterprise_rules.yaml links to pynids/rules/default_rules.yaml)
```

### Writing signature rules

The daemon loads the tuned built-in set, `pynids/rules/default_rules.yaml`
(`rules/enterprise_rules.yaml` is a link to it). To retune it without editing that file, create
`rules.yaml` in the PyNIDS data directory. A rule there with the same `id` replaces the built-in
one, and a partial entry changes single settings. Edits are picked up within 30 seconds.

```yaml
rules:
  - {id: SIG-C2-006, enabled: false}       # switch a built-in rule off
  - {id: SIG-POL-001, severity: MEDIUM}    # change one field
  - id: "LOCAL-001"                        # add your own
    description: "SSH from the internet"
    message: "SSH connection attempt from {src_ip}"   # {field} placeholders
    severity: MEDIUM            # LOW | MEDIUM | HIGH | CRITICAL
    confidence: 0.7
    mitre: "T1021.004"
    tags: [ssh, exposed_service]
    match:
      all:
        - {field: tcp.syn, op: eq, value: true}        # the opening SYN only
        - {field: dst_port, op: eq, value: 22}
        - {field: src_scope, op: eq, value: public}
    threshold: {count: 3, seconds: 60, track_by: src_ip}   # optional
    why: "Shown in the alert drawer as the explanation."
    response: "Shown as the first thing to do."
```

**Operators:** `eq`, `ne`, `lt`, `gt`, `lte`, `gte`, `in`, `not_in`, `contains`, `not_contains`,
`startswith`, `endswith`, `regex` (case-insensitive), `cidr`, `exists`. Combine conditions with
`all` / `any` / `not`. Text operators read the payload byte for byte, and `\xNN` in a value is
one raw byte, so `'\xffSMB\x72'` matches binary data.

**Fields**

| Field | Meaning |
|---|---|
| `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `payload_bytes`, `payload_len` | The packet |
| `layer7.http.*`, `layer7.dns.*`, `layer7.tls.*`, `layer7.quic.*`, `layer7.ssh.*`, `layer7.smtp.*`, `layer7.dhcp.*` | Dissected fields, e.g. `layer7.http.uri`, `layer7.http.headers.authorization`, `layer7.dns.query_name`, `layer7.dns.query_type`, `layer7.tls.sni`, `layer7.tls.ja3` |
| `layer7.tls.cert.*`, `layer7.tls.ja3s`, `layer7.tls.negotiated_version` | The server's side of a TLS handshake (certificate up to TLS 1.2): `subject`, `issuer`, `subject_cn`, `san`, `sha256`, `sha1`, `self_signed`, `expired`, `matches_sni` |
| `tcp.syn`, `tcp.synack`, `tcp.fin`, `tcp.rst`, `tcp.null`, `tcp.xmas` | TCP flag tests; `tcp.syn` is a connection attempt (SYN without ACK) |
| `direction` | `outbound`, `inbound`, `local` or `transit` (needs process/host enrichment) |
| `src_scope`, `dst_scope` | `public`, `private`, `loopback`, `link_local` or `multicast` |
| `flow.new`, `flow.packets`, `flow.bytes`, `flow.bytes_out`, `flow.bytes_in`, `flow.duration`, `flow.state` | The connection the packet belongs to |
| `context.app`, `context.remote_host`, `context.country`, `context.signature`, … | Enrichment |

**Thresholds** count matches per `track_by` key (`src_ip` by default, or `dst_ip`, `pair`,
`flow`, `global`) and start over after each alert.

A port number alone is never an attack: match the opening SYN (`tcp.syn`) and say which
direction or address scope makes the connection worth reporting, as the built-in rules do.

Validate a standalone ruleset with `pynids validate my_rules.yaml --type rules`.
The primary file needs a nonempty `rules` list with unique IDs. At startup the daemon
keeps valid rules and reports problems. An invalid override leaves the base rule in place.
During a reload, any validation error rejects the entire edit. Fix the file and save
again to retry. Deleting the optional override file restores the base rules.
`pynids pcap` exits with an error if its rules fail validation.

### Embedding the engine

```python
from pynids.engine import BUILTIN_RULES, DetectionEngine
from pynids.alerts.manager import AlertManager
from pynids.alerts.outputs.json_file import JsonFileOutput
from pynids.enrich import Enricher, HostnameCache, ProcessResolver

mgr = AlertManager(dedup_window=60)
mgr.register_output(JsonFileOutput("alerts.json"))
engine = DetectionEngine(
    config={}, rules_path=str(BUILTIN_RULES), alert_manager=mgr,   # or a list of files, later ones override by id
    enricher=Enricher(processes=ProcessResolver().start(), hostnames=HostnameCache()),
)
alerts = engine.process_packet(meta)   # meta from pynids.sniffer.decode_frame() / packet_to_meta()
engine.flows(limit=50)                 # the connection table, most recent first
engine.rules()                         # loaded rules with hit counts and load problems
```

### MITRE ATT&CK coverage

The **Detections** tab shows this live, by tactic. Names and tactics come from an offline
catalogue ([`pynids/alerts/mitre.py`](pynids/alerts/mitre.py)).

| Tactic | Techniques | Detected by |
|---|---|---|
| Reconnaissance | T1595, T1595.003, T1592.004 | `HttpAttackDetector` (scanner user-agents), `SIG-EXP-008`, `WebRtcLeakDetector` |
| Initial Access | T1190 | `HttpAttackDetector`, `SIG-EXP-*`, `SIG-LAT-006` |
| Execution | T1059.001 / .003 / .004 / .006 / .007, T1569.002 | `SIG-EXE-*`, `SIG-LAT-007`, `HttpAttackDetector` (XSS) |
| Credential Access | T1110, T1187, T1552, T1557, T1557.001 / .002 / .003 | `BruteForceDetector`, `SIG-CRED-*`, `SIG-C2-003`, `ArpSpoofDetector`, `RogueServiceDetector`, `SIG-TLS-003` |
| Discovery | T1046, T1016, T1018, T1083 | `PortScanDetector`, `PingSweepDetector`, `ArpSpoofDetector` (sweeps), `LocalhostProbeDetector`, `SIG-REC-*`, `HttpAttackDetector` |
| Lateral Movement | T1021.001 / .002 / .004 / .005 / .006, T1210 | `SIG-LAT-*`, `SIG-EXP-006` |
| Collection | T1602.001 | `SIG-POL-003` |
| Command and Control | T1071, T1071.001, T1071.004, T1090.003, T1095, T1102, T1105, T1568, T1568.002, T1571, T1572, T1573, T1573.002 | `BeaconingDetector`, `DnsTunnelingDetector`, `DgaDetector`, `DohDetector`, threat intel (addresses, names, JA3, certificates), `SIG-C2-*`, `SIG-TLS-*` |
| Exfiltration | T1041, T1048.003 | `DataExfiltrationDetector`, `SIG-EXF-*` |
| Impact | T1496, T1498, T1498.002 | `AnomalyDetector`, `SIG-C2-009` / `-010` (mining), `SIG-IMP-*` |

---|---|---|
| Active Scanning | T1595 | Signature (scanner user agents) |
| Network Service Discovery | T1046 | `PortScanDetector`, `LocalhostProbeDetector` |
| Brute Force | T1110 | `BruteForceDetector` |
| Exploit Public-Facing Application | T1190 | Signatures + `HttpAttackDetector` |
| Command & Scripting Interpreter | T1059.* | Signatures (reverse shells, PowerShell, Python) |
| Application Layer Protocol: DNS | T1071.004 | `DnsTunnelingDetector`, `DohDetector` |
| Application Layer Protocol: Web | T1071.001 | Signatures, X-Ray detectors |
| Application Layer Protocol (C2) | T1071 | `BeaconingDetector`, `HeartbeatDetector`, `C2Correlator`, threat intel |
| Exfiltration Over C2 Channel | T1041 | `DataExfiltrationDetector` |
| Exfiltration Over Alternative Protocol | T1048.003 | Signature (DNS TXT) |
| Remote Services (SMB / RDP) | T1021.* | Signatures |
| Network Denial of Service | T1498 | `AnomalyDetector` |
| Gather Victim Host Information | T1592.004 | `WebRtcLeakDetector` |

---

## 📄 License

MIT License. See `pyproject.toml`.

**Credits:** IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0) · tracker list by
[Disconnect](https://disconnect.me/trackerprotection) (CC BY-NC-SA 4.0) · threat feeds by
[abuse.ch](https://abuse.ch), [Spamhaus](https://www.spamhaus.org/drop/), and the
[Tor Project](https://www.torproject.org) · packet capture by [Scapy](https://scapy.net).
