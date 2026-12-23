# Threat_Detection_System: repository report and v3 delivery

**Branch:** `homeguard-soc-v3` (main is untouched; nothing has been merged)
**Baseline audited:** `main` at commit 5213f09 ("HomeGuard v2")
**Date:** 23 December 2026

## 1. Summary

The v2 code on `main` looked complete but its core promise did not work: **alerts were detected but never reached the dashboard**, the live connection dropped every 30 seconds, and normal traffic produced an alert storm (53 alerts in 22 seconds of simulated traffic). Blocklist range matching, MAC tracking, threat-intel lookups and data retention were also broken, and the server was open to any website and any device on the LAN.

v3 rebuilds the system as **HomeGuard SOC**, a small home security operations centre:

- a detection engine with 19 threat types, MITRE ATT&CK mapping and incident correlation,
- a full IP table (inventory) that knows which devices belong on the network and flags rogue, new and spoofed ones,
- a SIEM-style event store with a search language,
- router log intake over syslog,
- a built-in attack simulator with 11 scenarios that run in real time against the real engine,
- a nine-view interactive console, an HTML incident report and an offline single-file demo,
- an automated test suite of about 390 tests with a GitHub Actions workflow.

Every number in this report comes from a run, not from reading code, unless it says otherwise.

| Measure | v2 (main) | v3 (this branch) |
|---|---|---|
| Alerts shown live in the dashboard | 0 of 53 | all; verified over a real WebSocket |
| False alarms on normal traffic | 53 per 227 packets | 0 in 400,000 packets (10 seeds) |
| Throughput | one DB connection and commit per packet | about 20,000 packets/s (7,400/s with spoofed random sources) |
| Attack scenarios detected | none built in | 11 of 11 |
| Automated tests | none | 390 passing |

## 2. What was wrong on main (before)

Each item was confirmed by running the original code unless marked "read".

### Broken core functions
1. **Live alerts never broadcast.** The alert callback ran on a worker thread and called `asyncio.get_event_loop()`, which fails there. Over 12 seconds, 53 alerts fired and 0 reached the WebSocket.
2. **Connection dropped every 30 seconds.** The server closed sockets that sent nothing for 30 s; the browser never sends, so it reconnected in a loop and duplicated the feed.
3. **Alert storm.** Brute force counted every packet from a source, and the simulator picked "malicious" ports at random: 53 alerts per 227 packets.
4. **No MAC addresses recorded.** The ARP regex never matched `ip neigh` output.
5. **Blocklist ranges never matched.** CIDR ranges were stored as their first address only; domain matching had no label boundary (`evil.com` matched `notevil.com`); the list also blocked Telegram's ranges.
6. **Threat intelligence never used.** The VirusTotal/URLhaus service was never called. GeoIP looked up only the destination.
7. **Wrong statistics.** The packet-rate feature was wrong, "threats today" never reset, and profile lookups were linear per packet.
8. **Database never trimmed and slow.** Retention was never enforced, and every packet opened a new SQLite connection and committed.

### Security problems
9. CORS allowed any origin, the server bound to 0.0.0.0 with login off, and the WebSocket had no auth.
10. The session token was a constant derived from a default secret, and logout did not revoke it.
11. The UI inserted alert text with `innerHTML` unescaped (stored XSS from packet data), hard-coded `ws://`, loaded Chart.js from a CDN, and sent PCAP times in UTC.

### Hygiene
12. Deprecated `utcfromtimestamp`, an unused `pyshark` dependency, and a notifier with its own DB lock.

## 3. What v3 delivers (after)

### Detection engine (`engine/`)
- **Signals and scoring:** every detector emits named signals with scores; an alert fires at 70+, severity bands at 70/85/95, with a 60 s per-target cooldown and exponential back-off for repeating beacons.
- **Detectors:** port scans (vertical and sweep), brute force (SYN rate, failed logins, success after failures), DDoS (single source and distributed), C2 beaconing with jitter tolerance, DNS tunnelling, data exfiltration, risky exposed services (Telnet, SMB, RDP, databases), blocklist IP and domain hits, threat-intel matches, blocked-IP traffic, ML anomalies (IsolationForest), and custom YAML rules.
- **IP table (inventory):** every address with zone (LAN, WAN, foreign private), MAC, vendor, device type, hostname, DHCP lease, traffic counters, a 0–100 risk score that decays over time, status (trusted, suspicious, malicious, blocked) and flags. A learning period marks the devices that belong; after it, **new devices, rogue devices (lease/MAC mismatch), gateway ARP spoofing and unexpected subnets** raise alerts.
- **SIEM store:** every packet summary, alert, router log line and system action is an event, searchable with queries such as `severity:high ip:192.168.1.20 -source:router "failed login"`.
- **Incidents:** related alerts within 15 minutes join one incident, ordered by MITRE ATT&CK tactic, escalated to CRITICAL when an attack spans several stages.
- **Router intake:** syslog from the router (dnsmasq, dropbear, sshd, hostapd, miniupnpd, iptables) becomes events, DHCP leases and router brute-force alerts.

### Attack simulator (`simulation/`)
A synthetic home network (router, laptops, phones, TV, camera, NAS, smart speaker) with benign background traffic, plus 11 scenarios that feed the real engine in real time at a chosen speed. **Nothing is sent on any network**; external addresses are RFC 5737 documentation ranges or labelled sample blocklist entries.

The flagship `apt_kill_chain` scenario produces 10 alerts that the engine joins into **one CRITICAL incident with six stages in order**: Reconnaissance → Initial Access → Credential Access → Lateral Movement → Command and Control → Exfiltration.

### Server (`dashboard/server.py`, `run.py`)
- REST API for stats, IP table, alerts, incidents, SIEM search, exports (CSV/JSON), PCAP import/export, MITRE catalogue, rules, simulation control and an HTML report; WebSocket feed with snapshot, stats, packets, alerts, incidents, simulation narration and topology.
- Security: login with bcrypt, signed server-side sessions revoked on logout, per-client and global login rate limits, Host allow-list against DNS rebinding, cross-origin write block, strict CSP, body size caps, and a refusal to listen on the LAN while login is off.
- Demo and live data are kept in separate databases (`logs-sim.db`, `logs.db`).

### Console (`dashboard/static/`)
Nine views (Overview, Traffic, IP table, Alerts, Incidents, Logs, Router, Simulation, Settings), an animated network map that lights up attackers and victims, a live risk gauge, alert toasts with optional sound, an IP side drawer with block/trust actions, a guided "watch an attack" flow, and no external scripts or styles. Every value from the network is inserted as text, never as HTML.

### Extras
- Self-contained HTML incident report (`/api/report`).
- Offline single-file demo (`python tools/build_demo.py`) that replays a recorded attack in the real console with no server.

## 4. How the work was organised

You asked for a hierarchy of agents. The work was done by Claude agents in these roles, coordinated through a written interface contract (`docs/CONTRACT.md`) and a hand-off note per team (`docs/handoffs/`):

| Role | Owned | Did |
|---|---|---|
| Engineering Manager | contract, README, this report, integration, commits | audited main, wrote the contract, assigned ownership, ran the independent end-to-end check, integrated the last cross-team pieces |
| Core Detection Team Lead | `engine/`, `simulation/` | rebuilt detection, inventory, SIEM store, incidents, simulator; fix round 2 |
| Back-end Team Lead | server, auth, report, agent, notifier, `run.py` | API, WebSocket, auth, syslog, PCAP; fix round 2 |
| Front-end Team Lead | `dashboard/static/`, HTML pages, demo tools | the console, replay mode, offline demo, jsdom harness |
| Testing Team Lead (QA) | `tests/`, CI | built the test suite and validated each team against the contract |
| Principal Engineer / Security Reviewer | read-only | reviewed the whole diff and attacked the running app |

To be plain about it: each lead was a single agent; there were no separate senior or junior agents under them. Validation followed the hierarchy: QA and the reviewer checked every team, the leads fixed their own findings in a second round, and the manager re-ran everything at the end.

### Review findings and fix round 2
QA filed 6 bugs; the security reviewer filed 23 findings, mostly about running on a real home network. All high and medium items were fixed:

| Finding | Before | After |
|---|---|---|
| Syslog regex freeze (one crafted 8 KB line) | about 88 s with the whole server frozen | 0.4 ms |
| Demo data leaking into live mode | first real ARP raised a CRITICAL false alarm | separate databases; live start ignores simulator devices |
| Spoofed private sources | 1,500 alerts and incidents per 1,500 packets; 20k packets took 231 s | 2 alerts; 20k packets in 1.8 s |
| IPv6 multicast (SSDP) | 20 "internet access" alerts in 11 minutes | 0 |
| VPN keepalives and camera polling as C2 beacons | repeating HIGH alerts | 0 |
| Wi-Fi extender as ARP spoofing | HIGH alert | none; a `bridge` flag is available |
| Login lockout race | 40 parallel guesses all checked | 5 checked, 35 refused |
| Unbounded login body | 400 MB buffered before auth | refused at once (413) |
| "Reset demo" in live mode | wiped all evidence | refused (409) and hidden |
| Webhook URLs (secrets) in logs | logged on failure | redacted |
| URLhaus feed blocking github.com and other shared hosts | possible (read) | only IPs taken from that feed; shared hosts never blocked |
| Learning restarted on every restart | rogue device could hide after a restart | learning runs once per database |

## 5. Test results

Run on this branch with `pytest -q`:

- **390 passed, 0 failed, 0 known-bug markers left, about 70 s.**
- Areas: unit tests for every module, all 11 scenarios plus baseline and throughput, every REST endpoint and error code, WebSocket, auth over HTTP and WebSocket, one end-to-end test against a real uvicorn server, and front-end checks.
- Front-end jsdom harness: 129 of 129 checks in replay mode, 35 of 35 against a live server.
- Manager's independent check: started `run.py` with `apt_kill_chain` at speed 20 on a fresh database; the REST endpoints and the report returned 200, alerts arrived over the WebSocket while the attack ran, and the result was one CRITICAL incident with six ATT&CK tactics in order.

## 6. Known gaps and limits

- **No real-browser visual check.** The console was tested with a DOM harness (jsdom) and against the live server, but not rendered in a real browser here; layout, animation and sound need a look on your machine.
- **Live capture was not run on a real network** (not possible in the sandbox). Live-mode logic is tested with synthetic packets, including the false-positive cases the reviewer found.
- Blocklist feeds (abuse.ch, Spamhaus) could not be fetched from the sandbox; feed parsing is tested with sample data and a failing feed causes no startup delay.
- GeoIP needs the free MaxMind database file; without it, countries are blank.
- Lower-priority review items left for later: event-loop serialisation is improved but not measurably faster; notifications for the very last alerts can be dropped at shutdown; the replay inside the offline demo was recorded before fix round 2 (it still plays correctly).

## 7. How to run

See `README.md`. In short: `pip install -r requirements.txt`, then `python run.py --scenario apt_kill_chain --speed 5` and open http://127.0.0.1:8000. Tests: `pytest -q`.
