# Core Detection hand-off: engine + simulation (HomeGuard SOC v3)

Owner: Core Detection Team Lead. Scope: `engine/**`, `simulation/**`, `data/**`, `rules.yaml`.
The engine follows `docs/CONTRACT.md` §5–§7. Deviations and additions are listed at the end.

## 1. What was built

| Area | Status |
|---|---|
| `ThreatEngine` (contract §6) | Full API is implemented. Legacy methods and attributes still work: `process_packet`, `get_recent_alerts`, `get_top_threats`, `get_threat_type_breakdown`, `get_alerts_in_range`, `get_packets_in_range`, `get_live_stats`, `extract_features`, `load_blocklist`, `_alert_threshold`, `_device_tracker.get_devices()`, `_behavioral.get_profiles()` |
| Storage | One SQLite connection in WAL mode. A batched writer thread stores packets. Alerts, events and incidents are written synchronously. Old `logs.db` files are migrated in place with `ALTER TABLE ADD COLUMN`. |
| SIEM | Every router, system, auth, DHCP, UPnP, firewall and simulation event is normalised and stored. No per-packet events are written. Each alert also writes a `source=detection` event. Search supports a `q` query language. |
| Inventory | Supports the IP table, zones (lan, wan, foreign_private, special), `known_devices`, DHCP leases and a learning period. It detects NEW_DEVICE, ROGUE_DEVICE, ARP spoofing and UNEXPECTED_SUBNET. It also covers risk decay, statuses, blocking and an OUI vendor table. |
| Incidents | Alerts are correlated by attacker and compromised keys inside a 900 s window. Incidents that turn out to be the same attack are merged. Tactics are sorted in MITRE kill-chain order. An incident escalates to CRITICAL when it has ≥3 tactics including Initial Access, C2 or Exfiltration. |
| MITRE | Every threat type has a title, technique, a plain-language description and a home-user recommendation (`engine/mitre.py`). |
| Threat intel | `AsyncIntel` is optional. It is enabled only with a real VirusTotal key or `urlhaus.lookup_enabled: true`. It runs on a bounded, rate-limited background queue and never does per-packet network calls. |
| Blocklist | Exact IPs, CIDR lines, IPv6 and domains are supported. Domains match on label boundaries: `notevil.example` does not match `evil.example`. If feed fetches fail, the engine logs at info level and writes one system event. Startup is not delayed (feeds start after 5 s). |
| Simulation | `SimulationController` (contract §7) provides an 8-device home topology, a realistic baseline and **11 scenarios** (the 10 required plus `router_takeover`). Every scenario is self-validating. Traffic is 100% synthetic, using RFC 5737 addresses and the labelled sample entries in `data/malicious_ips.txt`. |

### Bugs fixed (all 10 from the brief)
1. **Brute-force false positives.** Only new connection attempts are counted (SYN, or a new flagless flow). Reply packets are ignored, and the threshold is 20 per 60 s. Auth failures use their own window: 5 per 300 s.
2. **Alert storm.** Each signal has a dedup key per entity with a 60 s cooldown, measured on packet time. If the top signal is a duplicate, the engine falls back to the next one. Weak signals (<70) never alert alone. Result: 0 alerts across 400k baseline packets.
3. **ARP handling.**
   - The `ip neigh` regex was fixed. The reader falls back from `ip neigh` to `/proc/net/arp` to `arp -an` and never raises.
   - MACs are recorded per asset.
   - ARP packets go only through the spoof logic, so a spoofed reply can't overwrite the gateway's MAC.
4. **Blocklist matching.** CIDR membership uses integer sets per prefix length. Domains match on label suffixes.
5. **Sample blocklist.** The Telegram ranges `91.108.4.0` and `91.108.56.0` were removed. CIDR lines are allowed, and the file header documents the format. Labelled SIMULATION SAMPLES were added.
6. **ThreatIntel** is wired in optionally and asynchronously. URLhaus is never looked up per packet.
7. **GeoIP** looks up the external side of the flow and caches results.
8. **pkt_rate and get_profiles.**
   - `pkt_rate` is a per-host EWMA of pps.
   - `get_profiles` is a dict lookup instead of an O(n) scan.
   - ML training runs off the packet path, in the maintenance thread.
9. **Counters, retention and storage.**
   - `threats_today` resets at local midnight.
   - Retention purge runs hourly (`database.max_log_age_days`) and logs a system event.
   - There is one storage layer: a single connection with WAL and a batched writer.
10. **Severity and timestamps.** CRITICAL severity was added (≥95, `threat_detection.threat_score_critical`). `utcfromtimestamp` was removed; all timestamps are epoch floats.

## 2. Module map

```
engine/
  threat_engine.py   ThreatEngine: pipeline, alert creation, event ingestion, maintenance thread, public API
  netutil.py         cfg_get, resolve_path, NetClassifier (zones/direction), is_reply_packet, port sets
  storage.py         Storage: schema + migration, writer thread, query helpers, state k/v, purge/wipe
  siem.py            SIEM.normalize/store/search + parse_query (q language)
  inventory.py       Inventory: assets, leases, learning, NEW/ROGUE/ARP/UNEXPECTED_SUBNET, risk, OUI
  incidents.py       IncidentManager: correlation, merge, kill-chain ordering, persistence
  behavioral.py      BehavioralAnalyzer: scans, IoT botnet, brute force, DDoS, beaconing, profiles
  dpi.py             DPIEngine: DNS tunnelling, exfiltration
  rules.py           RuleEngine for rules.yaml (ops: == != > >= < <= in not_in contains startswith endswith regex cidr)
  mitre.py           THREATS catalogue, TACTIC_ORDER, describe(), coverage_catalog()
  signals.py         Signal value object
  blocklist.py       Blocklist (IP / CIDR / IPv6 / domain)
  blocklist_updater.py  background feed refresh (failure tolerant)
  threat_intel.py    ThreatIntelService (legacy) + AsyncIntel (queue, rate limit, TTL dedup)
  geoip.py           GeoIPLookup (optional geoip2 + mmdb; disabled cleanly if absent)
  device_tracker.py  OS ARP table readers + legacy DeviceTracker shim
simulation/
  topology.py        devices, internet hosts (RFC 5737), packet/event builders
  baseline.py        BaselineGenerator (weighted activities + periodic IoT/router jobs)
  scenarios.py       Wait, Stage, Scenario, build_all() — 11 scenarios
  controller.py      SimulationController (real-time with speed multiplier, or virtual-clock fast path)
```

## 3. Detection logic and thresholds

The alert threshold is 70. Severity bands: MEDIUM 70–84, HIGH 85–94, CRITICAL ≥95. A packet that raises several strong signal types (each ≥60) gets +3 per extra type. The IsolationForest model trains in the maintenance thread once it has ≥500 samples and retrains at most every 300 s. It is consulted only when an alert is already being raised, as supporting evidence capped at 60.

| Type | Trigger (defaults; config key) | Score |
|---|---|---|
| PORT_SCAN (vertical) | ≥15 distinct ports src→dst in 30 s (`behavioral.port_scan_threshold/window`) | 82+ |
| PORT_SCAN (sweep) | ≥12 hosts on one port in 30 s. Only LAN targets or non-common ports count (`sweep_threshold`). | 80+ |
| BRUTE_FORCE | ≥20 new connection attempts in 60 s to an auth port, **or** ≥5 auth failures in 300 s (packet `auth_result` or syslog `login_failed`) | 82+ / 85+ |
| BRUTE_FORCE_SUCCESS | Auth success after ≥3 failures (one-shot) | 96 |
| ROUTER_BRUTE_FORCE | ≥5 router or admin login failures in 300 s; success after ≥3 failures | 85+ / 96 |
| DDOS_INDICATOR | ≥200 packets in 10 s to one target, plus either ≥20 sources with ≥50% flood-type packets, or one source sending ≥80% SYN or ICMP on ≤5 ports | 88+ |
| C2_BEACONING | Outbound to a non-periodic-service port. Needs ≥6 intervals with mean ≥0.3 s; cv <0.06 (fewer than 10 intervals) or <0.10; and spread (max−min)/mean ≤0.5. | 78–88 |
| DNS_TUNNELING | Label >50 chars (72); high-entropy label (60); ≥15 suspicious subdomains of one base domain in 60 s (86+) | 60–96 |
| DATA_EXFILTRATION | ≥25 MB out to one external host in 120 s **and** ≥5× the inbound volume (`dpi.exfil_*`; `exfil_allowlist`) | 82+ |
| IOT_BOTNET | A LAN device sends Telnet 23/2323 to ≥5 hosts in 60 s | 88+ |
| BLOCKLIST_IP_MATCH / BLOCKLIST_DOMAIN_MATCH | The WAN side of a flow is listed (IP or CIDR) / a DNS query matches a listed domain on a label boundary | 92 / 90 |
| BLOCKED_IP_TRAFFIC | Traffic to or from an IP blocked through `block_ip` | 72 |
| RISKY_SERVICE_PORT | An inbound, non-reply connection to Telnet, RDP, SMB, VNC, DB ports and similar. Dedup is per src→dst, so one alert per host pair, not per port. | 76 (82 Telnet) |
| SUSPICIOUS_PORT | Known malware or backdoor ports | 80 |
| NEW_DEVICE | First sighting of a LAN MAC/IP after the learning period (`inventory.learning_period_seconds`, 300 s), when it is not in `known_devices` | 72 |
| ROGUE_DEVICE | MAC doesn't match its DHCP lease (86), or a cloned MAC of an active device (88) | 86–88 |
| ARP_SPOOFING | IP→MAC binding changes for the gateway (97) or another host (90); one MAC claims ≥3 IPs in 120 s (88) | 88–97 |
| UNEXPECTED_SUBNET | A private address outside `network.home_networks` and `trusted_subnets` | 78 |
| UPNP_PORT_OPENED | A UPnP mapping event; 88 if the port is risky | 74 / 88 |
| Custom rules (`rules.yaml`) | TELNET_ACCESS 70, RDP_EXPOSURE 75, SMB_EXPOSURE 72, METASPLOIT_INDICATOR 90, IRC_C2 80, DATABASE_PORT_EXPOSED 74; contributing-only rules NTP_AMPLIFICATION 60 and ICMP_FLOOD 55 | as listed |
| THREAT_INTEL_MATCH | An AsyncIntel verdict (only when intel is enabled) | from verdict |

## 4. Verification

Check scripts live in `/tmp/hgchk/`. Every run used a temp DB under `/tmp`.

| Check | Result |
|---|---|
| (a) Baseline false positives | Fast path: 3,000 packets at rate 8 and 3,000 at rate 40 gave **0 alerts**. Long run: 10 seeds × 40,000 packets (5,000 virtual s each) gave **0 alerts in 400k packets**, and the model trained. Real time: 6,254 packets at 250 pkt/s gave **0 alerts**. |
| (b) Scenarios, fast path | **All 11 detect everything expected**, with no missing detections and 0 baseline alerts beforehand. `apt_kill_chain` produces **one** CRITICAL incident, "Multi-stage attack (6 ATT&CK tactics) — 203.0.113.50", with tactics Reconnaissance → Initial Access → Credential Access → Lateral Movement → Command and Control → Exfiltration. |
| (b) Scenarios, real time | All 11 scenarios detect everything expected at speed 10. `c2_beacon` and `apt_kill_chain` also pass at speed 50, and `c2_beacon` at speed 1 (39 s). Narrations, the busy error, `stop_scenario` and `last_run` all work. |
| (c) Throughput | `process_packet` handled **≈18,000–23,000 pkt/s** (20,000 varied packets in 0.85–1.10 s, all stored). The random stress traffic is deliberately unrealistic (≈5k pkt/s at the NAS plus random port sweeps), so it raised 7 alerts: these are true positives for that traffic, not baseline noise. The DDoS scenario (thousands of packets) ran in 0.3–0.9 s. |
| (d) `search_events` | All work: `severity>=high`, `src_ip:192.168.1.*`, `"DHCPACK"`, `-source:router`, `ip:192.168.1.20 port:22`, `category:dhcp action:lease`, `source:detection BRUTE_FORCE` (free text also matches tags), `tag:T1110`, `port>=1024 protocol:udp`. |
| (e) Migration | A copy of the old `logs.db` migrated: the alerts table went from 11 to 22 columns, `events`, `incidents`, `assets` and `state` were created, and all 73 old alerts are readable through the legacy getters. |
| (f) Feeds failing | With `auto_update: true` and every feed blocked (proxy 403), startup took 0.02 s. Three info-level lines were logged, one system event was written ("Blocklist feeds unreachable — using the local blocklist"), and packet processing continued. |
| Other | All of these behave correctly: `reset()` (alerts, incidents and IP table empty; the simulator re-seeds the topology on the next run), `shutdown()` (idempotent, no lingering non-daemon threads), `block_ip` → BLOCKED_IP_TRAFFIC, `set_ip_status` validation, `get_mitre_coverage`, `get_rules` (28), `reload_rules` → `{count, errors}`, `get_ip_detail`, the ARP parsers, Blocklist CIDR and label boundaries, and the pcap-handler row fields. |

## 5. Known gaps and trade-offs
- **Beaconing vs. IoT heartbeats.** The strict small-sample test (≥6 intervals, cv <0.06) prevents false positives from thermostats and cameras. The cost is that very jittery malware (>10% jitter) is missed until it has ≥10 samples. Scenario check-ins use `Wait(..., min_real=0.6)` so their spacing stays measurable at high speeds.
- **Exfiltration.** The 25 MB / 5× ratio test can fire on a large cloud backup. Add the backup host to `dpi.exfil_allowlist`.
- **Live mode limits.** ARP spoofing, ROGUE_DEVICE and NEW_DEVICE need ARP packets or router DHCP events. Plain IP captures give only IP-level detections.
- **GeoIP** is disabled unless `geoip2` and `data/GeoLite2-City.mmdb` are present. The engine reports `geoip_available: false`.
- **Async delivery.** Callbacks run on a dispatcher thread. In tests or scripts, call `engine.flush()` before reading results.
- **Rule overlap.** A port scan of risky ports also raises the custom rules (TELNET_ACCESS, SMB_EXPOSURE, …) once each, by design: each rule names a specific exposure. All of them land in the same incident.
- **DDoS attribution.** `src_ip` on a DDOS_INDICATOR alert is the top talker. The incident key is the victim.

## 6. Notes for back-end
- **Construction.** `engine = ThreatEngine(config, alert_callback=, event_callback=, incident_callback=)`, then `sim = SimulationController(engine, config, narrate_callback=)`. Call `sim.stop_scenario()` and `sim.stop_baseline()` before `engine.reset()`. Shut down in the order `sim.shutdown()`, then `engine.shutdown()`.
- **New config keys, all optional with defaults:**
  - `network.home_networks` (default `[192.168.1.0/24]`), `network.gateway` (default `.1`), `network.trusted_subnets`, `network.simulate`
  - `known_devices` (list of `{ip, mac, name, type}`)
  - `inventory.learning_period_seconds` (300), `inventory.risk_half_life_seconds` (1800), `inventory.max_wan_assets` (1000), `inventory.active_window_seconds` (300)
  - `incidents.window_seconds` (900)
  - `simulation.seed`, `simulation.baseline_rate` (8)
  - `behavioral.*` and `dpi.exfil_*` (table above)
  - `urlhaus.lookup_enabled` (false)
  - `threat_detection.threat_score_critical` (95)
  - `blocklist.initial_delay_seconds` (5)
- **Event input for `ingest_event`.**
  - Common fields: `{source, category, action, severity, message, src_ip, dst_ip, src_port, dst_port, protocol, tags, data}`.
  - DHCP lease: `category="dhcp", action="lease"|"renew"|"ack"` (or `"release"`/`"expire"`), `data={ip, mac, hostname, lease_seconds}`. `data.ip` may be omitted; the leased IP is then taken from `dst_ip`.
  - Auth: `category="auth", action="login_failed"|"login_success", data={user, service}`. The target is `dst_ip`, or the router when `source="router"` or `service` is `admin`/`web_admin`.
  - UPnP: any action containing `upnp`, or a `upnp` tag, with `data={external_port, internal_ip, internal_port, protocol}`.
  - ARP change: `category="arp", action="mac_changed"|"conflict", data={ip, old_mac, new_mac}`.
- **Stats units.** `get_live_stats().bps` is **bits**/s. `get_recent_packets()` returns newest first.
- **Extra engine methods:** `flush()`, `register_device()`, `end_learning()`, `set_simulation_active()`, the `epoch` property (bumped by `reset`), `mode`, `purge_old_records()`.
- **Extra simulator methods:** `run_scenario_fast(id)` (synchronous, virtual clock; useful for tests) and `run_baseline_burst(n, rate)`.
- **`run_scenario` return value.** It returns `duration_s` as **wall seconds at the requested speed**. Beacon waits have a 0.6 s floor, so runs at speed ≥10 take a few seconds longer than that estimate. `run_scenario` raises `ValueError` if the id is unknown or a scenario is already running; map that to 404 or 409.

## 7. Notes for front-end
- **Narrations.** `narrate_callback` receives dicts with `kind` = `start` | `stage` | `done` | `stopped` | `state`.
  - Each narration carries `scenario_id`, `run_id`, `stage_index` (-1 for start), `stages_total`, `title`, `detail`, `ts` and `expected_detections`. Progress (0–1) is in `sim.status().scenario.progress`.
  - `done` adds `result: {detected, missing, alert_ids, incident_ids}`.
  - `state` carries `status` (the same object as `sim.status()`).
  - Narrations are also stored as SIEM events (`source:simulation category:scenario`).
- **`sim.status()`** returns `{baseline:{enabled, rate, packets_sent, events_sent}, scenario: <running run or null>, last_run: {..., expected_detections, detected, missing, all_detections, alert_ids, incident_ids}}`.
- **Alerts** carry `title`, `description` and `recommendation` in plain language, plus `mitre {tactic, technique, id}`, a `signals` list, `incident_id`, and `geo_country`/`geo_city` (empty when GeoIP is off).
- **Incidents** carry `timeline` (`kind`: alert, status, note, response, merge), `tactics` (kill-chain order), `summary`, and `merged_into` (set on incidents folded into another; those show as resolved).
- **`get_risk_summary()`** returns `{score, level, drivers[]}`, and the drivers are human-readable.

## 8. Contract deviations and additions
- **Extra threat types:** BRUTE_FORCE_SUCCESS, THREAT_INTEL_MATCH, BLOCKED_IP_TRAFFIC, plus the custom rule types from `rules.yaml`. All are in `get_mitre_coverage()`.
- **Extra `get_live_stats` fields:** `assets_lan`, `learning`, `learning_remaining_s`, `intel`, `version`.
- **`get_ip_detail`** also returns `incidents`.
- **`reload_rules()`** returns `{count, errors}`. A broken file keeps the old rules.
- **Severity filters** accept a list or `"HIGH+"`.
- **Bonus scenario `router_takeover`:** a router admin brute force followed by a malicious UPnP mapping.
- **Incident merge:** when one alert links two active incidents, the older incident absorbs the newer one. The newer one is marked resolved with `merged_into`.

## 9. Requests for other teams
- **Testing:** the checks in `/tmp/hgchk/*.py` (`common.py`, `baseline.py`, `baseline_long.py`, `scenarios_fast.py`, `verify_rest.py`) can be ported into `tests/`. `run_scenario_fast` makes scenario tests deterministic and quick (<0.3 s each).
- **Back-end:** `config.yaml` may add `network.home_networks`, `known_devices` and `inventory.learning_period_seconds`. None are required, since all have defaults.
- **Back-end:** `dashboard/server.py` still calls `_engine._device_tracker.get_devices()` and `_engine._behavioral.get_profiles()`. Both shims work, but `get_ip_table()` and `get_behavioral_profiles()` are the supported calls.
