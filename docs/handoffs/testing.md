# Testing hand-off: automated suite and validation (HomeGuard SOC v3)

Owner: Testing Team Lead (QA). Scope: `tests/**`, `pytest.ini`, `.github/workflows/tests.yml` and this file.
No product code was changed. Every defect found is kept as a test marked `xfail(strict=True, reason="BUG-n: …")`.
When a fix lands, the test turns XPASS, and strict mode then fails the run until someone removes the marker.

## 1. How to run

```
pytest -q                      # from the repo root; ~61 s, offline
pytest -q -m "not slow"        # skips the jsdom harness and the perf/baseline checks (~30 s)
pytest -q tests/unit           # fast unit layer (~5 s)
```

- **Front-end harness:** the jsdom step looks for `node` on `PATH` (or `$HG_NODE`, or `/opt/node22/bin/node`). It loads jsdom from `$HG_JSDOM_PATH`, `/tmp/fe-test/node_modules` or `./node_modules`. If either is missing, those tests are skipped.
- **CI:** `.github/workflows/tests.yml` runs on ubuntu-latest with Python 3.12 and Node 22. It runs `pip install -r requirements.txt pytest httpx`, installs `jsdom@24` into `$RUNNER_TEMP`, then runs `pytest -q`.
- **Python 3.12 check:** that exact path was reproduced locally in a fresh 3.12 venv built from `requirements.txt`. Result: 283 passed, 6 xfailed in 61.9 s. The same run on 3.13 has 302 tests, because tests were added afterwards.

### Isolation guarantees (`tests/conftest.py`)
- `config.yaml` is loaded, then overridden for every test:
  - temp DB under `tmp_path`;
  - `blocklist.auto_update: false`;
  - notifications, email, webhooks and desktop off;
  - VirusTotal and URLhaus off;
  - GeoIP off, syslog off;
  - no `logging.log_file`;
  - `simulation.autostart_baseline: false`;
  - `simulation.seed: 7`;
  - `inventory.learning_period_seconds: 0`.
- Other isolation rules:
  - Engines, simulators and TestClients are shut down in fixture teardown.
  - The e2e uvicorn subprocess is terminated in `finally`, and killed if it does not stop.
  - Webhooks and SMTP are monkeypatched.
  - Traffic is synthetic dicts or scapy objects; nothing is sent on the network.
- Verified after a full run: `logs.db` and `homeguard.log` in the repo are unchanged (same mtime and size), and no uvicorn or serve process is left running.

## 2. Test inventory (302 tests)

| Area | File(s) | Tests | What it covers |
|---|---|---|---|
| Blocklist | `unit/test_blocklist.py` | 8 | exact IP, CIDR (v4), IPv6 exact/range, /32 collapse, label-boundary domains, file parsing with comments, missing file, Telegram ranges gone, engine IP and domain hits |
| Rules engine | `unit/test_rules.py` | 23 | all 13 operators, case-insensitive string fields, absent field, AND/OR/disabled, bad operator reported, broken file keeps old rules, repo `rules.yaml` loads, `reload_rules()` shape |
| DPI | `unit/test_dpi.py` | 10 | normal lookups clean, long label, high-entropy label only a supporting signal, tunnelling volume ≥86, DNS responses ignored, exfil threshold + 5× ratio, ratio suppression, allowlist, window expiry |
| Behavioural | `unit/test_behavioral.py` | 26 | reply heuristic, vertical scan, sweep, below threshold, browsing ≠ sweep, window expiry, **no false positive on reply packets / established SSH**, SYN-rate and auth-fail brute force, success-after-failures, single-source SYN flood, distributed UDP flood, big download ≠ DDoS, beaconing regular / ±4 % jitter / ±40 % jitter rejected / NTP ignored / too few check-ins, IoT Telnet spread, profiles |
| Inventory | `unit/test_inventory.py` | 13 | learning period → learned, then NEW_DEVICE; known_devices; DHCP lease → expected; lease MAC mismatch → ROGUE_DEVICE; gateway ARP spoof (CRITICAL, gateway MAC not overwritten); UNEXPECTED_SUBNET + trusted_subnets; block → BLOCKED_IP_TRAFFIC + `action=blocked`, unblock; block persists across restart; status validation; risk capped at 100, half-life exact, decays to ~0, clock skew; ip detail; asset fields (§4) |
| SIEM | `unit/test_siem.py` | 23 | ingest normalisation, 16 query cases (all contract and hand-off examples plus case, quotes, LIKE-wildcard escaping, unknown prefixes), negation with NULL (BUG-2), SQL injection inert, source/severity/time filters, paging and order, derived ROUTER_BRUTE_FORCE and UPNP alerts |
| Incidents + MITRE | `unit/test_incidents_mitre.py` | 11 | same attacker within window → one incident, outside the window → new, different attackers separate, merge (oldest survives, `merged_into`), kill-chain order + CRITICAL escalation, status/note/validation, persistence, packet-time window (BUG-3), **catalogue completeness: every one of the 19 threat types the engine source can emit has title, recommendation, valid tactic, T-id**, describe() safety, coverage includes all custom rule types |
| Alert pipeline | `unit/test_alerting.py` | 6 | severity bands at 70/85/95, dedup cooldown on packet time (suppress < 60 s, re-alert after), no alert storm (2,000-packet scan → ≤15 alerts), signals list sorted, a detection event per alert, weak signal alone never alerts, callbacks fire |
| Storage migration | `unit/test_storage_migration.py` | 3 | v2 schema from `git show 5213f09:engine/threat_engine.py` init_db, with 7 alerts and 20 packets, opened by v3: columns and tables added, legacy getters work, new alerts after migration, reopening is idempotent |
| Syslog | `unit/test_syslog.py` | 19 | 10 line types (dnsmasq ACK/RELEASE, iptables DROP, dropbear, sshd fail/accept, hostapd, miniupnpd, RFC 5424, generic), blank input, bytes/garbage/100 kB line, PRI split, NUL datagram (BUG-4), syslog → engine ROUTER_BRUTE_FORCE + lease |
| Packet extractor / PCAP | `unit/test_packet_capture.py` | 11 | scapy Ether/IP/TCP SYN fields + MACs + app hint, 5 flag strings, UDP DNS qname, ARP is-at / who-has, ICMP, IPv6, non-IP frame, pcap build → import → engine |
| Notifier | `unit/test_notifier.py` | 7 | severity order, per-endpoint min severity (slack 3, teams 3, discord 2, generic 1), placeholder URLs dropped, simulated alerts skipped unless `notify_simulated`, non-blocking (5 alerts in < 0.2 s with a 0.5 s webhook), placeholder email disables, payload shapes for all 4 webhook types, email hourly cap |
| Auth tokens | `unit/test_auth.py` | 8 | password check edge cases, create/verify/revoke, tampered/garbage/foreign-secret tokens, TTL expiry, session cap 3 → oldest evicted, lockout per IP and window expiry, placeholder secret is replaced per process, auth off |
| Config | `unit/test_config.py` | 12 | every key in 10 config sections is read by code, dead dpi/pcap keys (BUG-6), no real secrets / loopback default |
| Entry points | `unit/test_entrypoints.py` | 4 | `run.py` refuses 0.0.0.0 without auth (exit 2), `--scenario` + `--live` refused, `--list-scenarios`, importing `dashboard.server` starts 0 threads |
| **Unit total** | | **184** | |
| Scenarios | `scenarios/test_scenarios.py` | 17 | the 10 required ids exist and their metadata is complete; **all 11 scenarios** (after a 400-packet baseline that must raise 0 alerts) raise every expected detection, checked independently from the alerts (`threat_type` ∪ `signals`), and every alert has §3 fields, a valid band, an incident and signals; narration stored as SIEM events; **apt_kill_chain → exactly one multi-tactic incident, CRITICAL, tactics in kill-chain order**; unknown/busy → ValueError; narration callback shape; topology; all external IPs are RFC 5737 or sample-blocklist entries |
| Baseline / perf | `scenarios/test_baseline_perf.py` | 9 | 6,000 baseline packets → ≤2 alerts; real-time baseline thread; **process_packet throughput ≥2,000 pkt/s** (realistic 20k-packet mix); 4-thread safety; malformed packets; contract §1 engine fields + direction; `get_live_stats`/risk/series/protocols/talkers shapes; `reset()`; idempotent shutdown, no stray threads |
| REST API | `api/test_api.py` | 51 | every §8 endpoint shape; 11 × 400 validation; 4 × bad IP 400; unknown IP 404; IPv6 path; block/unblock/status round trip + response events; leases; alerts + severity filters + 404/400; incidents CRUD + 400/404; events search/paging; CSV/JSON export headers, `X-Total-Count`, formula neutralising; MITRE/rules/topology/sim; sim run 200 → busy 409 → stop, unknown 404, bad speed 400; run to completion over the API; baseline toggle; reset clears data; **report HTML escapes an injected hostname, CSP `default-src 'none'`**; config has no secrets; 7 legacy endpoints; pages and static; security headers; cross-origin POST 403 (incl. `Origin: null`); Host allow-list 400; PCAP import/export, 413 (multipart + raw), garbage 400; live mode → sim 409, inventory topology, `capture_error` event; huge ids (BUG-5); no 500s on odd queries; block-from-incident timeline + contained |
| Auth over HTTP/WS | `api/test_auth_api.py` | 7 | 401 on API and legacy routes, 302 → /login, static public, docs 401; WS 4401 without cookie; form login (bad → `?error=1`, `next=//evil` refused), cookie flags, logout revokes the token server-side and for WS; JSON lockout `[401×5, 429]`, 429 even with the right password, `Retry-After`, `retry_after`; per-IP; dashboard brute force → BRUTE_FORCE alert from the real client IP; open socket closed 4401 on logout |
| WebSocket | `api/test_websocket.py` | 8 | snapshot fields and caps (≤30 / ≤20 / ≤50); ping → pong; garbage frames don't kill the socket; stats tick; **alert + incident + sim + event after running a scenario**; packets batches ≤60 newest last; IP action → `response` + `ips`; cross-origin WS rejected |
| End-to-end | `e2e/test_live_server.py` | 1 | real `uvicorn dashboard.server:app` subprocess on a free 127.0.0.1 port with `HOMEGUARD_CONFIG` → real `websockets` client: snapshot, POST `port_scan` at speed 20, alerts/incident/sim/stats arrive over WS, ping/pong, REST agrees, `/` serves HTML; process terminated |
| Front-end | `frontend/test_frontend.py` | 25 | `node --check` on all 15 `static/js` files; index/login have no external src/href/@import and no inline `on*`; CSS/JS load nothing remote; no eval/`new Function`/string timers; **`api.js` is the only module with fetch/WebSocket**; `wss:` follows page scheme; sound off by default; no inline script in index; **`tools/fe_harness.js` replay run (129 checks) must report 0 failed** |
| **Total** | | **302** | |

## 3. Full run result

Command: `pytest -q`, run from the repo root (Python 3.13.18, 4 cores):

```
295 passed, 7 xfailed in 60.92s
```

- The 7 xfailed tests are 6 bugs. BUG-5 is parametrised over two endpoints.
- Slowest tests:
  - `test_fe_harness_replay`: 27.4 s (the harness itself takes about 28 s).
  - Throughput: 2.0 s.
  - Real-time baseline: 1.5 s.
  - E2E: 0.8 s.
- Without node and jsdom, the front-end harness and the `node --check` tests are skipped, and the run takes about 33 s.
- Fresh Python 3.12 venv built from `requirements.txt` (the CI path): **283 passed, 6 xfailed in 61.9 s.** That run predates the last 19 tests.

Extra validation runs, outside the suite (too slow for the default run):

| Check | Result |
|---|---|
| Baseline, 5 seeds (1, 2, 3, 42, random) × 20,000 packets each | **0 alerts in 100,000 packets**, model trained every time |
| Every scenario in **real time at speed 10** with a 20 pkt/s baseline running | **11/11 completed, nothing missing.** Durations 2.2–9.4 s. apt_kill_chain: 10 alerts, 1 multi-tactic incident |
| `tools/fe_harness.js --live` against `tools/serve_temp.py` (real server, temp DB) | **35 passed, 0 failed.** Server stopped by PID afterwards |
| Robustness probe: 34 odd GETs and 21 odd POSTs (bad numbers, NaN/Infinity, empty bodies, wrong types) | No 500s except BUG-5 |

## 4. Per-team verdicts

### Core detection: **PASS, with 3 bugs (1 medium, 1 medium-for-PCAP, 1 low)**

Verified against contract §1, §5–§7 and §11 and the core hand-off:
- **Headline numbers re-checked.**
  - Baseline: 0 alerts in 100k packets. The hand-off claimed 0 in 400k; my sample agrees.
  - Throughput: **27,470 pkt/s** on a realistic mix. The hand-off claimed 18–23k on a stress mix; the contract asks for ≥2,000.
  - Scenarios: all 11 detect everything expected, on both the fast path and in real time.
  - apt_kill_chain: one CRITICAL incident, "Multi-stage attack (6 ATT&CK tactics)", with tactics Reconnaissance → Initial Access → Credential Access → Lateral Movement → Command and Control → Exfiltration.
- **Every detector in the hand-off table fires at its documented threshold and stays quiet below it.** Reply packets, established sessions and large downloads produce no PORT_SCAN, BRUTE_FORCE or DDOS_INDICATOR.
- **Blocklist:** CIDR, IPv6 and label-boundary matching are correct, and the Telegram ranges are removed.
- **Migration:** the real v2 schema migrates in place and legacy getters work.
- **MITRE catalogue:** complete for all 19 threat types the engine source emits, plus every custom rule type.
- **Other engine behaviour:** dedup cooldown runs on packet time, `reset()`/epoch work, shutdown is idempotent, and process_packet is thread-safe.

Did not match:
- **BUG-1:** packet `auth_result` is dead on data packets.
- **BUG-2:** negated q-terms hide rows where the field is NULL.
- **BUG-3:** the incident window runs on wall-clock time.
- **Interface wrinkle (documented, not a bug):** `get_rules()` returns 28 entries (20 built-in + 8 custom), but `reload_rules()["count"]` counts only the 8 custom rules. The UI should not compare the two.

### Back-end: **PASS, with 2 low bugs (plus a config issue shared with core)**

Verified against contract §8–§9 and the back-end hand-off:
- **Endpoints:** every §8 endpoint and every legacy endpoint returns the documented shape.
- **Errors:** errors are `{"error": …}` with 400 (not 422, as documented), 401, 403, 404, 409, 413 and 429.
- **Export:**
  - CSV/JSON export have `attachment` disposition and `X-Total-Count`.
  - CSV formulas are neutralised.
- **Report:** the HTML is self-contained, escapes a `<script>`/`<img onerror>` hostname, and has CSP `default-src 'none'`.
- **Reset:** clears alerts, incidents and stats.
- **IP actions and incidents:** block/unblock/status round-trip and are recorded as response events. A block adds a response entry to the incident timeline.
- **Request guards:** Origin/CSRF guard (including `Origin: null`) and the Host allow-list work.
- **Auth:**
  - Cookie flags are correct.
  - Logout revokes the session server-side, and an open WebSocket is closed with 4401.
  - JSON lockout is `[401×5, 429]` with `Retry-After`.
  - `next=//evil` is refused.
  - Dashboard brute force produces a BRUTE_FORCE alert from the real client IP.
- **WebSocket:**
  - snapshot, stats, packets (≤60, newest last), ips, alert, incident, event, sim, response and pong are all delivered.
  - **Alerts reach a real uvicorn WS client** (the original v2 bug is fixed).
- **PCAP:** import/export, pcap magic and 413 work.
- **Live-mode failure path:** sim endpoints return 409, topology is built from the inventory, and a `capture_error` event is recorded.
- **Entry points:**
  - `run.py` refuses a LAN bind with auth off.
  - Importing `dashboard.server` starts 0 threads.

Did not match:
- **BUG-4:** a NUL-only syslog datagram becomes an event.
- **BUG-5:** huge ids return 500.
- **BUG-6 (shared with core):** dead keys in `config.yaml`.

Minor inconsistencies (not filed as bugs):
- `POST /api/sim/baseline {}` turns the baseline **on**, because `enabled` defaults to true.
- `rate: NaN` and `rate: -1` are clamped to 0.5, but `speed: NaN` returns 400.

Not re-verified: the 65 s quiet-client keepalive (too slow for the suite). The back-end team's evidence stands.

### Front-end: **PASS (static and jsdom); real-browser check still open**

Verified against contract §10 and the front-end hand-off:
- `node --check` passes on all 15 JS files.
- The harness re-run gave the same numbers as the hand-off: **129/0 in replay** and **35/0 live** against a real server.
- index.html and login.html load no external resources, and nothing remote is loaded from CSS or JS.
- No eval, `new Function` or string timers.
- **`static/js/api.js` is the only module that does fetch/WebSocket**, as the contract requires.
- `wss:` is used when the page is https.
- The alert sound is off by default.
- index.html has no inline script.
- No defects found.

Still open (same as their hand-off): nobody has looked at the UI in a real browser at desktop and phone widths. jsdom does no layout or painting.

## 5. Bug list

Each entry shows severity, owner and file, then a repro, expected vs actual, and a fix hint. The test named on each entry is the regression check.

**BUG-1: packet `auth_result` is ignored on data packets (Medium, Core: `engine/behavioral.py` brute-force block, `engine/netutil.py::is_reply_packet`)**
- **Test:** `tests/unit/test_behavioral.py::test_brute_force_by_auth_failures_on_data_packets`.
- **Repro:** send 6 TCP packets 203.0.113.5:4000x → 192.168.1.20:22 with `tcp_flags="PA"`, `auth_result="fail"`, 5 s apart, into `BehavioralAnalyzer.analyze`.
- **Expected:** BRUTE_FORCE ("6 failed logins"), and BRUTE_FORCE_SUCCESS after ≥3 failures plus a success. Contract §1 defines `auth_result` as a hint for login traffic.
- **Actual:** no signal. `is_reply_packet()` returns True for any flag set other than a bare SYN, so the `if dport in brute_ports and not reply` branch skips the packet. With flags `None` or `"S"` it works. The simulator's own `_login_attempt` sends the auth result on a client→server `PA` packet, so this path never fires. Scenarios still pass only because of the SYN-rate counter and the syslog events.
- **Fix hint:** don't treat client→server data packets as replies when `dport` is the auth port. Alternatively, evaluate `auth_result` before the reply check.

**BUG-2: negated q-terms drop rows whose field is NULL (Low, Core: `engine/siem.py::parse_query`)**
- **Test:** `tests/unit/test_siem.py::test_negated_ip_keeps_events_without_ips`.
- **Repro:** ingest a system event with no IPs, then `search_events(q="-ip:192.168.1.20")`.
- **Expected:** the IP-less event is returned, because it does not involve that IP.
- **Actual:** it is excluded. `NOT (src_ip = ? OR dst_ip = ?)` evaluates to NULL in SQL when the columns are NULL. The same applies to `-port:`, `-protocol:` and `-src_ip:`.
- **Fix hint:** wrap negated field clauses as `NOT COALESCE((…), 0)`, or add `IS NULL OR` for the column.

**BUG-3: the incident correlation window uses wall-clock time, not alert time (Medium for PCAP imports, Low otherwise; Core: `engine/threat_engine.py::_create_alert` passes `now=time.time()` to `IncidentManager.on_alert`)**
- **Test:** `tests/unit/test_incidents_mitre.py::test_engine_window_uses_alert_time`.
- **Repro:** feed two 20-port scans from 203.0.113.50 whose packet timestamps are 3,600 s apart (as in an imported PCAP).
- **Expected:** two incidents, because contract §5 sets a 900 s window.
- **Actual:** both PORT_SCAN alerts land in incident 1. The dedup cooldown correctly uses packet time, so two alerts are raised, but incident `updated_at` and the window comparison use the wall clock. A day-long capture would collapse into one incident.
- **Fix hint:** pass the alert's `ts` as `now` to `on_alert`, and keep the wall clock only for `created_at`.

**BUG-4: a NUL-only syslog datagram is not treated as blank (Low, Back-end: `agent/syslog_receiver.py::parse_syslog_line`)**
- **Test:** `tests/unit/test_syslog.py::test_nul_only_datagram_is_blank`.
- **Repro:** `parse_syslog_line("\x00\x00", src_ip="192.168.1.1")`.
- **Expected:** `None`, as for any blank input.
- **Actual:** returns a `category=system action=log` event with the message `"router: "`. The blank check runs before `split_syslog` strips the NULs, so anyone able to send UDP to the port can create empty SIEM rows.
- **Fix hint:** strip `\x00` before the emptiness check.

**BUG-5: oversized integer ids return HTTP 500 (Low, Back-end: `dashboard/server.py` `alert_detail` / incident routes; Core: `engine/threat_engine.py::get_alert`, `engine/incidents.py::get`)**
- **Test:** `tests/api/test_api.py::test_huge_ids_are_not_500` (two cases).
- **Repro:** `GET /api/alerts/99999999999999999999999` or `GET /api/incidents/99999999999999999999999`.
- **Expected:** 404 (or 400).
- **Actual:** 500 `{"error":"internal server error"}`, plus a logged traceback ending in `OverflowError: Python int too large to convert to SQLite INTEGER`.
- **Fix hint:** declare the path parameter with bounds, e.g. `alert_id: int = Path(..., ge=0, le=2**63-1)`, or catch OverflowError in the engine getters.

**BUG-6: dead config keys (Low, Back-end: `config.yaml`; Core: `engine/dpi.py`)**
- **Test:** `tests/unit/test_config.py::test_dpi_and_pcap_config_keys_are_read`.
- **Repro:** set `dpi.exfil_size_threshold` or `dpi.exfil_port_whitelist` in `config.yaml`.
- **Expected:** exfiltration detection changes.
- **Actual:** nothing changes, because no code reads these keys. The engine reads `dpi.exfil_bytes_threshold`, `exfil_window`, `exfil_ratio` and `exfil_allowlist`. `pcap.export_dir` is documented as "used by the legacy export_pcap() helper", but nothing reads it either: the helper takes `out_dir` as an argument.
- **Related:** `behavioral.beacon_min_intervals: 5` is silently raised to 6 (`max(6, …)`).
- **Fix hint:** rename the keys in `config.yaml` to the ones the engine reads (or have the engine accept both), and remove `export_dir` or wire it in.

## 6. Notes and requests

- **Manager:** route BUG-1, BUG-2 and BUG-3 to Core; BUG-4 and BUG-5 to Back-end (BUG-5 can be fixed on either side); BUG-6 to both.
- **Back-end:**
  - The open engine request `engine.mark_notified(alert_id)` is still unimplemented. Add a test when it lands.
  - Optional: return 400 for a non-finite baseline `rate`, to match `speed`.
- **Front-end / manager:** a real-browser pass (Chrome, Firefox, Safari, desktop and phone widths) is still the one unverified item in the whole system.
- **Suite upkeep:**
  - Scenario tests are parametrised from `simulation.scenarios.build_all()`, so new scenarios are covered automatically.
  - New threat types must be added to `engine/mitre.py`, or `test_catalogue_covers_every_emitted_type` fails.
