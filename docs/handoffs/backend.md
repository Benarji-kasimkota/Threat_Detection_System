# Back-end hand-off: server, API, WebSocket, auth, agents, notifier (HomeGuard SOC v3)

Owner: Back-end Team Lead. Scope: `dashboard/server.py`, `dashboard/auth.py`, `dashboard/report.py` (new),
`agent/**` (incl. new `agent/syslog_receiver.py`), `alerts/**`, `config.yaml`, `requirements.txt`, `run.py` (new).
Built to `docs/CONTRACT.md` §8–§9. Deviations and additions are in §8 below.

## 1. What was built

| Area | Summary |
|---|---|
| App factory | `create_app(config=None, config_path=None)`. Importing the module starts no threads. Everything starts in the lifespan and stops in order: simulator → capture → syslog → engine → notifier. Module-level `app = create_app()` keeps `uvicorn dashboard.server:app` and `python -m dashboard.server` working. Config comes from the dict, else `config_path`, else `$HOMEGUARD_CONFIG`, else `config.yaml`. |
| Runtime | One `Runtime` per running app, at `app.state.rt`. It holds the config, engine, sim, capture, syslog, notifier, auth and hub. The engine and simulator callbacks live here. |
| WebSocket hub | One broadcaster. Worker threads call `hub.publish_threadsafe()`, which serialises the message, then `loop.call_soon_threadsafe` delivers it to every client. Each client has its own bounded `asyncio.Queue` (default 500, drop-oldest) and sender task, with a 10 s send timeout, so a slow browser cannot stall the others. **Fixes bug 1.** |
| Ticker | A single task. Every 1 s it sends `stats` and `packets`, every 3 s `ips`, and every 5 s `topology`. It runs engine calls in `asyncio.to_thread` and is idle when no client is connected. |
| Simulate mode | `SimulationController` with `narrate_callback`. The baseline auto-starts at `simulation.baseline_rate` (`simulation.autostart_baseline`, default true). The old random packet generator is deleted. |
| Live mode | `PacketCaptureAgent(config, engine)`: scapy `AsyncSniffer` → bounded queue → consumer thread → `process_packet`. If capture fails (no permission, bad interface, no scapy), it records a `system/capture_error` SIEM event (severity high) and the server keeps running. It never falls back to fake traffic. Sim endpoints return 409 unless `simulation.allow_in_live: true`. |
| Extractor | `agent.packet_capture.extract_packet_features(pkt)` returns every contract §1 field: ports, `tcp_flags` ("S", "SA", "PA", "FA", …), `src_mac`/`dst_mac` from Ether, ARP (`arp_op`, psrc, hwsrc, pdst), DNS qname, `app` hint from about 60 well-known ports, and IPv6. Live capture and PCAP import share it. |
| PCAP | Import accepts multipart field `file` or a raw body, in pcap or pcapng (detected by magic number). Size limit `pcap.max_upload_mb` (50) → 413, checked against Content-Length first and then while streaming. Packet cap is `pcap.max_import_packets` (200k). Export rebuilds Ether/IP/TCP(flags)/UDP/DNS/ARP frames from stored rows and is returned as a download. |
| Syslog | `agent/syslog_receiver.py`. `parse_syslog_line(line, src_ip, gateway=None)` is pure. `SyslogReceiver` is a UDP thread with `allowed_senders` and a rate cap. Off by default. |
| Report | `dashboard/report.py`: `build_report(engine, sim, config, capture_status)` → dict, and `render_html(dict)` → a self-contained HTML page. Every value is passed through `html.escape`, and the page has no scripts and no external assets. |
| Notifier | Rewritten (**bug 5**). It is non-blocking (2-thread pool). Severity order is MEDIUM < HIGH < CRITICAL, with a minimum severity per channel. Simulated alerts skip email and webhooks unless `notifications.notify_simulated`. Email is capped by `email.max_per_hour`. Placeholder credentials and URLs auto-disable their channel. Desktop notifications switch off quietly when headless or when plyer is missing. No DB writes. `datetime.utcfromtimestamp` is gone. |
| Auth | Rewritten (**bug 4**). See §4. |
| Security middleware | No wildcard CORS (`dashboard.cors_origins` is opt-in). Host-header allow-list stops DNS rebinding. Origin check blocks cross-site POSTs (CSRF to localhost even with auth off). Response headers: nosniff, X-Frame-Options DENY, `frame-ancestors 'none'`, no-store on the API. The report has a strict CSP. CSV export neutralises spreadsheet formulas. |
| `run.py` | Friendly launcher with a startup banner (see `python run.py -h`). It refuses a non-loopback `--host` while auth is off unless `--insecure-no-auth` is given. |

## 2. Endpoints (all JSON, all behind auth when enabled, errors are `{"error": "..."}`)

Validation errors return **400** (not FastAPI's 422). Other codes: 401 not signed in, 404 unknown id/IP, 409 simulator busy or disabled, 413 upload too big, 429 login lockout, 503 still starting.

| Method & path | Params / body | Response (shape) |
|---|---|---|
| GET `/api/health` | – | `{status:"ok", version:"3.0.0", engine_version, mode, simulate, uptime_s, auth_enabled, ws:{clients,published,dropped}, capture:{…}\|null, syslog:{…}}` |
| GET `/api/auth/status` | **public** | `{auth_enabled, authenticated}` |
| GET `/api/stats` | – | `engine.get_live_stats()` (unwrapped) |
| GET `/api/risk` | – | `{score, level, drivers[]}` |
| GET `/api/config` | – | sanitised config (no secrets) + `auth` + `notifications` status |
| GET `/api/notifications` | – | notifier status: channels, min severities, counters |
| GET `/api/traffic/series` | `seconds` 10–3600 (300), `bucket` 1–300 (5) | `{series:[{ts,packets,bytes,threats}], seconds, bucket}` |
| GET `/api/traffic/packets` | `limit` 1–2000 (100), `threats_only` | `{packets:[pkt…] newest first, count}` |
| GET `/api/traffic/protocols` | `seconds` | `{protocols:[{protocol,packets,bytes}], seconds}` |
| GET `/api/traffic/talkers` | `seconds`, `limit` 1–100 (10) | `{talkers:[{ip,packets,bytes,label,zone}], seconds}` |
| GET `/api/ips` | optional `zone`, `status` (comma list) | `{ips:[asset], count}` |
| GET `/api/ips/{ip}` | IPv4/IPv6, else 400 | `{asset, alerts, events, packets, incidents}` or 404 |
| POST `/api/ips/{ip}/status` | `{status: trusted\|known\|new\|unknown\|suspicious\|malicious\|blocked, note≤500}` | `{ok:true, asset}` |
| POST `/api/ips/{ip}/block` | `{reason≤500}` | `{ok:true, asset}` |
| POST `/api/ips/{ip}/unblock` | – | `{ok:true, asset}` |
| GET `/api/router/leases` | – | `{leases:[{ip,mac,hostname,lease_start,lease_expires}], count}` |
| GET `/api/alerts` | `limit` 1–500 (50), `severity` MEDIUM/HIGH/CRITICAL, comma list or `HIGH+` | `{alerts:[alert], count}` |
| GET `/api/alerts/{id}` | – | alert or 404 |
| GET `/api/incidents` | `status` (comma list), `limit` 1–500 | `{incidents:[…], count}` |
| GET `/api/incidents/{id}` | – | incident or 404 |
| POST `/api/incidents/{id}` | `{status?: open\|investigating\|contained\|resolved, note?≤2000}` (at least one, else 400) | `{ok:true, incident}` or 404 |
| GET `/api/events` | `q`≤500, `source`, `category`, `severity` (info…critical, comma list or `high+`), `from_ts`, `to_ts`, `limit` 1–1000 (100), `offset` | `{events:[…] newest first, total, limit, offset}` |
| GET `/api/events/export` | `format=csv\|json`, same filters, `limit` ≤100k (10k) | streamed attachment. CSV columns: `id,ts,time,source,category,severity,action,src_ip,src_port,dst_ip,dst_port,protocol,message,tags,data`. JSON: `{generated_at,total,events:[…]}`. `X-Total-Count` header. |
| GET `/api/mitre` | – | `{mitre:[{tactic, techniques:[{id,name,threat_types,hits,hits_by_type}]}]}` |
| GET `/api/rules` / POST `/api/rules/reload` | – | `{rules:[…], count}` / `{count, errors}` |
| GET `/api/topology` | – | `{router, devices[], internet[], source:"simulation"\|"inventory"}`. Every node is enriched with `status, risk, flags, expected, alerts, blocked, vendor`. In simulate mode, undeclared LAN devices are added with `unexpected:true` and attacking WAN hosts with `kind:"threat"`. |
| GET `/api/sim/status` | – | `sim.status()`. In live mode: `{baseline:{enabled:false}, scenario:null, last_run:null, available:false}` |
| GET `/api/sim/scenarios` | – | `{scenarios:[{id,name,description,severity,duration_s,mitre,stages}], count}` |
| POST `/api/sim/scenarios/{id}/run` | `{speed}` clamped to 0.25–50 | `{run_id, scenario_id, name, speed, started_at, stages_total, duration_s, expected_detections}`. 404 unknown, 409 busy |
| POST `/api/sim/stop` | – | `sim.status()` |
| POST `/api/sim/baseline` | `{enabled: bool, rate?: 0.5–500}` | `{ok:true, baseline:{enabled,rate,packets_sent,events_sent}}` |
| POST `/api/system/reset` | – | `{ok:true, baseline_restarted, epoch}`. Stops the scenario and baseline, runs `engine.reset()`, restarts the baseline if it was on, then broadcasts `reset` and a fresh `snapshot`. |
| GET `/api/report` | `format=html\|json` (html), `download=1` | self-contained HTML page, or JSON `{generated_at, period, risk, summary, kpis, alert_severity, threat_types, incidents, top_alerts, unexpected_ips, blocked_ips, router, mitre, next_steps, capture, simulation}` |
| POST `/pcap/import`, `/api/pcap/import` | multipart `file`, or raw body | `{packets_processed, alerts_triggered, threat_packets, skipped, truncated, first_ts, last_ts, duration_s, format, bytes, filename}` |
| GET `/pcap/export`, `/api/pcap/export` | `from_ts`, `to_ts` (last hour), `limit` ≤50k (5000) | `.pcap` download, `X-Packet-Count` header. 404 if the range is empty. |
| Legacy | GET `/alerts /traffic /threats /devices /behavioral /history /breakdown` | the same shapes as v2 (`{alerts,count}`, stats, `{threats,count}`, `{devices,count}`, `{profiles,count}`, `{alerts,from,to}`, `{breakdown}`) |
| Pages | GET `/`, GET/POST `/login`, POST/GET `/logout`, `/static/*`, `/api/docs` | see §4 |

## 3. WebSocket `/ws`

Same-origin. It requires the session cookie when auth is on. Every message has the form `{type, data}`.

| type | When | data |
|---|---|---|
| `snapshot` | once on connect; again after `{type:"snapshot"}` from the client or after a reset | `{stats, risk, alerts(≤30, newest first), incidents(≤20), ips, events(≤50, newest first), sim, topology, leases, scenarios, server:{version,mode,simulate,time,auth_enabled}}` |
| `stats` | every 1 s | `{stats, risk}` |
| `packets` | every 1 s, **only when non-empty** | list of up to 60 contract §1 packets processed since the last batch, **newest last** |
| `ips` | every 3 s, and right after any IP action | full IP table (list) |
| `topology` | every 5 s | same shape as `/api/topology` |
| `alert` | each new alert, immediately | alert dict (contract §3 + `signals`) |
| `incident` | created / updated / merged / timeline change | incident dict |
| `event` | each SIEM event (there are no per-packet events) | event dict |
| `sim` | every narration and state change | `{status: sim.status(), narration: {scenario_id, run_id, kind, stage_index, stages_total, title, detail, ts, expected_detections, result?} \| null}` |
| `response` | after block/unblock/status/incident POSTs | `{action:"block"\|"unblock"\|"status"\|"incident", ip?, asset?, incident_id?, status?, ts}` |
| `reset` | after POST `/api/system/reset`, before the new snapshot | `{ts}` |
| `pong` | reply to `{type:"ping"}` | `{ts}` |

The client sends `{type:"ping"}` (every 15 s is fine) or `{type:"snapshot"}`. The server never closes a quiet client. Liveness relies on protocol-level pings (uvicorn default 20 s; `run.py` sets 20 s interval, 30 s timeout).

Close codes:
- `4401`: not signed in, or session revoked by logout. The server closes open sockets of that session on logout.
- `4403`: bad Origin or Host.
- `1013`: server still starting.

## 4. Auth model (`dashboard/auth.py`)

- **Off by default.** The dashboard binds 127.0.0.1. To expose it on the LAN, run `python -m dashboard.auth`, which prompts for a password and prints a bcrypt hash and a random secret. Set `auth.enabled: true`, then `dashboard.host: 0.0.0.0`, and add any DNS name to `dashboard.allowed_hosts`.
- **Session token.** Signed (`itsdangerous`, salt `homeguard-session`) `{sid: <random 24 bytes>}`. The sid lives in an in-memory table with a TTL (`session_ttl_hours`) and a cap of 50 sessions, so **logout revokes** it. A missing or placeholder `session_secret` is replaced by a random per-process secret, with a warning.
- **Cookie** `homeguard_session`: HttpOnly, SameSite=Strict, Path=/. Secure when the request is https (`auth.cookie_secure: auto|true|false`).
- **Unauthenticated requests.**
  - API and legacy JSON routes return `401 {"error":"Authentication required"}`.
  - `GET /` returns `302 → /login`.
  - `/api/docs` and `/api/openapi.json` return 401.
  - `/static/*` and `/api/auth/status` are public.
- **`POST /login`.**
  - Accepts a form (`password`, optional `next`, relative paths only) or JSON `{password}`.
  - Form login: success → `303 /` (or `next`); failure → `303 /login?error=1`.
  - JSON login: success → `{ok:true}`; failure → `401 {error, remaining}`.
- **Rate limit.** `auth.max_failures` (5) per client IP per `auth.lockout_window_seconds` (60 s). Once reached, the next attempt returns **429** with `Retry-After`, even with the right password. A browser navigation instead gets `303 /login?error=locked&retry=N`.
- **SIEM.** Every attempt is ingested as `{source:"system", category:"auth", action: login_success|login_failed|login_blocked|logout, src_ip: client IP, dst_ip: dashboard IP, data:{service:"dashboard"}}`. The engine's auth logic therefore raises **BRUTE_FORCE** after 5 failures. Its target is the dashboard host, not the router, so it is not ROUTER_BRUTE_FORCE.

## 5. How it was verified

All runs used temp DBs/logs under `/tmp`, `blocklist.auto_update: false`, and simulate mode only. Check scripts are in `/tmp/hgbe/`: `common.py`, `test_api.py`, `test_auth.py`, `test_ws.py` + `serve.py`, `test_misc.py`, `syslog_check.py`, `test_syslog_engine.py`, `test_notifier_kick.py`, `test_live.py`. Every process I started was killed by PID; there are no leftover processes or threads.

| Check | Result |
|---|---|
| Every §8 endpoint (TestClient) | **74/74 checks pass.** They cover shapes and validation: bad IP → 400, unknown IP/alert/incident → 404, bad status/severity → 400, limit caps, non-JSON body → 400, sim busy → 409, unknown scenario → 404, bad speed → 400. Also checked: block/unblock/status, incident update, CSV/JSON export, report, reset (alerts cleared, baseline restarted), every legacy endpoint, Origin/Host guard, security headers. |
| Real uvicorn + WS (random high port) | Within 4 s: `snapshot`, `stats` ×4, `packets` ×4, `ips` ×1. `POST port_scan` at speed 10: detected `PORT_SCAN`, `RISKY_SERVICE_PORT`, nothing missing. **Engine raised 6 alerts → client received 6 `alert`, 6 `incident` and 8 `sim` messages** (previously 0 alert messages). Packet batches capped at 60. |
| Quiet client | A client that only sent app pings every 15 s stayed connected **65.5 s**, got 5 pongs, and the socket was still OPEN. |
| Auth | Auth-enabled checks, **20/20 pass**: API 401, legacy 401, `GET /` → 302 `/login`, WS closed **4401**, form and JSON login, cookie flags (HttpOnly, SameSite=strict, no Secure over http), logout → the same token gets 401, tampered token 401, WS of a logged-out session closed 4401, 5 bad logins → `[401×5, 429]` (then 429 even with the right password, with Retry-After), auth events in `/api/events` (`login_failed`, `login_success`, `login_blocked`, `logout`), and a **BRUTE_FORCE alert** "Password brute force 203.0.113.9 → 127.0.0.1". |
| PCAP | Export → 33 packets. Re-extracting them kept `tcp_flags` (27/27 TCP), `src_mac` (33/33) and DNS qname (4). Import (multipart and raw) → 33 processed. pcapng (20 pkts) → `format:"pcapng"`, 20 processed. Garbage → 400, empty → 400, over the limit (multipart and raw) → **413**, empty export range → 404. |
| Syslog | Parser checked on 20 sample lines. They covered dnsmasq ACK/RELEASE, iptables DROP/ACCEPT, dropbear (bad password, nonexistent user, success), sshd (failed invalid user, accepted publickey), LuCI/httpd web-admin failures, hostapd associated/disassociated/AP-STA-CONNECTED, miniupnpd Add/DeletePortMapping, RFC 5424, a generic line and a blank line. Over real UDP on loopback, 8 datagrams → 8 events, a lease appeared, UPNP_PORT_OPENED and BRUTE_FORCE were raised. With the router as sender, the engine raised **ROUTER_BRUTE_FORCE** for SSH and web-admin, plus a CRITICAL takeover on success after failures. |
| Report | HTML has all sections. A DHCP hostname `<script>alert(1)</script>` came out escaped (`&lt;script&gt;`), and the page has no `<script>` and no external URLs. The JSON form works. |
| Notifier | `handle_alert` returns in 1 ms. Webhooks are sent on `HGNotify_*` threads and min severities are honoured (MEDIUM skipped; HIGH → discord; CRITICAL → discord + generic). The simulated alert was skipped (`skipped_sim: 1`). Desktop is auto-disabled when headless. Timestamps are timezone-aware ISO. |
| Live failure path | With interface `hgnonexist0`, the server keeps running, `/api/health.capture.error` is set, one `capture_error` SIEM event is recorded, sim endpoints return 409, `/api/topology` is built from inventory, and the WS snapshot works. |
| Entry points | `python run.py --scenario port_scan --speed 10 --delay 2` auto-ran and detected the scenario, and Ctrl+C exited cleanly. `uvicorn dashboard.server:app` and `python -m dashboard.server` (with `HOMEGUARD_CONFIG` pointing to a temp config) serve `/api/health`. Importing `dashboard.server` starts 0 threads. `run.py --host 0.0.0.0` with auth off refuses with exit 2. |

## 6. Known gaps

- Sessions and login lockouts are in memory: a restart logs everyone out. Behind a reverse proxy, all clients share the proxy's IP for rate limiting; proxy headers are not trusted, on purpose.
- Multipart uploads without a Content-Length header are fully spooled by Starlette before the size check runs. The limit still holds (413), just after the upload. Raw-body uploads are checked while streaming.
- Exported ARP rows: the DB stores neither `arp_op` nor `dst_mac`, so ARP rows are exported as `is-at` and `dst_mac` as broadcast.
- Live capture was exercised only on its failure path; per the brief, no real traffic was captured. SMTP and real webhooks were exercised only with a stubbed `requests.post` / not at all.
- UDP syslog is spoofable. It stays on 127.0.0.1 by default; use `syslog.allowed_senders` on a LAN.
- Notifier no longer marks `alerts.notified` (bug 5: its own sqlite connection was removed). **Engine request:** add `engine.mark_notified(alert_id)` and I will call it after a successful email or webhook. **Optional engine request:** put `sim: bool` at the top level of alert dicts; the notifier currently reads it from `details` JSON.

## 7. Notes for other teams

### Front-end
- All list endpoints are wrapped (`{alerts}`, `{ips}`, `{series}`, `{packets}`, `{protocols}`, `{talkers}`, `{mitre}`, `{rules}`, `{scenarios}`, `{leases}`, `{incidents}`). Your `listOf()` handles this.
- `/api/stats`, `/api/risk`, `/api/topology`, `/api/sim/status`, `/api/alerts/{id}` and `/api/incidents/{id}` are unwrapped.
- WS shapes are in §3. `packets` arrive newest last and are only sent when non-empty. `sim.narration` is null for pure state changes. `reset` is sent before the post-reset `snapshot`.
- New message types `topology` (5 s) and `response` can be ignored safely.
- The login page should show `?error=1` (bad password) and `?error=locked&retry=N` (lockout).
- Fetch-based login: `POST /login` with JSON gives 200 / 401 `{error, remaining}` / 429 `{error, retry_after}`.
- Sign-out: `POST /logout` with `Accept: application/json` returns `{ok:true}`.
- Unknown 4xx bodies are always `{"error": "..."}`.
- POSTs must be same-origin; `fetch` from the page is fine.

### Testing
- Build the app with `create_app(config_dict)` and wrap it in `with TestClient(app) as c:` so the lifespan runs.
- Minimal config:
  ```
  {"network":{"simulate":True}, "database":{"path": tmp/"hg.db"}, "blocklist":{"auto_update":False},
   "notifications":{"desktop_enabled":False}, "geoip":{"enabled":False},
   "simulation":{"autostart_baseline":False|True, "seed":7}, "logging":{"level":"WARNING"}}
  ```
  Without `logging.log_file` nothing is written to the repo.
- For auth tests add `"auth":{"enabled":True,"password_hash": passlib.hash.bcrypt.hash("pw")}` and use `TestClient(app, client=("203.0.113.9", 5000))` so the client IP is a real IP (the brute-force detection needs one).
- WS in TestClient: `c.websocket_connect("/ws")`. A rejected socket raises `WebSocketDisconnect` with `.code == 4401`.
- Deterministic data:
  - Option 1: `app.state.rt.sim.run_scenario_fast("port_scan")`, then `app.state.rt.engine.flush()`.
  - Option 2: POST `/api/sim/scenarios/{id}/run` with `{"speed":50}` and poll `/api/sim/status` until `scenario` is null.
- Pure units: `agent.syslog_receiver.parse_syslog_line`, `agent.packet_capture.extract_packet_features` (feed scapy packets), `agent.pcap_handler.build_pcap_bytes` / `import_pcap_file`, `dashboard.report.build_report` / `render_html`, `alerts.notifier.Notifier` (stub `requests.post`).
- Reuse my scripts in `/tmp/hgbe/` as a starting point.

## 8. Contract deviations and additions
- `/api/health` is behind auth, as the contract says. The new public **`GET /api/auth/status`** is the readiness / sign-in probe.
- Validation errors return 400 instead of 422.
- WS `packets` is skipped when empty.
- Extra WS types: `topology` (5 s), `response`, `reset`. Extra snapshot keys: `leases`, `scenarios`, `server`.
- Extra endpoints:
  - `/api/config`, `/api/notifications`, `/api/auth/status`
  - `/api/pcap/import` and `/api/pcap/export` (aliases of the legacy paths)
  - `GET /logout`
  - `/api/docs` (behind auth when enabled)
- Extra query filters: `/api/ips?zone=&status=`.
- Extra config keys, all documented in `config.yaml`:
  - `dashboard.allowed_hosts`, `dashboard.cors_origins`, `dashboard.ws_queue_size`
  - `auth.max_failures`, `auth.lockout_window_seconds`, `auth.cookie_secure`
  - `notifications.desktop_min_severity`, `notifications.notify_simulated`, `notifications.desktop_simulated`
  - `email.min_severity`, `email.max_per_hour`, `email.use_ssl`
  - `pcap.max_upload_mb`, `pcap.max_import_packets`
  - `simulation.autostart_baseline`, `simulation.allow_in_live`, `simulation.autorun_scenario`, `simulation.autorun_delay_seconds`, `simulation.autorun_speed`
  - `syslog.*`
- **README (manager-owned)** still describes v2 (Chart.js, `/alerts`). It should point to `python run.py`, `--scenario`, `python -m dashboard.auth`, and the LAN exposure steps in §4.

## 9. Fix round 2 (Principal Reviewer R-n, QA BUG-n)

Scope stayed inside the back-end files. Engine and simulation changes in the same working tree are the Core lead's.
Reviewer repros were re-run against the original tree (`git archive HEAD` → `/tmp/be2_orig`) and the fixed tree. My probe
scripts are in `/tmp/be2_scripts/`. Every server I started was stopped by PID.

| Id | Status | What changed | Before → after |
|---|---|---|---|
| R-1 syslog ReDoS | fixed | Each line is cut to `MAX_LINE` (1024) and its message to `MAX_MESSAGE` (600) **before** any detection regex runs. `_WEB_FAIL`/`_WEB_OK` are now word-set keyword checks plus one address search. The other chained `.*?` patterns are gone: UPnP add/delete, the SSH/dropbear `.*? from`, and the unbounded IPv6 `[0-9a-f:]*:` alternative. The receiver **refuses to start on a non-loopback bind while `allowed_senders` is empty**: it logs an error, records a `system` event and sets `status().error`, and the server keeps running. | `'<13>httpd: web ' + 'failed login '*N`: 5.2 KB took 32 s and 8 KB about 88 s (reviewer). Over real UDP the original receiver froze the **whole process** (the regex holds the GIL), so it was killed at 30 s. Now 8 KB takes **0.4 ms** and lands in 1 ms over UDP. 13 hostile 8 KB shapes all finish in ≤ 0.6 ms. The 20 sample lines from round 1 parse identically (diffed). |
| R-15 attribution injection | fixed | The attacker is the **last** valid `from IP [port N\|:N]` in the message. The user name is the text between the prefix and that last `from`. Web-admin lines prefer the address after the last `from`, else the last IP. | `Invalid user a from 192.168.1.20 port 22 from 203.0.113.5 port 5555`: 192.168.1.20 before, **203.0.113.5:5555** after. |
| BUG-4 NUL datagram | fixed | NULs are stripped before the blank check. Framing with an empty or whitespace-only message (`<13>`, `httpd: `) returns `None`. xfail removed. | `"\x00\x00"`: a `router: ` event before, `None` after. |
| R-7 unbounded body | fixed | A declared `Content-Length` over the limit gets **413 in the middleware**, before routing or auth: 4 KB for `/login`, 64 KB elsewhere. The pcap import keeps `pcap.max_upload_mb`. Otherwise `_read_capped()` reads `request.stream()` with a running cap, and the form login reuses those capped bytes. A non-numeric Content-Length gets 400. | `/login` with `Content-Length: 400 MB`: before, the server sat waiting (60 s client timeout). After: **413 in 0.00 s**. 200 MB chunked to `/login`: server RSS 77 → **279 MB** before, 77 → **78 MB** after. |
| R-8 lockout race | fixed | `AuthManager.begin_attempt()` checks the lockout and counts the attempt atomically, **before** bcrypt runs. A correct password clears it again. IPv6 clients are keyed by their /64, and IPv4-mapped addresses by the IPv4. A global cap `auth.global_max_failures` (30 per window) adds 429 for everyone during a spray. The failure table holds at most 10k clients and evicts the least recently seen instead of `clear()`. Password checks run on a dedicated **2-worker** pool (`AuthManager.executor`), which is closed in `Runtime.stop`. | `/tmp/pe_review/race.py`, 40 concurrent wrong passwords: **401×40** (all bcrypt-evaluated, 3.3 s) before. After: **401×5 + 429×35** (1.1 s), then 429. |
| R-10 reset | fixed | `POST /api/system/reset` returns **409** unless the server is in simulate mode. `simulation.js` hides "Reset demo" when `stats.mode == "live"`, and it re-renders only when the mode changes. | Live mode: before it wiped the DB, now 409. The UI change was checked with `node --check`, the replay harness and a code read. The live harness has no live-mode case. |
| R-2 (back-end half) | fixed | `dashboard.server.resolve_db_path(cfg)` runs in `run.py` and in the lifespan, so `uvicorn dashboard.server:app` gets it too. Simulate mode uses `database.sim_path`, else **`logs-sim.db`** while `database.path` is still the shipped bare `logs.db`. Live mode uses `database.path` (`logs.db`). `--db` or a custom `database.path` is used as given in either mode. The function is idempotent (`_resolved` marker). `.gitignore` gets `logs-sim.db*` and `logs.db-*`. | `python run.py` → `logs-sim.db`, `--live` → `logs.db`, `--db logs.db` → `logs.db`. |
| R-13 webhook secrets in logs | fixed | `NotifyError` carries only safe text: `webhook '<name>' answered HTTP 403`, or `webhook '<name>' unreachable (ConnectionError)`. Any other exception is logged by type name only. SMTP errors are logged as host:port plus exception type. | Before, the log line included `…for url: https://hooks…/<token>`. After, the test asserts that neither the token nor the host appears in any log record. |
| R-14 notifier limits | fixed | Bounded backlog `notifications.max_queue` (200): beyond it, notifications are dropped and counted in `stats.dropped`, with a warning at 1/10/100/every 1000. Per-endpoint `max_per_hour` (default 60) counts into `stats.rate_limited`. The email cap is kept. `status()` shows `pending`, `max_queue` and each endpoint's `max_per_hour`. **mark notified:** the engine still has **no** `mark_notified`. I added an `on_delivered(alert_id)` hook, and `Runtime._mark_notified` calls `engine.mark_notified` *if it exists*, so it is a no-op until Core adds the method. | 20 alerts with a stuck webhook and `max_queue: 3`: 3 queued, 17 dropped. |
| R-18 bind policy in the server | fixed | The lifespan raises (startup fails, uvicorn exits 3) when `dashboard.host` is non-loopback with auth off, unless `dashboard.insecure_no_auth: true`. `run.py --insecure-no-auth` sets that key. The middleware and the WS also refuse **connections that arrived on a non-loopback local address** while auth is off. That covers `uvicorn … --host 0.0.0.0`, where the bind address never reaches the config. | Real uvicorn `--host 0.0.0.0`, auth off: `127.0.0.1` → 200, LAN IP → **403**. With config `dashboard.host: 0.0.0.0`: "Refusing to start", exit 3. |
| R-19 CORS `*` | fixed | `_clean_cors()` drops any origin containing `*` and `null`, with an error log. Trailing slashes are normalised. | `["*", "http://ok.example:3000/", "null"]` → `{"http://ok.example:3000"}`. |
| R-20 requirements | fixed | `pandas` and `orjson` were not imported anywhere (grep), so both are dropped. `passlib[bcrypt]>=1.9.0`. | – |
| R-22 WS serialisation | fixed | Big WS messages are built **and** serialised inside `asyncio.to_thread`: `_tick_messages` covers stats, packets, ips and topology, and `_snapshot_msg` / `_ips_msg` cover connect, client refresh, reset and IP actions. They are delivered with `hub.publish_text`. Only small messages are still serialised on the loop. | Loop latency probe (`/tmp/be2_scripts/wslag.py`, p99/max of `/api/auth/status` while ticks run). At 2,000 IP-table rows: 43/60 ms before, 44/79 ms after, which is noise. `json.dumps` holds the GIL, so moving it to a thread mostly prevents long single-callback stalls; it is not a throughput gain. At 6,000 rows the original showed max 134–206 ms. The fixed tree can't be compared there because Core's engine now caps the table at about 2,000 rows. |
| BUG-5 huge ids | fixed | `_row_id()` returns 404 for ids outside 1…2⁶³−1 on GET/POST `/api/incidents/{id}` and GET `/api/alerts/{id}`. xfail removed; the test also covers 2⁶³, 0, −1 and POST. | 500 → 404. |
| QA baseline notes | fixed | `POST /api/sim/baseline` now requires `enabled` (contract §8 `{enabled, rate}`); `{}` → 400 and the state is unchanged. A `rate` that is NaN, ±Infinity, ≤ 0, a bool or a non-number → 400. Valid rates are still clamped to 0.5–500. | `{}` turned the baseline on before; now 400. |
| pcap (item 16) | fixed | `import_pcap_file` sets `source="pcap"` on every packet (Core's inventory honours it). `pcap.export_dir` is now used by `GET /api/pcap/export?save=1`: a server-named file in that directory, relative to the repo root, returning `{ok, path, bytes}`. Before, nothing read the key. | – |

New config keys, all documented in `config.yaml`: `auth.global_max_failures`, `notifications.max_queue`, `webhooks.endpoints[].max_per_hour`, `dashboard.insecure_no_auth`, `database.sim_path` (commented).

Regression tests added:
- `tests/unit/test_backend_fixes.py` (12): concurrent lockout, /64 keying, global cap, provisional failure cleared, LRU eviction, dedicated pool, webhook logs ×2, bounded queue, per-endpoint cap with `on_delivered`, default cap, pcap `source`.
- `tests/api/test_backend_fixes_api.py` (22): declared and streamed oversize bodies (API and login, JSON and form), normal bodies still OK, bad Content-Length, reset 409 live / 200 sim, baseline `{}` and 6 bad rates, lifespan refusal plus `insecure_no_auth`, non-loopback connection refusal, CORS wildcard, DB per mode via `run.py` and `resolve_db_path`, pcap `save=1`, WS `response` + `ips` after an action.
- `tests/unit/test_syslog.py` (+18): BUG-4 un-xfailed, empty framing ×4, eight 8 KB worst cases at < 50 ms each, R-15 ×4, web-admin lines, LAN-bind refusal.
- `tests/api/test_api.py`: BUG-5 un-xfailed and widened to 5 paths.

Results, run on the shared tree with Core's concurrent changes:
- `pytest -q`: **358 passed in 71.5 s** (0 xfailed: Core removed its markers too).
- FE harness replay: **129 passed, 0 failed**.
- FE harness `--live` against `tools/serve_temp.py`: **35 passed, 0 failed**. The server was stopped by PID.

Known gaps after this round:
- `engine.mark_notified` doesn't exist yet. The hook is wired and inert until Core adds it.
- R-22 is structural; there is no measurable latency win at equal table size (GIL).
- The Reset-button hiding has not been rendered in a live-mode jsdom run.
