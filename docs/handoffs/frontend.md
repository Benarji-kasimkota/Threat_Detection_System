# Front-end hand-off: HomeGuard SOC v3 console

Owner: Front-end Team Lead. Scope: `dashboard/index.html`, `dashboard/login.html`, `dashboard/static/**`, `tools/**`, this file.
No other file was edited. The UI uses vanilla JS (plain scripts on `window.HG`), hand-written CSS and inline SVG icons.
There is no build step, no CDN, no web font and no remote image, so it works offline.

## 1. File map

| File | Role |
|---|---|
| `dashboard/index.html` | Lean shell: sidebar, top bar (connection pill, REPLAY badge, mode, risk, clock, sound, bell, help), `#view`, drawer, modal root, toasts, spotlight. Scripts sit between `<!-- HG:SCRIPTS -->` markers, which `tools/build_demo.py` uses. Paths are relative (`static/...`). |
| `dashboard/login.html` | Restyled sign-in page that POSTs `password` to `/login`. It shows the bad-password message for `?error=1`, and the lock message with a live countdown for `?error=locked&retry=N` (button disabled until N reaches 0; a non-numeric `retry` is ignored). It has a show/hide toggle and a Caps Lock hint. One inline script, with no data interpolation. |
| `static/css/app.css` | Design system: dark navy, glass panels, cyan/teal accent, severity scale (info, low, medium, high, critical), components, animations. Breakpoints at 1280, 1100 (icon sidebar) and 760 px (off-canvas sidebar, phones). Honours `prefers-reduced-motion` and the in-app "motion" setting. |
| `static/js/util.js` | `esc`, `safeUrl`, the safe DOM builder `h()`, icons, formatters, the client q-language (`tokenizeQ` and `compileQ`), CSV with formula neutralising, and storage and history wrappers that never throw. Also creates the `HG.views` registry. |
| `static/js/api.js` | **The only module that talks to the server.** It handles fetch, the WebSocket and the replay data source (§4). |
| `static/js/store.js` | Central pub/sub state with rAF-batched change notifications. It de-duplicates by id, tracks the simulation "mission" (`run`), and holds notifications and settings (localStorage `hg.settings.v3`). It also defines `isUnexpected` and `isAtRisk` (§3). |
| `static/js/charts.js` | Canvas charts: `Area`, `Donut`, `Stacked`, `Spark` and `Gauge`. They are HiDPI, resize-aware, have hover tooltips and respect reduced motion. |
| `static/js/netmap.js` | Live network map with the router in the centre, the LAN on the left and the WAN on the right. Packets animate along routed hops, alerts pulse and ripple, and unexpected or blocked nodes get badges. It also has a hidden button list for keyboard users and screen readers. |
| `static/js/app.js` | Hash router, shell, toasts, notification drawer, IP drawer (Trust / Watch / Block / Unblock), modal and confirm dialogs, spotlight for critical alerts, WebAudio sound (off by default, only after a user gesture), keyboard shortcuts, disconnected banner with "Retry now", and the GET or polling fallback while the socket is down. |
| `static/js/views/*.js` | The nine views (§2). |
| `static/replay/demo.json` | Recorded synthetic run (rogue_device and then apt_kill_chain at 2×): 644 KB, 259 messages. |
| `tools/record_replay.py` | Records a replay by driving the real `ThreatEngine` and `SimulationController` in-process, with a temp DB and nothing on the network. |
| `tools/build_demo.py` | Builds one offline HTML file with the CSS, the scripts and the replay inlined (`</` is escaped). |
| `tools/serve_temp.py` | Runs the real server on 127.0.0.1 with a throw-away temp config (simulate mode, notifications off). |
| `tools/fe_harness.js` | jsdom test harness in two modes: replay (default) and `--live URL` (§6). |
| `tools/check_demo.js` | Smoke check of the single-file demo from `file://` with the network disabled. |

## 2. Views (hash routes; shortcuts are `g` followed by the key)

| Route | Key | What it shows |
|---|---|---|
| `#/overview` | o | Risk gauge and drivers, plus 6 KPIs with sparklines: pps, bandwidth, alerts, incidents, unexpected IPs (with an "N at risk" note) and blocked. Also the live network map, latest alerts, a 5-minute traffic chart, active incidents, an "attack in progress" banner and an unexpected-device banner. Clicking a KPI opens the filtered view behind it. |
| `#/traffic` | t | Packet-rate chart, protocol donut, top talkers (API, with a fallback computed from the stream) and a streaming packet table (250 rows). The table has Pause/Resume with a buffer count, a filter (IP, port, protocol, DNS name, threat), a threats-only switch and DNS queries inline. |
| `#/ips` | i | The IP table ("table of IPs"). Filters: All, LAN, WAN, Unexpected, Blocked, Risky, with counts. All columns sort, and unexpected devices sort to the top. An alarm card lists unexpected devices with reasons, a "Review & block" button and "I know this device". `?f=unexpected` deep-links the filter. Clicking a row opens the IP drawer. |
| `#/logs` | l | SIEM search using the q-language. A syntax popover has clickable examples, and quick chips toggle tokens. Also time range, live tail with a "N new" pill, 100 rows per page, rows that expand to JSON with a copy button, and CSV or JSON export. `?q=` deep-links a search. |
| `#/alerts` | a | Per-minute alerts stacked by severity, threat-type bars, and filters for severity, type and text. Each alert expands to signals, recommendation ("What you should do"), MITRE ATT&CK box and link, and the incident link. `#/alerts/{id}` focuses the alert, fetching it if needed. |
| `#/incidents` | n | Filters: Active, Resolved, All. The detail pane has a 14-tactic kill-chain strip, a status selector (open, investigating, contained, resolved), notes, a timeline, involved IPs and alerts, and "Block primary IP", which also sets the incident to contained. A banner shows `merged_into`. |
| `#/router` | r | Category tiles (DHCP, Wi-Fi, NAT, firewall with deny count, auth, config/UPnP, other), a per-minute stacked chart, a live feed of router and syslog events, and the DHCP lease table with a MAC-mismatch chip. |
| `#/sim` | s | Attack Simulation "mission control": stage progress with ETA, the stage list, a narration log, live counters, a mini network map and the **detection checklist** (each expected detection ticks green with a +Xs time). The result banner reads Detected, Partly missed or Stopped, with an Investigate link. Controls cover speed (stored), baseline on/off and rate, Stop and Reset demo, plus scenario cards with a Run button. |
| `#/settings` | e | System status, security report (`/api/report`), exports, notification preferences (sound and test, toast minimum, spotlight, motion, map density), About, the rules table with reload, and the MITRE coverage grid. |

Other keys: `/` focuses search, `?` opens help, and `Esc` closes the drawer, modal or help.

## 3. Data flow

1. On boot, `api.init()` picks the source: replay if `window.HG_REPLAY` or `?replay=` is set, otherwise HTTP.
2. The app routes, then connects `/ws`. It uses `wss://` when the page is https, pings every 15 s, and forces a reconnect after 40 s without traffic. Backoff runs from 1 s to 30 s with jitter.
3. Every message goes `api` → `store.apply(type, data)`. Alerts and events are de-duplicated by id. Alerts that arrive in a reconnect snapshot and were never seen are announced as "missed".
4. Views subscribe through `ctx.on(keys)` and `ctx.onEvent(name)`. Everything is disposed on navigation.
5. If no snapshot arrives within 2.5 s, the app bootstraps with GETs. While the socket is down, it polls every 10 s.

The store handles these message types: `snapshot`, `stats` (`{stats, risk}` or bare), `packets`, `alert`, `incident`, `event`, `ips`, `sim` (`{status, narration}`), `topology`, `reset` and `pong`. `response` is ignored safely.

POST replies are read as `{ok, asset}` and `{ok, incident}`; bare objects also work.

**Unexpected vs at-risk:**
- *Unexpected* means one of:
  - zone `foreign_private`;
  - flag `unexpected`, `unexpected_subnet`, `rogue` or `mac_changed`;
  - a LAN host other than the gateway with `expected === false`.

  A device the user marked *trusted* is never unexpected. A LAN host marked *known* is not unexpected through the `expected === false` route.
- *At risk* means status suspicious or malicious, or the `compromised` flag. This way a compromised NAS that the user knows is shown as at risk, not as unexpected.

## 4. Replay data source (offline demo and tests)

`window.HG_REPLAY = {meta, loop, responses: {"/api/path": body}, stream: [{t: ms, msg: {type, data}}]}`. Alternatively, use `?replay=/static/replay/demo.json`; only same-origin `*.json` paths are accepted.

- On every loop, timestamps are shifted to the current time.
- The player keeps its own state, and GETs are answered from it: events with the client q-language, alerts, incidents, IP detail, traffic series, protocols and talkers, sim status and topology. Anything else comes from `responses`, then from built-in defaults.
- POSTs work locally:
  - block, unblock and status, and incident status or notes, return the server's shapes;
  - Run, or `/api/system/reset`, restarts the stream;
  - export and the report are generated client-side.
- A **REPLAY** badge is shown in the top bar.

To record a new replay:

`python tools/record_replay.py --scenario rogue_device,apt_kill_chain --speed 2 --out dashboard/static/replay/demo.json`

To build the single-file demo:

`python tools/build_demo.py --out /tmp/homeguard-demo.html`

Open the file in any browser; no server is needed. It is 934 KB.

## 5. Security measures in the UI

- Every server value goes into the DOM as text: `h()` turns strings into text nodes.
  - `on*` attributes accept functions only, and `href`/`src` pass `safeUrl`, which rejects `javascript:`, `data:` and `//host`.
  - The single HTML-string builder (the replay report blob) passes every value through `esc()`.
  - MITRE links are built only from ids that match `T\d{4}(\.\d{3})?`.
- There is no `eval`, `new Function` or string timer.
- CSV export neutralises `= + - @` at the start of a cell.
- `?replay=` is restricted to same-origin JSON paths. The lockout `retry` value is parsed as an integer and written with `textContent`.
- Requests go same-origin with credentials. A 401, or a redirect to /login, sends the browser to `/login`.

## 6. Verification (all run on 2026-12-23)

| Check | Result |
|---|---|
| `node --check` on every JS file (util, api, store, charts, netmap, app, 9 views, tools) | all pass |
| `tools/fe_harness.js`, replay mode: real `index.html` in jsdom, recorded stream at 20×, and XSS payloads `<img src=x onerror=…>` injected into the hostname, vendor, MAC, flags, DNS query, packet app/flags/threat type, event message/action/tags, alert title/description/recommendation/signals/MITRE (id `javascript:alert(1)`), incident title/timeline/notes, scenario name/stages, rule name/conditions and lease hostname/MAC | **129 passed, 0 failed.** Every view renders. After each view and at the end, the page contains 0 `<img>`, 0 `on*` attributes and 0 `javascript:` hrefs, `window.__xss` is never set, and the payloads appear as literal text. A negative control confirms the detector catches a raw `innerHTML` payload. Also covered: q-language units, CSV neutralising, de-duplication, unexpected vs at-risk, KPI deep link, sorting, the drawer's Block (confirm), Unblock and Trust, log search, examples and chips, live tail, alert deep link, incident status and notes, the simulation checklist (5/5) with the "Attack detected" banner, Run restarting the stream, settings persistence, shortcuts, help, the notifications drawer, no external resources, no eval, no console errors, and the login page (`?error=1`, `?error=locked&retry=30` with countdown, hostile `retry` ignored). |
| `tools/fe_harness.js --live` against the **real server** (`tools/serve_temp.py`, temp DB, simulate mode, 127.0.0.1) with jsdom's real WebSocket | **35 passed, 0 failed.** Covered: snapshot, stats and packets over `/ws`; all 9 views render from the real API; **Run port_scan from the UI**, which gives start and done narration, 6 live alerts, checklist 2/2, "Attack detected" and a toast or spotlight; the IP drawer from `/api/ips/{ip}`; Watch through POST status; server-side q search; incident status POST; `/api/report` HTML; and **Reset demo**, which clears the data and restarts the baseline. The server was stopped by PID afterwards. |
| `tools/check_demo.js` on the built single file, from `file://` with the network disabled | All 9 views render, alerts stream in, 0 network requests and 0 errors. |
| HTTP headers from the real server | `/`, `/static/css/app.css`, `/static/js/*.js` and `/static/replay/demo.json` all return 200 with the right content types. CSP `frame-ancestors 'none'` does not block the UI. |

Commands:

```
npm install --prefix /tmp/fe-test jsdom@24          # outside the repo
NODE_PATH=/tmp/fe-test/node_modules node tools/fe_harness.js
python tools/serve_temp.py --port 8765 &             # then:
NODE_PATH=/tmp/fe-test/node_modules node tools/fe_harness.js --live http://127.0.0.1:8765/
python tools/build_demo.py --out /tmp/homeguard-demo.html
NODE_PATH=/tmp/fe-test/node_modules node tools/check_demo.js /tmp/homeguard-demo.html
```

**Bugs found and fixed by the harness:**
- Views registered before `HG.views` existed.
- Charts drew from inside the base constructor, before the subclass fields were set.
- `append()` was not variadic.
- Gauge colour for NaN values.
- Incident and IP POSTs expected bare objects instead of `{incident}` and `{asset}`.
- A regex containing `</` broke inlining.
- `localStorage` and `history.replaceState` threw on `file://`.

## 7. Known gaps

- No real-browser run, because no headless browser is installed. jsdom does no layout or painting: canvas drawing runs against a mock context (all chart and map code paths execute without throwing), but the pixels and the responsive CSS were not checked visually. **Please open it once in Chrome, Firefox and Safari at desktop and phone widths.**
- The login page was checked statically in jsdom. A live sign-in against an auth-enabled server was not run from the UI; the back-end hand-off covers auth end-to-end.
- Sound uses WebAudio and is untested in jsdom, which has no WebAudio. It is off by default and is only started after a click.
- The replay `demo.json` is 644 KB. That is fine locally, but it could be gzip-served.

## 8. Requests for the Back-end / Manager

1. *(Optional)* Per-second `threats` in `stats.stats`, so the overview sparkline doesn't have to derive it from alerts.
2. *(Optional)* Add `retry=N` to the JSON 429 response for a fetch-based login. The page currently uses the form POST, which already works.
3. If a CSP with `script-src` is ever added, `login.html` has one inline script. Allow it with a hash, or ask me to move it to `static/js/login.js`. `index.html` has no inline script.
4. README (manager-owned): add "Offline demo: `python tools/build_demo.py --out demo.html`" and "UI tests: see `docs/handoffs/frontend.md` §6".
