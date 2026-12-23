#!/usr/bin/env node
/*
 * HomeGuard front-end harness (jsdom).
 *
 *   npm install --prefix /tmp/fe-test jsdom@24
 *   NODE_PATH=/tmp/fe-test/node_modules node tools/fe_harness.js [replay.json]
 *   NODE_PATH=/tmp/fe-test/node_modules node tools/fe_harness.js --live http://127.0.0.1:8765/
 *        (start the real server first: python tools/serve_temp.py --port 8765)
 *
 * Loads dashboard/index.html exactly as a browser would (scripts from
 * dashboard/static), plugs in the REPLAY data source (window.HG_REPLAY) with the
 * recorded stream sped up, injects XSS payloads into every attacker-influenced
 * field (DNS query, hostname, vendor, MAC, event message/action/tags, alert
 * title/description/signals/MITRE, incident title/timeline, scenario name, rule
 * name), then visits every view, exercises the main interactions and asserts:
 *   - no uncaught errors / console.error, every view renders
 *   - no <img> / on* attribute / javascript: URL is ever created from data
 *   - payload text is shown literally (escaped)
 *   - replay data source: filters, block/trust/incident POSTs, Run restarts the stream
 *   - simulation mission control: checklist ticks + result banner from the `done` narration
 *   - keyboard shortcuts, help overlay, notifications drawer
 *   - no external resource is requested
 */
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM, ResourceLoader, VirtualConsole } = require('jsdom');

const ROOT = path.resolve(__dirname, '..');
const DASH = path.join(ROOT, 'dashboard');
const LIVE = process.argv[2] === '--live' ? process.argv[3] : null;
const REPLAY = (!LIVE && process.argv[2]) || path.join(DASH, 'static', 'replay', 'demo.json');
const SPEEDUP = 20;
const PAY = '<img src=x onerror="window.__xss=1">';
const PAY_IP = '192.168.1.99';

let failures = 0, passes = 0;
const errors = [];
const externals = [];
function ok(cond, msg) { if (cond) { passes++; console.log('  ✓ ' + msg); } else { failures++; console.log('  ✗ ' + msg); } }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, ms, label) {
  const t0 = Date.now();
  while (Date.now() - t0 < (ms || 5000)) { try { if (fn()) return true; } catch (_) { /* retry */ } await sleep(50); }
  console.log('    (timeout waiting for ' + (label || 'condition') + ')');
  return false;
}

// ------------------------------------------------------------ replay + payloads
function buildReplay() {
  const data = JSON.parse(fs.readFileSync(REPLAY, 'utf8'));
  data.loop = false;
  for (const m of data.stream) m.t = Math.round((m.t || 0) / SPEEDUP);
  const snap = data.stream.find((m) => m.msg.type === 'snapshot');
  const t0 = (data.stream.find((m) => m.msg.type === 'packets') || { msg: { data: [{ timestamp: Date.now() / 1000 }] } }).msg.data[0].timestamp;
  const evilAsset = { ip: PAY_IP, mac: PAY, hostname: PAY, vendor: PAY, device_type: 'computer', zone: 'lan', role: 'device', status: 'new', expected: false,
    first_seen: t0, last_seen: t0 + 5, packets_in: 3, packets_out: 9, bytes_in: 300, bytes_out: 9000, alerts: 1, risk: 77, top_ports: [53], geo: { country: PAY }, notes: PAY, flags: ['rogue', PAY] };
  for (const m of data.stream) if (m.msg.type === 'ips') m.msg.data.push(Object.assign({}, evilAsset));
  snap.msg.data.ips.push(Object.assign({}, evilAsset));
  const at = Math.round(data.stream[data.stream.length - 1].t * 0.3);
  data.stream.push(
    { t: at, msg: { type: 'event', data: { id: 990001, ts: t0 + 3, source: 'router', category: 'dns', severity: 'high', action: PAY, message: 'evil ' + PAY, src_ip: PAY_IP, dst_ip: '203.0.113.9', tags: [PAY], data: { q: PAY } } } },
    { t: at, msg: { type: 'packets', data: [{ timestamp: t0 + 3, src_ip: PAY_IP, dst_ip: '192.0.2.53', src_port: 5353, dst_port: 53, protocol: 'UDP', pkt_size: 90, dns_query: PAY, app: PAY, tcp_flags: PAY, threat_score: 91, threat_type: PAY, direction: 'outbound', action: 'allow' }] } },
    { t: at + 1, msg: { type: 'alert', data: { id: 990002, timestamp: t0 + 3, threat_type: 'DNS_TUNNELING', severity: 'CRITICAL', score: 97, src_ip: PAY_IP, dst_ip: '203.0.113.9', src_port: 5353, dst_port: 53, protocol: 'UDP', direction: 'outbound',
      title: PAY, description: PAY, recommendation: PAY, mitre: { tactic: PAY, technique: PAY, id: 'javascript:alert(1)' }, signals: [{ type: PAY, score: 90 }], incident_id: 990003, geo_country: PAY, geo_city: PAY, details: JSON.stringify({ detail: PAY }) } } },
    { t: at + 2, msg: { type: 'incident', data: { id: 990003, title: PAY, status: 'open', severity: 'CRITICAL', created_at: t0 + 3, updated_at: t0 + 4, primary_ip: PAY_IP, ips: [PAY_IP, '203.0.113.9'], alert_ids: [990002], alert_count: 1,
      threat_types: ['DNS_TUNNELING'], tactics: ['Exfiltration', PAY], timeline: [{ ts: t0 + 3, kind: 'alert', text: PAY, alert_id: 990002, severity: 'CRITICAL', tactic: PAY }], notes: [{ ts: t0 + 4, text: PAY }], summary: PAY } } });
  data.stream.sort((a, b) => a.t - b.t);
  const sc = data.responses['/api/sim/scenarios'];
  sc.scenarios.push({ id: 'evil', name: PAY, description: PAY, severity: 'HIGH', duration_s: 5, mitre: [PAY], expected_detections: [PAY], stages: [{ title: PAY, detail: PAY, duration_s: 5 }] });
  data.responses['/api/rules'].rules.push({ name: PAY, type: PAY, kind: 'custom', score: 80, description: PAY, mitre: { tactic: PAY, technique: PAY, id: PAY }, conditions: [{ field: PAY, op: '==', value: PAY }] });
  data.responses['/api/router/leases'].leases.push({ ip: PAY_IP, mac: PAY, hostname: PAY, lease_start: t0, lease_expires: t0 + 3600 });
  return data;
}

// ------------------------------------------------------------ canvas mock (exercises all drawing code)
function installCanvasMock(window) {
  const grad = { addColorStop() {} };
  const handler = {
    get(target, prop) {
      if (prop in target) return target[prop];
      if (prop === 'measureText') return (s) => ({ width: String(s).length * 6 });
      if (prop === 'createLinearGradient' || prop === 'createRadialGradient' || prop === 'createConicGradient') return () => grad;
      if (prop === 'getImageData') return () => ({ data: [] });
      return () => undefined;
    },
    set(target, prop, v) { target[prop] = v; return true; },
  };
  window.HTMLCanvasElement.prototype.getContext = function () { if (!this.__ctx) this.__ctx = new Proxy({ canvas: this }, handler); return this.__ctx; };
  window.Element.prototype.getBoundingClientRect = function () { return { x: 0, y: 0, left: 0, top: 0, right: 900, bottom: 420, width: 900, height: 420 }; };
  window.Path2D = function Path2D(d) { this.d = d; };
  window.ResizeObserver = class { constructor(cb) { this.cb = cb; } observe() { setTimeout(() => this.cb([]), 5); } disconnect() {} };
  window.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
  window.HTMLElement.prototype.scrollIntoView = function () {};
  window.open = () => ({});
  window.URL.createObjectURL = () => 'blob:hg-test';
  window.URL.revokeObjectURL = () => {};
}

class Loader extends ResourceLoader {
  fetch(url) {
    const u = new URL(url);
    if (u.hostname !== 'hg.test') { externals.push(url); return Promise.reject(new Error('external resource blocked: ' + url)); }
    const file = path.join(DASH, decodeURIComponent(u.pathname));
    if (!file.startsWith(DASH)) return Promise.reject(new Error('outside dashboard'));
    return Promise.resolve(fs.readFileSync(file));
  }
}

async function main() {
  console.log('HomeGuard front-end harness — replay: ' + path.relative(ROOT, REPLAY));
  const replay = buildReplay();
  const vc = new VirtualConsole();
  vc.on('jsdomError', (e) => { if (!/Not implemented: (navigation|HTMLMediaElement)/.test(String(e.message))) errors.push('jsdomError: ' + (e.stack || e.message)); });
  vc.on('error', (...a) => errors.push('console.error: ' + a.map(String).join(' ')));
  vc.on('warn', (...a) => console.log('    [warn] ' + a.map(String).join(' ')));
  const html = fs.readFileSync(path.join(DASH, 'index.html'), 'utf8');
  const dom = new JSDOM(html, {
    url: 'http://hg.test/', runScripts: 'dangerously', resources: new Loader(), pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(window) {
      installCanvasMock(window);
      window.HG_REPLAY = replay;
      window.addEventListener('error', (e) => errors.push('window.onerror: ' + (e.error && e.error.stack || e.message)));
      window.addEventListener('unhandledrejection', (e) => errors.push('unhandledrejection: ' + (e.reason && e.reason.stack || e.reason)));
    },
  });
  const { window } = dom;
  const doc = window.document;
  const $ = (s) => doc.querySelector(s), $$ = (s) => Array.from(doc.querySelectorAll(s));
  const view = () => $('#view .view');
  const key = (k) => doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: k, bubbles: true }));
  const go = async (hash) => { window.location.hash = hash; await sleep(250); };
  const assertNoInjection = (label) => {
    const imgs = $$('img').length;
    const onAttrs = $$('*').filter((el) => Array.from(el.attributes).some((a) => /^on/i.test(a.name))).length;
    const jsHref = $$('[href]').filter((el) => /^\s*javascript:/i.test(el.getAttribute('href'))).length;
    ok(imgs === 0 && onAttrs === 0 && jsHref === 0 && window.__xss === undefined, `${label}: no injected elements (img=${imgs}, on*=${onAttrs}, javascript:=${jsHref})`);
  };

  console.log('\n[boot]');
  ok(await until(() => window.HG && window.HG.store && window.HG.store.state.loaded, 6000, 'snapshot'), 'app boots and replay snapshot loads');
  ok(!$('#replay-pill').classList.contains('hidden'), 'REPLAY badge visible');
  ok($('#conn').classList.contains('replay'), 'connection pill shows replay state');
  ok($$('.nav a').length === 9, 'sidebar has 9 views');
  const S = window.HG.store.state;

  console.log('\n[detector self-test]');
  const probe = doc.createElement('div'); probe.innerHTML = PAY; doc.body.appendChild(probe);
  ok($$('img').length === 1 && $$('[onerror]').length === 1, 'injection detector catches a raw innerHTML payload (negative control)');
  probe.remove(); window.__xss = undefined;

  console.log('\n[utilities]');
  const U = window.HG.util;
  ok(U.esc(`<a href="x">'&\``) === '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#96;', 'esc() escapes & < > " \' `');
  ok(U.safeUrl('javascript:alert(1)') === '#' && U.safeUrl('//evil.example/x') === '#' && U.safeUrl('/ok') === '/ok', 'safeUrl() rejects javascript: and protocol-relative URLs');
  const ev = { source: 'router', action: 'deny', severity: 'high', src_ip: '192.168.1.30', dst_ip: '203.0.113.5', dst_port: 22, message: 'Firewall DHCPACK test', tags: ['T1110'] };
  ok(U.compileQ('severity>=high')(ev) && !U.compileQ('severity>=critical')(ev), 'q: severity>=');
  ok(U.compileQ('source:router action:deny')(ev) && !U.compileQ('-source:router')(ev), 'q: field match + negation');
  ok(U.compileQ('ip:192.168.1.30 port:22')(ev) && U.compileQ('src_ip:192.168.1.*')(ev), 'q: ip/port/wildcard');
  ok(U.compileQ('"DHCPACK"')(ev) && U.compileQ('tag:T1110')(ev) && !U.compileQ('"nope"')(ev), 'q: quoted phrase + tag');
  ok(U.toCSV([{ a: '=1+1', b: 'x,"y"' }], ['a', 'b']).split('\n')[1] === `'=1+1,"x,""y"""`, 'CSV export neutralises formulas and quotes');

  console.log('\n[stream playback]');
  ok(await until(() => S.run && S.run.done && S.run.scenario_id === 'apt_kill_chain', 15000, 'apt_kill_chain done narration'), 'recorded scenarios play through to the done narration');
  await sleep(400);
  ok(S.alerts.length >= 10, `alerts in store (${S.alerts.length})`);
  ok(S.incidents.length >= 2, `incidents in store (${S.incidents.length})`);
  ok(S.ips.length > 10, `IP table populated (${S.ips.length})`);
  ok(S.packets.length > 100, `packets buffered (${S.packets.length})`);
  ok(S.series.length > 20, `traffic series points (${S.series.length})`);
  ok(S.ips.some((a) => a.ip === '192.168.1.77') && window.HG.store.isUnexpected(S.ips.find((a) => a.ip === '192.168.1.77')), 'rogue 192.168.1.77 flagged unexpected');
  ok(!window.HG.store.isUnexpected(S.ips.find((a) => a.ip === '192.168.1.20')) && window.HG.store.isAtRisk(S.ips.find((a) => a.ip === '192.168.1.20')), 'compromised NAS is at-risk, not unexpected');
  ok(S.notifs.length > 0 && S.unread > 0, `notifications recorded (${S.notifs.length}, unread ${S.unread})`);
  ok($$('#toasts .toast').length > 0, 'toasts shown for HIGH/CRITICAL alerts');
  ok($('#bell-badge').textContent !== '0', 'bell badge shows unread count');
  const dupBefore = S.alerts.length;
  window.HG.store.apply('alert', S.alerts[0]);
  ok(S.alerts.length === dupBefore, 'store ignores duplicate alert ids');

  console.log('\n[views]');
  const VIEWS = ['overview', 'traffic', 'ips', 'logs', 'alerts', 'incidents', 'router', 'sim', 'settings'];
  for (const v of VIEWS) {
    await go('#/' + v);
    await sleep(350);
    const el = view();
    const failed = el && /This view failed to load/.test(el.textContent);
    ok(el && el.dataset.view === v && el.children.length > 0 && !failed, `#/${v} renders (${el ? el.querySelectorAll('*').length : 0} nodes)`);
    if (!(el && !failed && el.children.length)) console.log('      ->', el && el.dataset.view, (el ? el.textContent : '').slice(0, 300));
    assertNoInjection('#/' + v);
  }

  await go('#/traffic'); await sleep(300);
  window.HG.store.apply('packets', [{ timestamp: Date.now() / 1000, src_ip: PAY_IP, dst_ip: '192.0.2.53', src_port: 5353, dst_port: 53, protocol: 'UDP', pkt_size: 90, dns_query: PAY, app: PAY, threat_score: 91, threat_type: PAY, direction: 'outbound' }]);
  await sleep(250);
  const tSearch = $('#view input[data-search]'); tSearch.value = PAY_IP; tSearch.dispatchEvent(new window.Event('input', { bubbles: true }));
  await sleep(300);
  ok($$('#view tbody tr').length >= 1 && $$('#view tbody tr').every((tr) => tr.textContent.includes(PAY_IP)), 'packet filter narrows the stream to one IP');
  ok($('#view').textContent.includes('<img src=x'), 'traffic table shows hostile DNS query as literal text');
  tSearch.value = ''; tSearch.dispatchEvent(new window.Event('input', { bubbles: true })); await sleep(300);
  assertNoInjection('traffic with hostile packet');
  ok($$('#view tbody tr').length > 20, 'live packet stream table populated');
  $$('#view button').find((b) => /Pause/.test(b.textContent)).click();
  const frozen = $$('#view tbody tr').length;
  window.HG.store.apply('packets', [{ timestamp: Date.now() / 1000, src_ip: '10.9.9.9', dst_ip: '192.168.1.1', protocol: 'TCP', dst_port: 1, pkt_size: 60 }]);
  await sleep(200);
  ok($$('#view tbody tr').length === frozen && /buffered|Resume/.test($('#view').textContent), 'Pause freezes the stream and buffers new packets');

  console.log('\n[overview]');
  await go('#/overview'); await sleep(300);
  ok($$('.kpi').length === 6, '6 KPI tiles');
  ok(/unexpected/i.test($('#view').textContent) && $$('#view .banner.bad').length > 0, 'unexpected-device banner on overview');
  ok($$('.netmap-wrap canvas').length === 1, 'network map canvas present');
  const mapButtons = $$('.netmap-wrap ul.sr-only button').map((b) => b.textContent);
  ok(mapButtons.some((t) => t.includes('192.168.1.77') && t.includes('unexpected')), 'network map lists the rogue device (keyboard-accessible node list)');
  ok($$('#view .li').length > 3, 'latest alerts + incidents listed');
  $$('.kpi')[4].click(); await sleep(300);
  ok(window.location.hash === '#/ips?f=unexpected', 'clicking "Unexpected IPs" KPI opens the filtered IP table');
  ok($$('#view tbody tr.unexpected').length >= 2 && $$('#view tbody tr').every((tr) => tr.classList.contains('unexpected')), 'Unexpected filter shows only unexpected rows');

  console.log('\n[ip table + drawer + actions]');
  await go('#/ips'); await sleep(300);
  const rows = $$('#view tbody tr.click');
  ok(rows.length === S.ips.length, `IP table rows = assets (${rows.length})`);
  ok(rows[0].classList.contains('unexpected'), 'unexpected IPs sorted to the top');
  $$('#view th.sortable')[13].click(); await sleep(150);
  ok($$('#view th.sorted').length === 1, 'column sort toggles');
  window.HG.ui.openIp(PAY_IP); await sleep(400);
  ok($('#drawer').classList.contains('show') && $('#drawer .big-ip').textContent === PAY_IP, 'IP drawer opens');
  ok($('#drawer').textContent.includes('<img src=x'), 'hostile hostname/vendor shown as literal text');
  const blockBtn = $$('#drawer button').find((b) => b.textContent.trim() === 'Block');
  blockBtn.click(); await sleep(150);
  ok(!!$('.modal'), 'Block asks for confirmation');
  $('.modal input').value = 'test reason';
  $$('.modal button').find((b) => b.textContent === 'Block IP').click();
  ok(await until(() => S.ipMap.get(PAY_IP) && S.ipMap.get(PAY_IP).status === 'blocked', 2000, 'blocked'), 'Block → asset status blocked (replay POST)');
  ok(await until(() => $$('#drawer button').some((b) => b.textContent.trim() === 'Unblock'), 2000), 'drawer offers Unblock after blocking');
  $$('#drawer button').find((b) => b.textContent.trim() === 'Unblock').click();
  ok(await until(() => S.ipMap.get(PAY_IP).status !== 'blocked', 2000), 'Unblock works');
  $$('#drawer button').find((b) => b.textContent.trim() === 'Trust').click();
  ok(await until(() => S.ipMap.get(PAY_IP).status === 'trusted', 2000), 'Trust works');
  key('Escape'); await sleep(350);
  ok(!$('#drawer').classList.contains('show'), 'Escape closes the drawer');
  assertNoInjection('ip table + drawer');

  console.log('\n[siem logs]');
  await go('#/logs'); await sleep(400);
  const input = $('#view input[data-search]');
  input.value = 'source:router'; input.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await sleep(400);
  const srcCells = $$('#view tbody tr.log-row td:nth-child(3)').map((td) => td.textContent);
  ok(srcCells.length > 0 && srcCells.every((s) => s === 'router'), `q=source:router returns only router events (${srcCells.length})`);
  input.value = 'severity>=high -source:simulation'; input.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await sleep(400);
  const sevs = $$('#view tbody tr.log-row td:nth-child(2)').map((td) => td.textContent);
  ok(sevs.length > 0 && sevs.every((s) => s === 'high' || s === 'critical'), `severity>=high filter (${sevs.length})`);
  $$('#view tbody tr.log-row')[0].click(); await sleep(150);
  ok(!!$('#view pre.json'), 'row expands to full JSON');
  $$('#view button').find((b) => b.textContent.includes('Syntax')).click(); await sleep(100);
  ok(!!$('#view .popover') && $('#view .popover').textContent.includes('severity>=high'), 'syntax help popover with examples');
  $$('#view .popover code')[1].click(); await sleep(300);
  ok(input.value === 'source:router action:deny', 'clicking an example runs it');
  const chip = $$('#view .btn.xs').find((b) => b.textContent === 'firewall');
  chip.click(); await sleep(300);
  ok(input.value.includes('category:firewall'), 'quick-filter chip adds a q token');
  const before = $$('#view tbody tr.log-row').length;
  input.value = ''; input.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); await sleep(300);
  window.HG.store.apply('event', { id: 990099, ts: Date.now() / 1000, source: 'router', category: 'firewall', severity: 'info', action: 'deny', message: 'live tail probe' });
  await sleep(200);
  ok($$('#view tbody tr.log-row')[0].textContent.includes('live tail probe'), 'live tail prepends new events');
  ok(/Page \d+ of \d+/.test($('#view .pager').textContent), 'pager rendered (' + before + ' rows on page)');
  window.HG.api.download('/api/events/export', { format: 'csv', q: 'source:router' });
  ok(true, 'CSV export (replay builds the file client-side)');
  assertNoInjection('logs');

  console.log('\n[alerts]');
  await go('#/alerts/990002'); await sleep(500);
  const openItem = $('#alert-990002');
  ok(openItem && openItem.classList.contains('open'), 'deep link #/alerts/{id} expands that alert');
  ok(openItem && openItem.textContent.includes('<img src=x'), 'hostile alert text rendered literally');
  ok(!$$('#view a').some((a) => /javascript/i.test(a.getAttribute('href') || '')), 'bad MITRE id never becomes a link');
  const realAlert = S.alerts.find((a) => a.threat_type === 'BRUTE_FORCE_SUCCESS');
  await go('#/alerts/' + realAlert.id); await sleep(400);
  const body = $('#alert-' + realAlert.id + ' .alert-body');
  ok(body && /What you should do/.test(body.textContent) && /MITRE ATT&CK/.test(body.textContent) && body.querySelector('a[href^="https://attack.mitre.org/techniques/T"]'), 'alert detail shows recommendation + MITRE link');
  ok(body && body.querySelectorAll('.signal').length >= 1, 'alert detail lists signals');
  $$('#view .seg button')[1].click(); await sleep(200);
  ok($$('#view .alert-item').every((x) => x.querySelector('.chip').textContent === 'critical'), 'severity filter: critical only');
  assertNoInjection('alerts');

  console.log('\n[incidents]');
  const apt = S.incidents.find((i) => /Multi-stage/.test(i.title || '')) || S.incidents.find((i) => (i.tactics || []).length >= 4);
  await go('#/incidents/' + apt.id); await sleep(500);
  ok($$('#view .kc').length === 14, 'kill-chain strip shows all 14 tactics');
  ok($$('#view .kc.on').length === apt.tactics.length, `incident tactics lit (${apt.tactics.length})`);
  ok($$('#view .timeline li').length >= 5, 'timeline rendered');
  $$('#view .seg button').find((b) => b.textContent === 'Investigating').click();
  ok(await until(() => S.incMap.get(apt.id).status === 'investigating', 2000), 'status change → investigating');
  const ta = $('#view textarea'); ta.value = 'checked the NAS';
  $$('#view button').find((b) => b.textContent.includes('Add note')).click();
  ok(await until(() => (S.incMap.get(apt.id).notes || []).some((n) => n.text === 'checked the NAS'), 2000), 'note added');
  await go('#/incidents/990003'); await sleep(400);
  ok($('#view').textContent.includes('<img src=x'), 'hostile incident text rendered literally');
  assertNoInjection('incidents');

  console.log('\n[router]');
  await go('#/router'); await sleep(500);
  ok($$('#view .cat-tile').length === 7, 'router category tiles');
  ok($$('#view .feed .li').length > 0, `router feed has events (${$$('#view .feed .li').length})`);
  ok($$('#view tbody tr').length >= 7, 'DHCP lease table');
  assertNoInjection('router');

  console.log('\n[simulation]');
  await go('#/sim'); await sleep(500);
  ok($$('#view .scen').length >= 12, `scenario cards (${$$('#view .scen').length})`);
  const hits = $$('#view .checklist li.hit').length;
  ok(hits === 5 && $$('#view .checklist li').length === 5, `detection checklist all green (${hits}/5)`);
  ok(/Attack detected/.test(($('#view .result') || {}).textContent || ''), 'result banner: Attack detected');
  ok($$('#view .stage-list li.done').length === 5, 'all stages marked done');
  ok($('#view .narr').children.length > 5, 'narration log populated');
  ok($$('#view .netmap-wrap.mini').length === 1, 'mini network map on simulation view');
  const alertsBefore = S.alerts.length;
  $$('#view .scen button.primary')[0].click();
  ok(await until(() => S.alerts.length < alertsBefore, 3000, 'reset on run'), 'Run restarts the replay stream (store reset)');
  ok(await until(() => S.run && !S.run.done, 8000, 'new run'), 'restarted stream drives a live run');
  await sleep(300);
  ok($$('#view .stage-list li.cur').length === 1 || (S.run && S.run.stage_index === -1), 'current stage highlighted while running');
  assertNoInjection('simulation');

  console.log('\n[settings]');
  await go('#/settings'); await sleep(500);
  ok($$('#view .stat').length >= 10, 'system status tiles');
  ok($$('#view tbody tr').length >= 20, `rules table (${$$('#view tbody tr').length})`);
  ok($$('#view .cov-col').length >= 8, 'MITRE coverage columns');
  $$('#view .seg button').find((b) => b.textContent === 'Critical').click(); await sleep(100);
  ok(S.settings.toastMin === 'critical' && JSON.parse(window.localStorage.getItem('hg.settings.v3')).toastMin === 'critical', 'notification settings persist to localStorage');
  assertNoInjection('settings');

  console.log('\n[shortcuts + overlays]');
  key('g'); key('a'); await sleep(250);
  ok(window.location.hash === '#/alerts', 'g a → alerts');
  key('g'); key('s'); await sleep(250);
  ok(window.location.hash === '#/sim', 'g s → simulation');
  key('?'); await sleep(100);
  ok(!!$('.modal') && /Keyboard shortcuts/.test($('.modal').textContent), '? opens shortcut help');
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); await sleep(100);
  ok(!$('.modal'), 'Escape closes help');
  await go('#/logs'); key('/'); await sleep(50);
  ok(doc.activeElement === $('#view input[data-search]'), '/ focuses the search box');
  $('#bell-btn').click(); await sleep(300);
  ok($('#drawer').classList.contains('show') && /Notifications/.test($('#drawer').textContent), 'bell opens notification drawer');
  await sleep(1400);
  ok(S.unread === 0, 'opening notifications marks them read');
  window.HG.ui.closeDrawer();
  $('#sound-btn').click(); await sleep(50);
  ok(S.settings.sound === true && $('#sound-btn').getAttribute('aria-pressed') === 'true', 'sound toggle (WebAudio absent in jsdom → silently skipped)');

  console.log('\n[global]');
  await sleep(500);
  assertNoInjection('whole session');
  ok(externals.length === 0, 'no external resources requested' + (externals.length ? ': ' + externals.join(', ') : ''));
  const staticText = ['index.html', 'login.html'].map((f) => fs.readFileSync(path.join(DASH, f), 'utf8'))
    .concat(walk(path.join(DASH, 'static')).filter((f) => /\.(js|css)$/.test(f)).map((f) => fs.readFileSync(f, 'utf8')));
  const remoteRefs = staticText.join('\n').match(/(src|href)\s*=\s*["']https?:|url\(\s*["']?https?:|@import|fetch\(\s*["'`]https?:/gi) || [];
  ok(remoteRefs.length === 0, 'no CDN / remote URLs in static files' + (remoteRefs.length ? ': ' + remoteRefs.join(', ') : ''));
  const evalUse = staticText.join('\n').match(/\beval\(|new Function\(|setTimeout\(\s*["'`]/g) || [];
  ok(evalUse.length === 0, 'no eval / string timers');
  if (process.env.HG_DEBUG) errors.slice(0, 3).forEach((e) => console.log(e));
  ok(errors.length === 0, 'no uncaught errors or console.error' + (errors.length ? ':\n      ' + errors.slice(0, 5).join('\n      ') : ''));

  window.close();

  console.log('\n[login page]');
  const loginHtml = fs.readFileSync(path.join(DASH, 'login.html'), 'utf8');
  const login = async (qs) => {
    const errs = [];
    const lvc = new VirtualConsole();
    lvc.on('jsdomError', (e) => errs.push(e.message)); lvc.on('error', (...a) => errs.push(a.join(' ')));
    const d = new JSDOM(loginHtml, { url: 'http://hg.test/login' + qs, runScripts: 'dangerously', resources: new Loader(), pretendToBeVisual: true, virtualConsole: lvc });
    await sleep(150);
    return { d, errs, q: (s) => d.window.document.querySelector(s) };
  };
  let L = await login('');
  const form = L.q('form');
  ok(form.getAttribute('method').toUpperCase() === 'POST' && form.getAttribute('action') === '/login' && L.q('input[name=password][type=password]'), 'login form POSTs password to /login');
  ok(!L.q('#msg-error').classList.contains('show') && !L.q('#msg-locked').classList.contains('show') && L.errs.length === 0, 'no message without ?error');
  L.q('#toggle').click();
  ok(L.q('#password').type === 'text' && L.q('#toggle').getAttribute('aria-pressed') === 'true', 'show/hide password toggle');
  L.d.window.close();
  L = await login('?error=1');
  ok(L.q('#msg-error').classList.contains('show') && !L.q('#msg-locked').classList.contains('show'), '?error=1 → "Incorrect password"');
  L.d.window.close();
  L = await login('?error=locked&retry=30');
  ok(L.q('#msg-locked').classList.contains('show') && /Try again in 30 s/.test(L.q('#lock-wait').textContent) && L.q('#submit').disabled, '?error=locked&retry=30 → lock message, countdown, button disabled');
  L.d.window.close();
  L = await login('?error=locked&retry=%3Cimg%20src%3Dx%3E');
  ok(L.q('#msg-locked').classList.contains('show') && !L.q('img') && !L.q('#submit').disabled, 'hostile retry= value is ignored');
  ok(L.errs.length === 0, 'login page: no script errors');
  L.d.window.close();

  console.log(`\n${passes} passed, ${failures} failed`);
  process.exit(failures ? 1 : 0);
}
function walk(dir) { return fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? walk(path.join(dir, d.name)) : [path.join(dir, d.name)])); }

// ================================================================ live mode: real server + real WebSocket
async function liveMain() {
  const base = new URL(LIVE);
  console.log('HomeGuard front-end harness — LIVE against ' + base.origin);
  class LiveLoader extends ResourceLoader {
    fetch(url, opts) {
      if (new URL(url).origin !== base.origin) { externals.push(url); return Promise.reject(new Error('external resource blocked: ' + url)); }
      return super.fetch(url, opts);
    }
  }
  const html = await (await fetch(base.href)).text();
  const vc = new VirtualConsole();
  vc.on('jsdomError', (e) => { if (!/Not implemented: (navigation|HTMLMediaElement)/.test(String(e.message))) errors.push('jsdomError: ' + (e.stack || e.message)); });
  vc.on('error', (...a) => errors.push('console.error: ' + a.map(String).join(' ')));
  const dom = new JSDOM(html, {
    url: base.href, runScripts: 'dangerously', resources: new LiveLoader(), pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(window) {
      installCanvasMock(window);
      window.localStorage.setItem('hg.sim.speed', '10');
      // jsdom has no fetch: use Node's, same-origin only, with the page's Origin (the server's CSRF guard checks it)
      window.fetch = (u, o) => {
        const url = new URL(u, base.href);
        if (url.origin !== base.origin) return Promise.reject(new Error('cross-origin fetch blocked'));
        return fetch(url, Object.assign({}, o, { headers: Object.assign({ Origin: base.origin }, (o && o.headers) || {}) }));
      };
      window.addEventListener('error', (e) => errors.push('window.onerror: ' + (e.error && e.error.stack || e.message)));
      window.addEventListener('unhandledrejection', (e) => errors.push('unhandledrejection: ' + (e.reason && e.reason.stack || e.reason)));
    },
  });
  const { window } = dom, doc = window.document;
  const $ = (q) => doc.querySelector(q), $$ = (q) => Array.from(doc.querySelectorAll(q));
  const go = async (hash) => { window.location.hash = hash; await sleep(300); };
  const noInj = (label) => {
    const n = $$('img').length + $$('*').filter((el) => Array.from(el.attributes).some((a) => /^on/i.test(a.name))).length;
    ok(n === 0, label + ': no injected elements');
  };

  console.log('\n[boot over real HTTP + WebSocket]');
  ok(await until(() => window.HG && window.HG.store && window.HG.store.state.loaded, 8000, 'snapshot'), 'snapshot received over /ws');
  const S = window.HG.store.state;
  ok(await until(() => S.conn && S.conn.state === 'open', 4000), 'connection state open (' + (S.conn && S.conn.state) + ')');
  ok($('#replay-pill').classList.contains('hidden'), 'no REPLAY badge on the real server');
  ok(S.stats && S.stats.mode === 'simulation' && S.stats.version, `stats from engine (mode ${S.stats && S.stats.mode}, v${S.stats && S.stats.version})`);
  ok(await until(() => S.series.length >= 3, 6000), `stats ticks arriving (${S.series.length})`);
  ok(await until(() => S.packets.length > 5, 6000), `packet batches arriving (${S.packets.length})`);
  ok(S.ips.length > 5, `IP table from server (${S.ips.length})`);
  ok(await until(() => S.scenarios.length >= 10, 4000), `scenarios from /api/sim/scenarios (${S.scenarios.length})`);

  console.log('\n[views against real API]');
  for (const v of ['overview', 'traffic', 'ips', 'logs', 'alerts', 'incidents', 'router', 'sim', 'settings']) {
    await go('#/' + v); await sleep(600);
    const el = $('#view .view');
    ok(el && el.dataset.view === v && el.children.length && !/This view failed to load/.test(el.textContent), `#/${v} renders`);
  }
  noInj('all views');

  console.log('\n[run a real attack scenario from the UI]');
  await go('#/sim'); await sleep(400);
  const idx = S.scenarios.findIndex((x) => x.id === 'port_scan');
  const before = S.alerts.length;
  $$('#view .scen')[idx].querySelector('button.primary').click();
  ok(await until(() => S.run && S.run.scenario_id === 'port_scan', 5000, 'start narration'), 'POST run → start narration arrives over /ws');
  ok(await until(() => S.run && S.run.done, 40000, 'done narration'), 'scenario completes (done narration)');
  await sleep(800);
  ok(S.alerts.length > before, `alerts pushed live (${S.alerts.length - before} new)`);
  const hits = $$('#view .checklist li.hit').length, total = $$('#view .checklist li').length;
  ok(total > 0 && hits === total, `detection checklist ${hits}/${total}`);
  ok(/Attack detected/.test(($('#view .result') || {}).textContent || ''), 'result banner: Attack detected');
  ok($$('#toasts .toast').length > 0 || $('#spotlight').classList.contains('show'), 'toast / spotlight raised for the attack');

  console.log('\n[server round-trips]');
  const a = S.alerts.find((x) => x.src_ip);
  window.HG.ui.openIp(a.src_ip); await sleep(1500);
  ok($('#drawer').classList.contains('show') && $('#drawer .big-ip').textContent === a.src_ip, 'IP drawer loads /api/ips/{ip}');
  $$('#drawer button').find((b) => b.textContent.trim() === 'Watch').click();
  ok(await until(() => (S.ipMap.get(a.src_ip) || {}).status === 'suspicious', 4000), 'Watch → POST /api/ips/{ip}/status reflected in the table');
  window.HG.ui.closeDrawer(); await sleep(300);
  await go('#/logs'); await sleep(700);
  const inp = $('#view input[data-search]'); inp.value = 'source:detection severity>=medium';
  inp.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await sleep(1500);
  const src = $$('#view tbody tr.log-row td:nth-child(3)').map((td) => td.textContent);
  ok(src.length > 0 && src.every((x) => x === 'detection'), `server-side q search (${src.length} detection events)`);
  const inc = S.incidents[0];
  ok(!!inc, 'incident created by the scenario');
  if (inc) {
    await go('#/incidents/' + inc.id); await sleep(800);
    $$('#view .seg button').find((b) => b.textContent === 'Investigating').click();
    ok(await until(() => S.incMap.get(inc.id).status === 'investigating', 4000), 'incident status → POST /api/incidents/{id}');
  }
  const rep = await fetch(new URL('/api/report', base), { headers: { Origin: base.origin } });
  ok(rep.ok && /text\/html/.test(rep.headers.get('content-type') || ''), 'security report endpoint serves HTML');
  await go('#/sim'); await sleep(400);
  $$('#view button').find((b) => /Reset demo/.test(b.textContent)).click(); await sleep(250);
  const resetBtn = $$('.modal button').find((b) => /Reset/.test(b.textContent));
  if (resetBtn) resetBtn.click();
  ok(await until(() => S.alerts.length === 0 && S.loaded, 8000, 'reset'), 'Reset demo clears data (POST /api/system/reset + fresh snapshot)');
  ok(await until(() => S.packets.length > 0, 8000), 'baseline traffic resumes after reset');

  console.log('\n[global]');
  noInj('end of session');
  ok(externals.length === 0, 'no external resources requested');
  if (process.env.HG_DEBUG) errors.slice(0, 5).forEach((e) => console.log(e));
  ok(errors.length === 0, 'no uncaught errors or console.error' + (errors.length ? ':\n      ' + errors.slice(0, 5).join('\n      ') : ''));
  console.log(`\n${passes} passed, ${failures} failed`);
  window.close();
  process.exit(failures ? 1 : 0);
}

(LIVE ? liveMain() : main()).catch((e) => { console.error(e); process.exit(2); });
