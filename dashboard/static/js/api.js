/* HomeGuard SOC — data layer. The ONLY module that talks to the server.
 *
 *   HG.api.init()                  → Promise; decides network vs replay source
 *   HG.api.get(path, params)       → Promise<json>
 *   HG.api.post(path, body)        → Promise<json>
 *   HG.api.download(path, params, filename)
 *   HG.api.reportUrl()             → URL of the HTML security report
 *   HG.api.connect({onMessage(type, data, meta), onStatus(state, info)})
 *
 * Replay source: define window.HG_REPLAY = {responses:{"/api/x": json}, stream:[{t, msg:{type,data}}], loop:true}
 * before this script runs, or open the console with ?replay=/static/replay/demo.json (same-origin paths only).
 */
(function () {
  'use strict';
  const HG = (window.HG = window.HG || {});
  const U = HG.util;

  // ------------------------------------------------------------ helpers
  function listOf(r, key) {
    if (Array.isArray(r)) return r;
    if (r && typeof r === 'object') {
      if (key && Array.isArray(r[key])) return r[key];
      for (const k in r) if (Array.isArray(r[k])) return r[k];
    }
    return [];
  }
  function qs(params) {
    if (!params) return '';
    const p = new URLSearchParams();
    for (const k in params) {
      const v = params[k];
      if (v === null || v === undefined || v === '' || v === false) continue;
      p.set(k, String(v));
    }
    const s = p.toString();
    return s ? '?' + s : '';
  }
  class ApiError extends Error {
    constructor(msg, status, body) { super(msg); this.status = status; this.body = body; }
  }
  // de-duplication of alerts/events across reconnects and snapshots
  function makeSeen(cap) {
    const set = new Set();
    const order = [];
    return {
      has: (k) => set.has(k),
      add(k) { if (k === null || k === undefined || set.has(k)) return; set.add(k); order.push(k); if (order.length > cap) set.delete(order.shift()); },
      clear() { set.clear(); order.length = 0; },
    };
  }

  // ------------------------------------------------------------ network source
  const network = {
    kind: 'network',
    async request(method, path, body) {
      const opt = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
      if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
      let res;
      try { res = await fetch(path, opt); } catch (e) { throw new ApiError('Network error — server unreachable', 0); }
      if (res.status === 401 || (res.redirected && /\/login(\?|$)/.test(res.url))) {
        location.assign('/login');
        throw new ApiError('Not signed in', 401);
      }
      const ct = res.headers.get('content-type') || '';
      let data = null;
      if (ct.includes('json')) { try { data = await res.json(); } catch (_) { data = null; } }
      else { try { data = await res.text(); } catch (_) { data = null; } }
      if (!res.ok) {
        const msg = (data && typeof data === 'object' && (data.error || data.detail)) || (typeof data === 'string' && data.length < 200 && data) || ('HTTP ' + res.status);
        throw new ApiError(typeof msg === 'string' ? msg : JSON.stringify(msg), res.status, data);
      }
      return data;
    },
    get(path, params) { return this.request('GET', path + qs(params)); },
    post(path, body) { return this.request('POST', path, body === undefined ? {} : body); },
    download(path, params, filename) {
      const a = U.h('a', { href: path + qs(params), download: filename || '' });
      document.body.appendChild(a);
      a.click();
      setTimeout(() => a.remove(), 500);
    },
    reportUrl() { return '/api/report?format=html'; },
    connect(emit, status) {
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = proto + '//' + location.host + '/ws';
      let ws = null, pingT = null, staleT = null, retryT = null, attempt = 0, stopped = false, everOpen = false;
      const armStale = () => { clearTimeout(staleT); staleT = setTimeout(() => { try { ws && ws.close(); } catch (_) { /* ignore */ } }, 40000); };
      const open = () => {
        status(everOpen ? 'reconnecting' : 'connecting', { attempt });
        try { ws = new WebSocket(url); } catch (e) { schedule(); return; }
        ws.onopen = () => {
          attempt = 0; everOpen = true;
          status('open');
          clearInterval(pingT);
          pingT = setInterval(() => { if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: 'ping' })); }, 15000);
          armStale();
        };
        ws.onmessage = (e) => {
          armStale();
          let m;
          try { m = JSON.parse(e.data); } catch (_) { return; }
          if (m && typeof m.type === 'string') emit(m.type, m.data);
        };
        ws.onclose = () => { clearInterval(pingT); clearTimeout(staleT); if (!stopped) schedule(); };
        ws.onerror = () => { /* close follows */ };
      };
      const schedule = () => {
        attempt++;
        const delay = Math.min(30000, 1000 * Math.pow(2, Math.min(attempt - 1, 5))) * (0.8 + Math.random() * 0.4);
        status(everOpen ? 'reconnecting' : 'closed', { attempt, delay });
        clearTimeout(retryT);
        retryT = setTimeout(open, delay);
      };
      open();
      return {
        close() { stopped = true; clearInterval(pingT); clearTimeout(staleT); clearTimeout(retryT); try { ws && ws.close(); } catch (_) { /* ignore */ } },
        retryNow() { attempt = 0; clearTimeout(retryT); try { ws && ws.close(); } catch (_) { /* ignore */ } if (!ws || ws.readyState === 3) open(); },
      };
    },
  };

  // ------------------------------------------------------------ replay source
  const TS_KEYS = new Set(['ts', 'timestamp', 'created_at', 'updated_at', 'first_seen', 'last_seen', 'started_at', 'ended_at',
    'lease_start', 'lease_expires', 'last_update', 'last_attempt']);
  function shiftDeep(v, off) {
    if (Array.isArray(v)) return v.map((x) => shiftDeep(x, off));
    if (v && typeof v === 'object') {
      const o = {};
      for (const k in v) {
        const x = v[k];
        o[k] = TS_KEYS.has(k) && typeof x === 'number' && x > 1e9 ? x + off : shiftDeep(x, off);
      }
      return o;
    }
    return v;
  }
  function recordedT0(data) {
    if (data.meta && +data.meta.t0) return +data.meta.t0;
    for (const m of data.stream || []) {
      const d = m.msg && m.msg.data;
      if (m.msg && m.msg.type === 'packets' && Array.isArray(d) && d.length && d[0].timestamp) return d[0].timestamp - (m.t || 0) / 1000;
    }
    for (const m of data.stream || []) {
      const d = m.msg && m.msg.data;
      if (d && typeof d === 'object' && (d.ts || d.timestamp)) return (d.ts || d.timestamp) - (m.t || 0) / 1000;
    }
    return 0;
  }

  function makeReplay(data) {
    const responses = data.responses || {};
    const stream = (data.stream || []).slice().sort((a, b) => (a.t || 0) - (b.t || 0));
    const loop = data.loop !== false;
    const T0 = recordedT0(data);
    let offset = 0, timers = [], emitFn = null, statusFn = null, loopN = 0, startedAt = 0, localId = 0;
    let st;
    const fresh = () => ({ stats: null, risk: null, alerts: new Map(), incidents: new Map(), events: [], ips: [], packets: [], series: [], sim: null, topology: null });
    st = fresh();

    function track(type, d) {
      if (type === 'snapshot' && d) {
        if (d.stats) st.stats = d.stats;
        if (d.risk) st.risk = d.risk;
        listOf(d.alerts).forEach((a) => st.alerts.set(a.id, a));
        listOf(d.incidents).forEach((i) => st.incidents.set(i.id, i));
        if (d.ips) st.ips = listOf(d.ips);
        if (d.events) st.events = listOf(d.events).slice();
        if (d.sim) st.sim = d.sim;
        if (d.topology) st.topology = d.topology;
      } else if (type === 'stats' && d) {
        if (d.stats) st.stats = d.stats;
        if (d.risk) st.risk = d.risk;
      } else if (type === 'packets') {
        const pk = listOf(d);
        st.packets.push(...pk);
        if (st.packets.length > 3000) st.packets.splice(0, st.packets.length - 3000);
        const ts = pk.length ? pk[pk.length - 1].timestamp : Date.now() / 1000;
        const pps = st.stats ? +st.stats.pps || 0 : pk.length;
        st.series.push({ ts: Math.floor(ts), packets: Math.round(pps), bytes: Math.round(((st.stats && st.stats.bps) || 0) / 8), threats: pk.filter(isThreat).length });
        if (st.series.length > 3600) st.series.shift();
      } else if (type === 'alert' && d) st.alerts.set(d.id, d);
      else if (type === 'incident' && d) st.incidents.set(d.id, d);
      else if (type === 'event' && d) { st.events.unshift(d); if (st.events.length > 5000) st.events.pop(); }
      else if (type === 'ips') st.ips = listOf(d);
      else if (type === 'sim' && d) { if (d.status) st.sim = d.status; }
    }
    const isThreat = (p) => (p.threat_type && p.threat_type !== 'CLEAN') || (+p.threat_score || 0) >= 70;

    function emit(type, d) { track(type, d); if (emitFn) emitFn(type, d); }

    function play() {
      timers.forEach(clearTimeout);
      timers = [];
      st = fresh();
      loopN++;
      startedAt = Date.now();
      offset = T0 ? Date.now() / 1000 - T0 : 0;
      if (emitFn) emitFn('reset', { replay: true, loop: loopN });
      statusFn && statusFn('replay', { loop: loopN });
      let last = 0;
      for (const m of stream) {
        if (!m || !m.msg) continue;
        last = Math.max(last, m.t || 0);
        timers.push(setTimeout(() => emit(m.msg.type, shiftDeep(m.msg.data, offset)), Math.max(0, m.t || 0)));
      }
      if (loop) timers.push(setTimeout(play, last + 6000));
    }

    const resp = (path) => (path in responses ? shiftDeep(responses[path], offset) : undefined);
    const alertsSorted = () => Array.from(st.alerts.values()).sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0));
    const incSorted = () => Array.from(st.incidents.values()).sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
    function sevFilter(list, sev) {
      if (!sev) return list;
      const s = String(sev).toLowerCase();
      if (s.endsWith('+')) { const r = U.sevRank(s.slice(0, -1)); return list.filter((a) => U.sevRank(a.severity) >= r); }
      const set = new Set(s.split(','));
      return list.filter((a) => set.has(String(a.severity).toLowerCase()));
    }
    function filterEvents(p) {
      const f = U.compileQ(p.q || '');
      const src = p.source ? new Set(String(p.source).toLowerCase().split(',')) : null;
      const cat = p.category ? new Set(String(p.category).toLowerCase().split(',')) : null;
      const sev = p.severity ? String(p.severity).toLowerCase() : null;
      const from = p.from_ts ? +p.from_ts : null, to = p.to_ts ? +p.to_ts : null;
      return st.events.filter((e) => (!src || src.has(String(e.source).toLowerCase())) && (!cat || cat.has(String(e.category).toLowerCase())) &&
        (!sev || (sev.endsWith('+') ? U.sevRank(e.severity) >= U.sevRank(sev.slice(0, -1)) : sev.split(',').includes(String(e.severity)))) &&
        (from === null || e.ts >= from) && (to === null || e.ts <= to) && f(e));
    }
    function recentPackets(seconds) {
      const lim = Date.now() / 1000 - (seconds || 300);
      return st.packets.filter((p) => (p.timestamp || 0) >= lim);
    }

    function virtualGet(path, p) {
      let m;
      switch (path) {
        case '/api/health': return { status: 'ok', mode: (st.stats && st.stats.mode) || 'simulation', version: st.stats && st.stats.version, replay: true };
        case '/api/stats': return st.stats || resp(path) || {};
        case '/api/risk': return st.risk || resp(path) || { score: 0, level: 'low', drivers: [] };
        case '/api/alerts': return { alerts: sevFilter(alertsSorted(), p.severity).slice(0, +p.limit || 200) };
        case '/api/incidents': return { incidents: incSorted().filter((i) => !p.status || i.status === p.status) };
        case '/api/ips': return { ips: st.ips };
        case '/api/events': {
          const all = filterEvents(p);
          const off = +p.offset || 0, lim = +p.limit || 100;
          return { events: all.slice(off, off + lim), total: all.length };
        }
        case '/api/traffic/packets': {
          let pk = st.packets.slice().reverse();
          if (p.threats_only && String(p.threats_only) !== 'false') pk = pk.filter(isThreat);
          return { packets: pk.slice(0, +p.limit || 200) };
        }
        case '/api/traffic/protocols': {
          const agg = {};
          for (const x of recentPackets(+p.seconds || 300)) { const k = x.protocol || 'OTHER'; (agg[k] = agg[k] || { protocol: k, packets: 0, bytes: 0 }); agg[k].packets++; agg[k].bytes += x.pkt_size || 0; }
          return { protocols: Object.values(agg).sort((a, b) => b.packets - a.packets) };
        }
        case '/api/traffic/talkers': {
          const agg = {};
          for (const x of recentPackets(+p.seconds || 300)) {
            for (const ip of [x.src_ip, x.dst_ip]) { if (!ip) continue; (agg[ip] = agg[ip] || { ip, packets: 0, bytes: 0 }); agg[ip].packets++; agg[ip].bytes += x.pkt_size || 0; }
          }
          return { talkers: Object.values(agg).sort((a, b) => b.bytes - a.bytes).slice(0, +p.limit || 10) };
        }
        case '/api/traffic/series': {
          const secs = +p.seconds || 300, bucket = Math.max(1, +p.bucket || 5), now = Math.floor(Date.now() / 1000);
          const out = [];
          for (let b = now - secs - ((now - secs) % bucket); b <= now; b += bucket) {
            const pts = st.series.filter((s) => s.ts >= b && s.ts < b + bucket);
            out.push({ ts: b, packets: pts.reduce((a, s) => a + s.packets, 0), bytes: pts.reduce((a, s) => a + s.bytes, 0), threats: pts.reduce((a, s) => a + s.threats, 0) });
          }
          return { series: out };
        }
        case '/api/sim/status': return st.sim || resp(path) || { baseline: { enabled: false }, scenario: null, last_run: null };
        case '/api/topology': return st.topology || resp(path) || { router: null, devices: [], internet: [] };
        default: break;
      }
      if ((m = path.match(/^\/api\/alerts\/(\d+)$/))) return st.alerts.get(+m[1]) || resp(path);
      if ((m = path.match(/^\/api\/incidents\/(\d+)$/))) {
        const inc = st.incidents.get(+m[1]) || resp(path);
        if (inc && !inc.alerts) return Object.assign({}, inc, { alerts: (inc.alert_ids || []).map((id) => st.alerts.get(id)).filter(Boolean) });
        return inc;
      }
      if ((m = path.match(/^\/api\/ips\/([^/]+)$/))) {
        const ip = decodeURIComponent(m[1]);
        const asset = st.ips.find((a) => a.ip === ip);
        const alerts = alertsSorted().filter((a) => a.src_ip === ip || a.dst_ip === ip);
        const events = st.events.filter((e) => e.src_ip === ip || e.dst_ip === ip).slice(0, 50);
        const packets = st.packets.filter((x) => x.src_ip === ip || x.dst_ip === ip).slice(-50).reverse();
        const incidents = incSorted().filter((i) => (i.ips || []).includes(ip));
        if (!asset && !alerts.length && !events.length) return resp(path);
        return { asset: asset || { ip, status: 'unknown', zone: U.isPrivate(ip) ? 'lan' : 'wan', flags: [], risk: 0 }, alerts, events, packets, incidents };
      }
      return undefined;
    }
    const DEFAULTS = {
      '/api/router/leases': { leases: [] }, '/api/rules': { rules: [] }, '/api/mitre': { tactics: [] },
      '/api/sim/scenarios': { scenarios: [] },
    };

    function pushEvent(fields) {
      localId++;
      const ev = Object.assign({ id: 900000000 + localId, ts: Date.now() / 1000, source: 'response', severity: 'info', tags: ['replay'], data: {} }, fields);
      emit('event', ev);
    }
    function patchAsset(ip, patch, msg) {
      let a = st.ips.find((x) => x.ip === ip);
      if (!a) { a = { ip, zone: U.isPrivate(ip) ? 'lan' : 'wan', status: 'unknown', flags: [], risk: 0 }; st.ips = st.ips.concat([a]); }
      Object.assign(a, patch);
      emit('ips', st.ips.slice());
      pushEvent({ category: 'inventory', action: patch.status || 'updated', src_ip: ip, message: msg });
      return { ok: true, replay: true, asset: Object.assign({}, a) }; // same shape as the server
    }

    return {
      kind: 'replay',
      meta: data.meta || {},
      async get(path, params) {
        const p = params || {};
        const clean = path.split('?')[0];
        let v = virtualGet(clean, p);
        if (v === undefined) v = resp(clean);
        if (v === undefined) {
          if (/^\/api\/(alerts|incidents|ips)\/[^/]+$/.test(clean)) throw new ApiError('Not found in replay', 404);
          v = DEFAULTS[clean] !== undefined ? DEFAULTS[clean] : {};
        }
        return JSON.parse(JSON.stringify(v));
      },
      async post(path, body) {
        const b = body || {};
        let m;
        if (/^\/api\/sim\/scenarios\/[^/]+\/run$/.test(path) || path === '/api/system/reset') {
          setTimeout(play, 50);
          return { ok: true, replay: true };
        }
        if ((m = path.match(/^\/api\/ips\/([^/]+)\/(block|unblock|status)$/))) {
          const ip = decodeURIComponent(m[1]);
          if (m[2] === 'block') return patchAsset(ip, { status: 'blocked', blocked: true }, `Blocked ${ip}${b.reason ? ': ' + b.reason : ''} (replay)`);
          if (m[2] === 'unblock') return patchAsset(ip, { status: 'unknown', blocked: false }, `Unblocked ${ip} (replay)`);
          return patchAsset(ip, { status: b.status || 'known', notes: b.note || '' }, `${ip} marked as ${b.status} (replay)`);
        }
        if ((m = path.match(/^\/api\/incidents\/(\d+)$/))) {
          const inc = st.incidents.get(+m[1]);
          if (!inc) throw new ApiError('Incident not found', 404);
          const now = Date.now() / 1000;
          const upd = Object.assign({}, inc, { updated_at: now, timeline: (inc.timeline || []).slice(), notes: (inc.notes || []).slice() });
          if (b.status && b.status !== inc.status) { upd.timeline.push({ ts: now, kind: 'status', text: `Status ${inc.status} → ${b.status}` }); upd.status = b.status; }
          if (b.note) { upd.notes.push({ ts: now, text: b.note }); upd.timeline.push({ ts: now, kind: 'note', text: b.note }); }
          emit('incident', upd);
          return { ok: true, replay: true, incident: upd }; // same shape as the server
        }
        if (path === '/api/rules/reload') { const r = resp('/api/rules'); return { count: listOf(r, 'rules').length, errors: [], replay: true }; }
        return { ok: true, replay: true };
      },
      download(path, params, filename) {
        const p = params || {};
        if (path.startsWith('/api/events/export')) {
          const rows = filterEvents(p);
          if ((p.format || 'csv') === 'json') U.download(filename || 'homeguard-events.json', JSON.stringify(rows, null, 2), 'application/json');
          else U.download(filename || 'homeguard-events.csv', U.toCSV(rows, ['id', 'ts', 'source', 'category', 'severity', 'action', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'message']), 'text/csv');
        }
      },
      reportUrl() {
        // Build a small self-contained report from replay state; every value escaped.
        const e = U.esc;
        const alerts = alertsSorted().slice(0, 100);
        const incs = incSorted();
        const rows = alerts.map((a) => `<tr><td>${e(U.dateTime(a.timestamp))}</td><td>${e(a.severity)}</td><td>${e(a.title || a.threat_type)}</td><td>${e(a.src_ip)} → ${e(a.dst_ip)}</td></tr>`).join('');
        const irows = incs.map((i) => `<li><b>#${e(i.id)} ${e(i.title)}</b> — ${e(i.status)}, ${e(i.severity)}; tactics: ${e((i.tactics || []).join(' → '))}</li>`).join('');
        const html = `<!DOCTYPE html><meta charset="utf-8"><title>HomeGuard security report (replay)</title><style>body{font:14px system-ui;background:#0b1220;color:#e3eaf6;padding:30px}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #223;padding:6px;text-align:left}h1{color:#22d3ee}</style>` +
          `<h1>HomeGuard security report</h1><p>Generated ${e(U.dateTime(Date.now() / 1000))} from the offline replay. Risk: ${e(st.risk ? st.risk.level + ' (' + st.risk.score + ')' : 'n/a')}.</p>` +
          `<h2>Incidents</h2><ul>${irows || '<li>None</li>'}</ul><h2>Alerts</h2><table><tr><th>Time</th><th>Severity</th><th>Threat</th><th>Flow</th></tr>${rows}</table>`;
        return URL.createObjectURL(new Blob([html], { type: 'text/html' }));
      },
      connect(emitF, statusF) {
        emitFn = emitF; statusFn = statusF;
        play();
        return { close() { timers.forEach(clearTimeout); timers = []; emitFn = null; }, retryNow() { play(); } };
      },
      elapsed() { return Date.now() - startedAt; },
      duration() { return stream.length ? stream[stream.length - 1].t || 0 : 0; },
    };
  }

  // ------------------------------------------------------------ facade
  let source = network;
  let conn = null;
  const seenAlerts = makeSeen(5000);
  const seenEvents = makeSeen(5000);
  let snapshots = 0;

  async function init() {
    if (window.HG_REPLAY && typeof window.HG_REPLAY === 'object') { source = makeReplay(window.HG_REPLAY); return source.kind; }
    const param = new URLSearchParams(location.search).get('replay');
    if (param) {
      // same-origin relative paths only: a crafted link must not pull data from elsewhere
      if (!/^\/(?!\/)[\w\-./]+\.json$/.test(param) || param.includes('..')) {
        console.warn('HomeGuard: ignoring replay URL (only same-origin /path/file.json is allowed)');
      } else {
        try {
          const res = await fetch(param, { credentials: 'same-origin' });
          if (!res.ok) throw new Error('HTTP ' + res.status);
          source = makeReplay(await res.json());
        } catch (e) {
          console.warn('HomeGuard: replay file could not be loaded, using the live server', e);
          HG.api.replayError = String(e.message || e);
        }
      }
    }
    return source.kind;
  }

  function connect(handlers) {
    if (conn) conn.close();
    snapshots = 0;
    const emit = (type, data) => {
      let meta = {};
      if (type === 'reset') { seenAlerts.clear(); seenEvents.clear(); snapshots = 0; }
      else if (type === 'snapshot' && data) {
        meta = { first: snapshots === 0 };
        snapshots++;
        listOf(data.alerts).forEach((a) => { if (!seenAlerts.has(a.id)) { a.__missed = !meta.first; seenAlerts.add(a.id); } });
        listOf(data.events).forEach((e) => seenEvents.add(e.id));
      } else if (type === 'alert' && data) {
        if (data.id !== undefined && seenAlerts.has(data.id)) return;
        seenAlerts.add(data.id);
      } else if (type === 'event' && data) {
        if (data.id !== undefined && seenEvents.has(data.id)) return;
        seenEvents.add(data.id);
      }
      try { handlers.onMessage && handlers.onMessage(type, data, meta); } catch (e) { console.error('HomeGuard handler error', type, e); }
    };
    const status = (s, info) => { try { handlers.onStatus && handlers.onStatus(s, info || {}); } catch (e) { console.error(e); } };
    conn = source.connect(emit, status);
    return conn;
  }

  HG.api = {
    init,
    get: (path, params) => source.get(path, params),
    post: (path, body) => source.post(path, body),
    download: (path, params, filename) => source.download(path, params, filename),
    reportUrl: () => source.reportUrl(),
    connect,
    retryNow: () => conn && conn.retryNow(),
    get isReplay() { return source.kind === 'replay'; },
    get replayMeta() { return source.meta || null; },
    replayProgress: () => (source.kind === 'replay' ? { elapsed: source.elapsed(), duration: source.duration() } : null),
    listOf, ApiError, _makeReplay: makeReplay,
  };
})();
