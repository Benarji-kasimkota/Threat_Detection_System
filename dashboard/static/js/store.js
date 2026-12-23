/* HomeGuard SOC — central store. api.js messages → state → batched change notifications to views. */
(function () {
  'use strict';
  const HG = (window.HG = window.HG || {});
  const U = HG.util;
  const listOf = (r, k) => HG.api.listOf(r, k);

  const CAP = { alerts: 1000, events: 1500, packets: 1500, series: 900, hist: 120, notifs: 120, log: 300 };
  const SETTINGS_KEY = 'hg.settings.v3';
  const DEFAULT_SETTINGS = { sound: false, toastMin: 'high', spotlight: true, motion: 'auto', mapRate: 40 };

  function loadSettings() {
    try { return Object.assign({}, DEFAULT_SETTINGS, JSON.parse(U.store.get(SETTINGS_KEY) || '{}')); } catch (_) { return Object.assign({}, DEFAULT_SETTINGS); }
  }

  const S = {
    stats: null, risk: null,
    alerts: [], alertMap: new Map(),
    incidents: [], incMap: new Map(),
    ips: [], ipMap: new Map(),
    events: [], packets: [], lastBatch: [],
    series: [],          // [{ts, pps, bps, threats, alerts}] one per stats tick
    hist: [],            // KPI history for sparklines
    sim: null, topology: null, run: null, scenarios: [],
    conn: { state: 'connecting', info: {} },
    notifs: [], unread: 0,
    hot: new Map(),      // ip → {until, sev}
    settings: loadSettings(),
    loaded: false,
    pendingThreats: 0, pendingAlerts: 0,
  };

  // ------------------------------------------------------------ pub/sub
  const subs = new Set();       // {keys:Set|null, fn}
  const evSubs = new Map();     // name → Set(fn)
  let dirty = new Set();
  let flushT = null;
  function changed(...keys) {
    keys.forEach((k) => dirty.add(k));
    if (flushT) return;
    const run = () => {
      flushT = null;
      const d = dirty;
      dirty = new Set();
      for (const s of Array.from(subs)) {
        if (!s.keys || [...s.keys].some((k) => d.has(k))) { try { s.fn(d); } catch (e) { console.error('HomeGuard view update failed', e); } }
      }
    };
    flushT = (!document.hidden && window.requestAnimationFrame) ? requestAnimationFrame(run) : setTimeout(run, 30);
  }
  function on(keys, fn) {
    const s = { keys: keys ? new Set([].concat(keys)) : null, fn };
    subs.add(s);
    return () => subs.delete(s);
  }
  function onEvent(name, fn) { if (!evSubs.has(name)) evSubs.set(name, new Set()); evSubs.get(name).add(fn); return () => evSubs.get(name).delete(fn); }
  function fire(name, payload) { const set = evSubs.get(name); if (set) for (const fn of Array.from(set)) { try { fn(payload); } catch (e) { console.error(e); } } }

  // ------------------------------------------------------------ helpers
  const isThreat = (p) => (p.threat_type && p.threat_type !== 'CLEAN') || (+p.threat_score || 0) >= 70;
  function heat(ip, sev, ms) {
    if (!ip) return;
    const until = Date.now() + ms;
    const cur = S.hot.get(ip);
    if (!cur || cur.until < until || U.sevRank(sev) > U.sevRank(cur.sev)) S.hot.set(ip, { until: Math.max(until, cur ? cur.until : 0), sev: cur && U.sevRank(cur.sev) > U.sevRank(sev) ? cur.sev : sev });
  }
  function addAlert(a, silent) {
    if (!a || a.id === undefined || a.id === null) return false;
    const isNew = !S.alertMap.has(a.id);
    S.alertMap.set(a.id, a);
    if (isNew) {
      S.alerts.push(a);
      heat(a.src_ip, U.sevNorm(a.severity), silent ? 8000 : 30000);
      heat(a.dst_ip, U.sevNorm(a.severity), silent ? 8000 : 30000);
    } else {
      const i = S.alerts.findIndex((x) => x.id === a.id);
      if (i >= 0) S.alerts[i] = a;
    }
    return isNew;
  }
  function sortAlerts() {
    S.alerts.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0) || b.id - a.id);
    if (S.alerts.length > CAP.alerts) S.alerts.splice(CAP.alerts).forEach((a) => S.alertMap.delete(a.id));
  }
  function upsertIncident(inc) {
    if (!inc || inc.id === undefined) return false;
    const isNew = !S.incMap.has(inc.id);
    S.incMap.set(inc.id, inc);
    S.incidents = Array.from(S.incMap.values()).sort((a, b) => (b.updated_at || b.created_at || 0) - (a.updated_at || a.created_at || 0));
    return isNew;
  }
  function setIps(list) {
    S.ips = listOf(list, 'ips');
    S.ipMap = new Map(S.ips.map((a) => [a.ip, a]));
  }
  function addEvent(e) {
    if (!e) return;
    S.events.unshift(e);
    if (S.events.length > CAP.events) S.events.length = CAP.events;
  }
  function pushHist() {
    const s = S.stats || {};
    S.hist.push({ ts: Date.now() / 1000, pps: +s.pps || 0, bps: +s.bps || 0, alerts: +s.threats_today || 0, incidents: +s.open_incidents || 0,
      assets: +s.assets_total || 0, unexpected: +s.assets_unexpected || unexpectedCount(), blocked: +s.blocked_ips || 0, risk: S.risk ? +S.risk.score || 0 : 0 });
    if (S.hist.length > CAP.hist) S.hist.shift();
    S.series.push({ ts: Math.floor(Date.now() / 1000), pps: +s.pps || 0, bps: +s.bps || 0, threats: S.pendingThreats, alerts: S.pendingAlerts });
    S.pendingThreats = 0; S.pendingAlerts = 0;
    if (S.series.length > CAP.series) S.series.shift();
  }

  /** Assets the user should be told about: on the LAN but not supposed to be there. */
  function isUnexpected(a) {
    if (!a) return false;
    const flags = a.flags || [];
    // mirrors engine Inventory.unexpected_assets(), plus the rogue / foreign-subnet flags
    // "not supposed to be here": unknown to the network, rogue, cloned MAC or foreign subnet.
    // (A known device that was compromised is "at risk", not unexpected — see isAtRisk.)
    if (a.zone === 'foreign_private' || ['unexpected', 'unexpected_subnet', 'rogue', 'mac_changed'].some((f) => flags.includes(f))) return a.status !== 'trusted';
    if (a.zone !== 'lan' || a.role === 'gateway') return false;
    return a.expected === false && !['trusted', 'known'].includes(a.status);
  }
  function unexpectedCount() { return S.ips.filter(isUnexpected).length; }
  function isAtRisk(a) { return !!a && (['suspicious', 'malicious'].includes(a.status) || (a.flags || []).includes('compromised')); }

  // ------------------------------------------------------------ simulation run tracking
  function newRun(base) {
    return { run_id: base.run_id, scenario_id: base.scenario_id || base.id, name: base.name || '', started_at: +base.started_at || +base.ts || Date.now() / 1000,
      speed: +base.speed || 1, expected: (base.expected_detections || []).slice(), detected: new Map(), stage_index: base.stage_index === undefined ? -1 : base.stage_index,
      stages_total: base.stages_total || 0, title: base.title || '', progress: +base.progress || 0, log: [], result: null, done: false,
      stageClient: Date.now(), alertIds: new Set(), incidentIds: new Set(), startedClient: Date.now() };
  }
  function runLog(kind, text, ts) {
    if (!S.run) return;
    S.run.log.push({ kind, text, ts: ts || Date.now() / 1000 });
    if (S.run.log.length > CAP.log) S.run.log.shift();
  }
  function matchRun(a) {
    const r = S.run;
    if (!r || r.done || !a) return;
    if ((+a.timestamp || 0) < r.started_at - 2) return;
    if (r.alertIds.has(a.id)) return;
    r.alertIds.add(a.id);
    if (a.incident_id) r.incidentIds.add(a.incident_id);
    const types = new Set([a.threat_type].concat((a.signals || []).map((s) => s.type)));
    for (const t of r.expected) if (types.has(t) && !r.detected.has(t)) r.detected.set(t, { ts: a.timestamp, alert_id: a.id });
    runLog('alert', `ALERT ${U.sevNorm(a.severity).toUpperCase()} ${a.title || a.threat_type} — ${a.src_ip || '?'} → ${a.dst_ip || '?'}`, a.timestamp);
  }
  function applySim(d) {
    const status = d && (d.status || (d.baseline || d.scenario !== undefined ? d : null));
    const n = d && d.narration;
    if (status) S.sim = status;
    if (n && n.kind && n.kind !== 'state') {
      if (n.kind === 'start' || !S.run || (n.run_id && S.run.run_id !== n.run_id)) {
        const sc = (status && status.scenario) || {};
        S.run = newRun(Object.assign({}, sc, n, { started_at: n.kind === 'start' ? n.ts : (sc.started_at || n.ts), name: sc.name || (n.kind === 'start' ? n.title : '') }));
        // back-fill detections from alerts already received
        S.alerts.slice().reverse().forEach(matchRun);
      }
      const r = S.run;
      if (n.kind === 'start') runLog('start', `▶ ${n.title}: ${n.detail || ''}`, n.ts);
      if (n.kind === 'stage') {
        r.stage_index = n.stage_index; r.title = n.title; r.stageClient = Date.now();
        if (status && status.scenario) r.progress = +status.scenario.progress || r.progress;
        runLog('stage', `Stage ${n.stage_index + 1}/${n.stages_total}: ${n.title} — ${n.detail || ''}`, n.ts);
      }
      if (n.kind === 'done' || n.kind === 'stopped') {
        r.done = true; r.progress = n.kind === 'done' ? 1 : r.progress;
        r.result = Object.assign({ kind: n.kind }, n.result || {});
        if (n.result) {
          (n.result.detected || []).forEach((t) => { if (!r.detected.has(t)) r.detected.set(t, { ts: n.ts }); });
          (n.result.incident_ids || []).forEach((i) => r.incidentIds.add(i));
        }
        runLog(n.kind, (n.kind === 'done' ? '■ ' : '◼ ') + (n.detail || n.title), n.ts);
      }
      fire('narration', n);
    } else if (status) {
      const sc = status.scenario;
      if (sc && sc.running && (!S.run || S.run.run_id !== sc.run_id)) {
        S.run = newRun(sc);
        S.alerts.slice().reverse().forEach(matchRun);
        runLog('start', `▶ ${sc.name || sc.id} (joined in progress)`, sc.started_at);
      } else if (sc && S.run && S.run.run_id === sc.run_id) {
        S.run.progress = +sc.progress || S.run.progress;
      } else if (!sc && !S.run && status.last_run && status.last_run.run_id) {
        const lr = status.last_run;
        S.run = newRun(lr);
        S.run.done = true; S.run.progress = lr.result === 'completed' ? 1 : +lr.progress || 0;
        S.run.stage_index = lr.stage_index;
        (lr.detected || []).forEach((t) => S.run.detected.set(t, { ts: lr.ended_at }));
        S.run.result = { kind: lr.result === 'stopped' ? 'stopped' : 'done', detected: lr.detected || [], missing: lr.missing || [], alert_ids: lr.alert_ids || [], incident_ids: lr.incident_ids || [] };
        S.run.restored = true;
      }
    }
    changed('sim', 'run');
  }

  // ------------------------------------------------------------ message handling
  function apply(type, data, meta) {
    switch (type) {
      case 'reset': resetData(); break;
      case 'snapshot': {
        const d = data || {};
        if (d.stats) S.stats = d.stats;
        if (d.risk) S.risk = d.risk;
        const missed = [];
        listOf(d.alerts, 'alerts').forEach((a) => { if (addAlert(a, true) && a.__missed) missed.push(a); });
        sortAlerts();
        listOf(d.incidents, 'incidents').forEach((i) => upsertIncident(i));
        if (d.ips) setIps(d.ips);
        if (d.events) {
          const have = new Set(S.events.map((e) => e.id));
          listOf(d.events, 'events').forEach((e) => { if (!have.has(e.id)) S.events.push(e); });
          S.events.sort((a, b) => (b.ts || 0) - (a.ts || 0));
          if (S.events.length > CAP.events) S.events.length = CAP.events;
        }
        if (d.topology) S.topology = d.topology;
        if (d.sim) applySim({ status: d.sim, narration: null });
        S.loaded = true;
        if (missed.length) fire('missedAlerts', missed);
        pushHist();
        changed('stats', 'risk', 'alerts', 'incidents', 'ips', 'events', 'topology', 'sim', 'loaded');
        break;
      }
      case 'stats':
        if (data && data.stats) S.stats = data.stats;
        else if (data && data.pps !== undefined) S.stats = data;
        if (data && data.risk) S.risk = data.risk;
        pushHist();
        changed('stats', 'risk', 'series');
        break;
      case 'packets': {
        const pk = listOf(data, 'packets');
        if (!pk.length) break;
        S.lastBatch = pk;
        for (const p of pk) {
          S.packets.push(p);
          if (isThreat(p)) { S.pendingThreats++; heat(p.src_ip, U.sevFromScore(p.threat_score), 6000); heat(p.dst_ip, U.sevFromScore(p.threat_score), 6000); }
        }
        if (S.packets.length > CAP.packets) S.packets.splice(0, S.packets.length - CAP.packets);
        fire('packets', pk);
        changed('packets');
        break;
      }
      case 'alert': {
        if (!data) break;
        const isNew = addAlert(data, false);
        sortAlerts();
        if (isNew) {
          S.pendingAlerts++;
          matchRun(data);
          fire('newAlert', data);
        }
        changed('alerts', 'run');
        break;
      }
      case 'incident': {
        if (!data) break;
        const isNew = upsertIncident(data);
        if (S.run && !S.run.done && (data.alert_ids || []).some((id) => S.run.alertIds.has(id))) {
          if (!S.run.incidentIds.has(data.id)) runLog('incident', `INCIDENT #${data.id} ${data.title}`, data.updated_at);
          S.run.incidentIds.add(data.id);
        }
        fire(isNew ? 'newIncident' : 'incidentUpdated', data);
        changed('incidents', 'run');
        break;
      }
      case 'event':
        addEvent(data);
        fire('event', data);
        changed('events');
        break;
      case 'ips':
        setIps(data);
        changed('ips');
        break;
      case 'sim':
        applySim(data);
        break;
      case 'topology':
        S.topology = data;
        changed('topology');
        break;
      case 'pong':
      default:
        break;
    }
  }

  function resetData() {
    S.stats = null; S.risk = null; S.alerts = []; S.alertMap = new Map(); S.incidents = []; S.incMap = new Map();
    S.ips = []; S.ipMap = new Map(); S.events = []; S.packets = []; S.lastBatch = []; S.series = []; S.hist = [];
    S.run = null; S.hot = new Map(); S.notifs = []; S.unread = 0; S.loaded = false;
    fire('reset');
    changed('stats', 'risk', 'alerts', 'incidents', 'ips', 'events', 'packets', 'series', 'sim', 'run', 'notifs', 'loaded');
  }

  function setConn(state, info) { S.conn = { state, info: info || {} }; changed('conn'); }
  function notify(n) {
    S.notifs.unshift(Object.assign({ ts: Date.now() / 1000, unread: true }, n));
    if (S.notifs.length > CAP.notifs) S.notifs.length = CAP.notifs;
    S.unread++;
    changed('notifs');
  }
  function markRead() { S.notifs.forEach((n) => (n.unread = false)); S.unread = 0; changed('notifs'); }
  function setSetting(k, v) {
    S.settings[k] = v;
    U.store.set(SETTINGS_KEY, JSON.stringify(S.settings));
    changed('settings');
  }
  function hotLevel(ip) {
    const h = S.hot.get(ip);
    if (!h) return null;
    if (h.until < Date.now()) { S.hot.delete(ip); return null; }
    return h;
  }

  HG.store = {
    state: S, on, onEvent, fire, changed, apply, setConn, notify, markRead, setSetting, hotLevel, isUnexpected, isAtRisk, unexpectedCount, upsertIncident,
    setIps, isThreat, resetData,
  };
})();
