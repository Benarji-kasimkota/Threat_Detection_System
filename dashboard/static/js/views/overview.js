/* Overview — risk gauge, KPIs, network map, live traffic, latest alerts, active incidents. */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;

  // shared: traffic series seed + points for live chart
  HG.trafficPoints = function (seed, n) {
    const live = S.series.map((p) => ({ ts: p.ts, pps: p.pps, threats: (p.threats || 0) + (p.alerts || 0) }));
    const first = live.length ? live[0].ts : Infinity;
    const pts = (seed || []).filter((p) => p.ts < first).concat(live);
    return pts.slice(-(n || 180));
  };
  HG.loadTrafficSeed = async function () {
    try {
      const r = await HG.api.get('/api/traffic/series', { seconds: 300, bucket: 5 });
      return HG.api.listOf(r, 'series').map((b) => ({ ts: b.ts, pps: (+b.packets || 0) / 5, threats: +b.threats || 0 }));
    } catch (_) { return []; }
  };

  function alertItem(a, fresh) {
    return h('div', { class: 'li' + (fresh ? ' fresh' : ''), onclick: () => HG.ui.go('#/alerts/' + a.id), role: 'link', tabindex: '0', onkeydown: (e) => { if (e.key === 'Enter') HG.ui.go('#/alerts/' + a.id); } },
      h('span', { class: 'sev-bar ' + U.sevNorm(a.severity) }),
      h('div', { class: 'grow' },
        h('div', { class: 'li-t ellipsis' }, a.title || a.threat_type),
        h('div', { class: 'li-s' }, h('span', { class: 'mono' }, `${a.src_ip || '?'} → ${a.dst_ip || '?'}${a.dst_port ? ':' + a.dst_port : ''}`), ' · ', U.ago(a.timestamp))),
      U.sevChip(a.severity));
  }
  HG.alertItem = alertItem;

  function incidentCard(i, onClick) {
    const tac = new Set(i.tactics || []);
    const ORDER = HG.TACTICS;
    return h('div', { class: 'inc-card' + (U.sevNorm(i.severity) === 'critical' ? ' crit' : ''), onclick: onClick, role: 'button', tabindex: '0', onkeydown: (e) => { if (e.key === 'Enter') onClick(); } },
      h('div', { class: 'row' }, h('span', { class: 'chip inc-' + i.status }, i.status), U.sevChip(i.severity), h('span', { class: 'spacer' }), h('span', { class: 'hint' }, U.ago(i.updated_at || i.created_at))),
      h('div', { class: 'ic-t' }, `#${i.id} ${i.title || 'Incident'}`),
      h('div', { class: 'hint' }, `${i.alert_count || (i.alert_ids || []).length} alerts · ${(i.ips || []).length} IPs · primary `, h('span', { class: 'mono' }, i.primary_ip || '—')),
      h('div', { class: 'mini-kc', title: (i.tactics || []).join(' → ') }, ORDER.map((t) => h('i', { class: tac.has(t) ? 'on' : '' }))));
  }
  HG.incidentCard = incidentCard;
  HG.TACTICS = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion',
    'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];

  HG.views.overview = {
    title: 'Overview', sub: 'Security posture of your home network at a glance', icon: 'overview', key: 'o',
    mount(root, ctx) {
      const banners = h('div');
      // risk
      const gaugeC = h('canvas', { 'aria-hidden': 'true' });
      const riskText = h('div', { class: 'sr-only', 'aria-live': 'polite' });
      const drivers = h('ul', { class: 'drivers' });
      const riskCard = h('div', { class: 'card span-4' },
        h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('shield'), 'Risk level'), h('span', { class: 'spacer' }), h('span', { class: 'sub', id: 'risk-upd' })),
        h('div', { class: 'gauge-wrap' }, h('div', { style: { position: 'relative', width: '200px', height: '170px' } }, gaugeC), h('div', null, h('div', { class: 'section-title', style: { marginTop: 0 } }, 'Top drivers'), drivers)), riskText);
      // KPIs
      const K = [
        { id: 'pps', label: 'Packets / s', ic: 'traffic', hist: 'pps', color: '#22d3ee', href: '#/traffic' },
        { id: 'alerts', label: 'Alerts today', ic: 'alert', hist: 'alerts', color: '#fb7140', href: '#/alerts' },
        { id: 'inc', label: 'Open incidents', ic: 'incident', hist: 'incidents', color: '#f43f7a', href: '#/incidents' },
        { id: 'dev', label: 'Devices', ic: 'ip', hist: 'assets', color: '#a78bfa', href: '#/ips' },
        { id: 'unexp', label: 'Unexpected IPs', ic: 'unknown', hist: 'unexpected', color: '#e11d48', href: '#/ips?f=unexpected' },
        { id: 'blk', label: 'Blocked IPs', ic: 'lock', hist: 'blocked', color: '#fbbf24', href: '#/ips?f=blocked' },
      ];
      const kpiEls = {};
      const kpis = h('div', { class: 'kpis' }, K.map((k) => {
        const val = h('span', { class: 'k-val' }, '—'), foot = h('div', { class: 'k-foot' }), cv = h('canvas', { class: 'spark', 'aria-hidden': 'true' });
        const el = h('div', { class: 'kpi', dataset: { href: k.href }, role: 'link', tabindex: '0', onclick: () => HG.ui.go(k.href), onkeydown: (e) => { if (e.key === 'Enter') HG.ui.go(k.href); } },
          h('div', { class: 'k-label' }, icon(k.ic, 'sm'), k.label), h('div', null, val), foot, cv);
        kpiEls[k.id] = { el, val, foot, cv, k, last: null };
        return el;
      }));
      const kpiCard = h('div', { class: 'card span-8' }, kpis);
      // map
      const mapWrap = h('div');
      const mapCard = h('div', { class: 'card span-8' },
        h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('radar'), 'Live network map'), h('span', { class: 'sub hide-sm' }, 'Packets animate in real time · click a device for details'), h('span', { class: 'spacer' }),
          h('a', { class: 'btn xs ghost', href: '#/ips' }, 'IP table', icon('chevron', 'sm'))), mapWrap);
      // alerts
      const alertList = h('div', { class: 'list' });
      const alertsCard = h('div', { class: 'card span-4' },
        h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('alert'), 'Latest alerts'), h('span', { class: 'spacer' }), h('a', { class: 'btn xs ghost', href: '#/alerts' }, 'All', icon('chevron', 'sm'))),
        h('div', { style: { maxHeight: '420px', overflow: 'auto' } }, alertList));
      // traffic
      const tc = h('canvas', { 'aria-label': 'Packets per second and threats over the last minutes', role: 'img' });
      const trafficCard = h('div', { class: 'card span-8' },
        h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('traffic'), 'Live traffic'), h('span', { class: 'spacer' }),
          h('div', { class: 'legend' }, h('span', null, h('i', { style: { background: '#22d3ee' } }), 'packets/s'), h('span', null, h('i', { style: { background: '#f43f7a' } }), 'threats'))),
        h('div', { class: 'chart' }, tc), h('div', { class: 'row hint', style: { marginTop: '8px' } }, h('span', { id: 'ov-bw' }), h('span', { class: 'spacer' }), h('span', { id: 'ov-avg' })));
      // incidents
      const incList = h('div');
      const incCard = h('div', { class: 'card span-4' },
        h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('incident'), 'Active incidents'), h('span', { class: 'spacer' }), h('a', { class: 'btn xs ghost', href: '#/incidents' }, 'All', icon('chevron', 'sm'))),
        h('div', { style: { maxHeight: '300px', overflow: 'auto' } }, incList));

      U.append(root, [banners, h('div', { class: 'grid g-12' }, riskCard, kpiCard, mapCard, alertsCard, trafficCard, incCard)]);

      const gauge = ctx.track(new HG.charts.Gauge(gaugeC));
      const sparks = {};
      for (const id in kpiEls) sparks[id] = ctx.track(new HG.charts.Spark(kpiEls[id].cv, { color: kpiEls[id].k.color }));
      ctx.track(new HG.NetMap(mapWrap, { onSelect: (ip) => HG.ui.openIp(ip) }));
      const area = ctx.track(new HG.charts.Area(tc, { series: [{ key: 'pps', label: 'packets/s', color: '#22d3ee' }], bars: { key: 'threats', label: 'threats', color: '#f43f7a' }, yFmt: (v) => U.num(v, v < 10 ? 1 : 0) }));
      let seed = [];
      HG.loadTrafficSeed().then((s) => { seed = s; area.setData(HG.trafficPoints(seed)); });

      let seenAlert = null;
      function renderRisk() {
        const r = S.risk || {};
        gauge.setValue(+r.score || 0, r.level || (S.loaded ? 'low' : '…'));
        const ds = r.drivers || [];
        U.replace(drivers, ds.length ? ds.slice(0, 5).map((d) => h('li', { class: /incident|unexpected|critical|attack|malicious|block/i.test(d) && +r.score > 20 ? 'bad' : '' }, d))
          : S.loaded ? h('li', null, 'No risk drivers — the network looks normal.') : [U.skeleton(3)]);
        riskText.textContent = `Risk ${Math.round(+r.score || 0)} ${r.level || ''}`;
        riskCard.classList.toggle('alarm', ['high', 'severe'].includes(String(r.level)));
      }
      function renderKpis() {
        const st = S.stats || {};
        const unexpected = store.unexpectedCount();
        const atRisk = S.ips.filter((a) => a.zone === 'lan' && store.isAtRisk(a) && !store.isUnexpected(a)).length;
        const vals = {
          pps: [U.num(+st.pps || 0, (+st.pps || 0) < 10 ? 1 : 0), U.bits(st.bps)],
          alerts: [U.num(st.threats_today || 0), `${U.num(st.alerts_total || 0)} total`],
          inc: [U.num(st.open_incidents !== undefined ? st.open_incidents : S.incidents.filter((i) => i.status !== 'resolved').length), `${S.incidents.length} tracked`],
          dev: [U.num(st.assets_total || S.ips.length), `${st.assets_lan !== undefined ? st.assets_lan : S.ips.filter((a) => a.zone === 'lan').length} on your LAN`],
          unexp: [String(unexpected), (unexpected ? 'not supposed to be here' : 'all devices expected') + (atRisk ? ` · ${atRisk} at risk` : '')],
          blk: [U.num(st.blocked_ips || S.ips.filter((a) => a.status === 'blocked').length), 'contained by HomeGuard'],
        };
        for (const id in kpiEls) {
          const k = kpiEls[id];
          if (!S.loaded && !S.stats) { k.val.textContent = '—'; continue; }
          const [v, f] = vals[id];
          if (k.last !== null && v !== k.last && ['alerts', 'unexp', 'inc'].includes(id) && parseFloat(v) > parseFloat(k.last)) { k.el.classList.remove('flash'); void k.el.offsetWidth; k.el.classList.add('flash'); }
          k.last = v;
          k.val.textContent = v;
          k.foot.textContent = f;
          sparks[id].setData(S.hist.map((x) => x[k.k.hist]));
        }
        kpiEls.unexp.el.classList.toggle('bad', unexpected > 0);
        kpiEls.inc.el.classList.toggle('warn', (+st.open_incidents || 0) > 0);
        const bw = root.querySelector('#ov-bw'), avg = root.querySelector('#ov-avg');
        if (bw) bw.textContent = `Bandwidth ${U.bits(st.bps)}`;
        if (avg) avg.textContent = st.avg_pkt_size ? `avg packet ${U.bytes(Math.round(st.avg_pkt_size))} · ${U.num(st.total_packets || 0)} packets seen` : '';
      }
      function renderAlerts() {
        const list = S.alerts.slice(0, 10);
        if (!list.length) { U.replace(alertList, S.loaded ? U.empty('shield', 'No alerts', 'HomeGuard will list detections here as they happen.') : U.skeleton(5)); return; }
        const topId = list[0].id;
        U.replace(alertList, list.map((a, i) => alertItem(a, seenAlert !== null && i === 0 && topId !== seenAlert)));
        seenAlert = topId;
      }
      function renderIncidents() {
        const list = S.incidents.filter((i) => i.status !== 'resolved' && !i.merged_into).slice(0, 5);
        U.replace(incList, list.length ? list.map((i) => incidentCard(i, () => HG.ui.go('#/incidents/' + i.id))) : S.loaded ? U.empty('check', 'No active incidents') : U.skeleton(3));
      }
      function renderBanners() {
        const out = [];
        const sc = S.sim && S.sim.scenario;
        if (sc && sc.running) out.push(h('div', { class: 'banner attack' }, h('span', { class: 'live-dot' }), h('div', { class: 'grow' }, h('b', null, 'Simulated attack in progress: '), sc.name || sc.id, ` — stage ${(sc.stage_index || 0) + 1}/${sc.stages_total || '?'}: ${sc.title || ''}`),
          h('a', { class: 'btn sm', href: '#/sim' }, icon('sim', 'sm'), 'Mission control')));
        const unexp = S.ips.filter(store.isUnexpected);
        if (unexp.length) out.push(h('div', { class: 'banner bad' }, icon('alert'), h('div', { class: 'grow' }, h('b', null, `${unexp.length} device${unexp.length > 1 ? 's' : ''} on your network ${unexp.length > 1 ? 'are' : 'is'} not supposed to be there: `),
          unexp.slice(0, 4).map((a, i) => [i ? ', ' : '', U.ipLink(a.ip, a.ip + (a.hostname && a.hostname !== 'unknown' ? ` (${a.hostname})` : ''))]), unexp.length > 4 ? ` +${unexp.length - 4} more` : ''),
          h('a', { class: 'btn sm danger', href: '#/ips?f=unexpected' }, 'Review')));
        U.replace(banners, out);
      }
      renderRisk(); renderKpis(); renderAlerts(); renderIncidents(); renderBanners();
      ctx.on(['risk', 'loaded'], renderRisk);
      ctx.on(['stats', 'ips', 'incidents', 'loaded'], U.throttle(renderKpis, 400));
      ctx.on(['alerts', 'loaded'], U.throttle(renderAlerts, 300));
      ctx.on(['incidents', 'loaded'], U.throttle(renderIncidents, 500));
      ctx.on(['sim', 'ips'], U.throttle(renderBanners, 600));
      ctx.on(['series', 'reset'], () => area.setData(HG.trafficPoints(seed)));
      ctx.onEvent('reset', () => { seed = []; });
      ctx.interval(() => { const el = root.querySelector('#risk-upd'); if (el && S.stats) el.textContent = 'updated ' + U.time(Date.now() / 1000); renderAlerts(); }, 5000);
    },
  };
})();
