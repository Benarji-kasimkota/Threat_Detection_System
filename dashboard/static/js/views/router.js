/* Router — DHCP leases and a live feed of what the router is doing. */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;
  const CATS = [
    ['dhcp', 'DHCP', 'plug', '#7dd3fc'], ['wifi', 'Wi-Fi', 'wifi', '#a5b4fc'], ['nat', 'NAT', 'swap', '#5eead4'], ['firewall', 'Firewall', 'shield', '#fdba74'],
    ['auth', 'Logins', 'key', '#f9a8d4'], ['config', 'Config / UPnP', 'settings', '#fca5a5'], ['other', 'Other', 'logs', '#94a3b8'],
  ];
  const isRouterEv = (e) => e && (e.source === 'router' || e.source === 'syslog');
  const catOf = (e) => {
    const c = String(e.category || '').toLowerCase();
    if (/upnp/.test(String(e.action || '')) || (e.tags || []).includes('upnp') || c === 'config') return 'config';
    return CATS.some((x) => x[0] === c) ? c : 'other';
  };

  HG.views.router = {
    title: 'Router', sub: 'DHCP leases and the router’s own activity log', icon: 'router', key: 'r',
    mount(root, ctx) {
      let events = [], cat = null;
      const tiles = h('div', { class: 'cat-tiles' });
      const feed = h('div', { class: 'list feed' });
      const leaseBody = h('tbody');
      const leaseMeta = h('span', { class: 'hint' });
      const chartC = h('canvas', { role: 'img', 'aria-label': 'Router events per minute by category' });
      U.append(root, tiles, h('div', { class: 'grid g-12' },
        h('div', { class: 'card span-7' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('router'), 'Live router feed'), h('span', { class: 'sub', id: 'rt-filter' }), h('span', { class: 'spacer' }),
          h('a', { class: 'btn xs ghost', href: '#/logs?q=' + encodeURIComponent('source:router') }, 'Search in logs', icon('chevron', 'sm'))), feed),
        h('div', { class: 'span-5 col', style: { gap: '16px' } },
          h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('traffic'), 'Router activity'), h('span', { class: 'sub' }, 'per minute, last 30 min')), h('div', { class: 'chart sm' }, chartC)),
          h('div', { class: 'card flush' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('plug'), 'DHCP leases'), h('span', { class: 'spacer' }), leaseMeta),
            h('div', { class: 'table-wrap', style: { maxHeight: '420px' } }, h('table', { class: 't compact' }, h('thead', null, h('tr', null, ['IP', 'Hostname', 'MAC', 'Expires', ''].map((x) => h('th', null, x)))), leaseBody))))));
      const chart = ctx.track(new HG.charts.Stacked(chartC));

      function merge(list) {
        const have = new Set(events.map((e) => e.id));
        for (const e of list) if (isRouterEv(e) && !have.has(e.id)) { events.push(e); have.add(e.id); }
        events.sort((a, b) => (b.ts || 0) - (a.ts || 0));
        if (events.length > 800) events.length = 800;
      }
      function renderTiles() {
        const counts = {};
        let deny = 0;
        for (const e of events) { const c = catOf(e); counts[c] = (counts[c] || 0) + 1; if (c === 'firewall' && /deny|drop|block/.test(String(e.action))) deny++; }
        U.replace(tiles, CATS.map(([id, label, ic]) => h('div', { class: 'cat-tile' + (cat === id ? ' on' : ''), role: 'button', tabindex: '0', 'aria-pressed': String(cat === id),
          onclick: () => { cat = cat === id ? null : id; renderTiles(); renderFeed(); }, onkeydown: (e) => { if (e.key === 'Enter') e.target.click(); } },
          h('span', { class: 'cat-icon c-' + id }, icon(ic, 'sm')), h('div', null, h('b', null, U.num(counts[id] || 0)), h('span', null, label + (id === 'firewall' && deny ? ` · ${deny} denied` : ''))))));
        const f = root.querySelector('#rt-filter');
        if (f) f.textContent = cat ? 'filtered: ' + cat : 'all categories';
      }
      function renderFeed() {
        const list = events.filter((e) => !cat || catOf(e) === cat).slice(0, 200);
        if (!list.length) { U.replace(feed, U.empty('router', 'No router events yet', 'DHCP leases, Wi-Fi joins, NAT sessions, firewall drops and admin logins appear here.')); return; }
        U.replace(feed, list.map((e) => {
          const c = catOf(e), deny = /deny|drop|block|fail/.test(String(e.action));
          const ic = (CATS.find((x) => x[0] === c) || CATS[CATS.length - 1])[2];
          return h('div', { class: 'li' }, h('span', { class: 'cat-icon c-' + c + (deny ? ' deny' : '') }, icon(ic, 'sm')),
            h('div', { class: 'grow' }, h('div', { style: { fontSize: '13px' } }, e.message || ''),
              h('div', { class: 'li-s mono' }, `${U.time(e.ts)} · ${e.source}/${e.category} · ${e.action || ''}`, e.src_ip ? [' · ', U.ipLink(e.src_ip)] : null)),
            U.sevRank(e.severity) >= 2 ? U.sevChip(e.severity) : null);
        }));
      }
      function renderChart() {
        const now = Math.floor(Date.now() / 60000);
        const labels = [], stacks = CATS.map(([id, l, , col]) => ({ id, label: l, color: col, values: new Array(30).fill(0) }));
        for (let m = now - 29; m <= now; m++) { const d = new Date(m * 60000); labels.push(`${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`); }
        for (const e of events) {
          const idx = Math.floor((+e.ts || 0) / 60) - (now - 29);
          if (idx < 0 || idx > 29) continue;
          stacks.find((s) => s.id === catOf(e)).values[idx]++;
        }
        chart.setData({ labels, stacks });
      }
      async function loadLeases() {
        let leases = [];
        try { leases = HG.api.listOf(await HG.api.get('/api/router/leases'), 'leases'); } catch (_) { leases = []; }
        leases.sort((a, b) => String(a.ip).split('.').map((x) => x.padStart(3, '0')).join('.').localeCompare(String(b.ip).split('.').map((x) => x.padStart(3, '0')).join('.')));
        leaseMeta.textContent = `${leases.length} active`;
        U.replace(leaseBody, leases.length ? leases.map((l) => {
          const a = S.ipMap.get(l.ip);
          const mismatch = a && a.mac && l.mac && a.mac.toLowerCase() !== String(l.mac).toLowerCase();
          return h('tr', { class: 'click' + (mismatch ? ' unexpected' : ''), onclick: () => HG.ui.openIp(l.ip) },
            h('td', { class: 'mono' }, l.ip), h('td', { class: 'ellipsis', style: { maxWidth: '150px' } }, l.hostname || h('span', { class: 'dim' }, '—')),
            h('td', { class: 'mono dim' }, l.mac || '—'), h('td', { class: 'hint nowrap' }, l.lease_expires ? U.dateTime(l.lease_expires).slice(5, 16) : '—'),
            h('td', null, mismatch ? h('span', { class: 'chip unexpected', title: `Seen with MAC ${a.mac}` }, 'MAC mismatch') : a ? HG.ui.statusChip(a.status) : null));
        }) : h('tr', null, h('td', { colspan: '5' }, U.empty('plug', 'No DHCP leases reported', 'Leases appear when the router (or simulator) reports DHCP activity.'))));
      }
      async function loadEvents() {
        merge(S.events);
        renderTiles(); renderFeed(); renderChart();
        const [a, b] = await Promise.all([HG.api.get('/api/events', { source: 'router', limit: 300 }).catch(() => null), HG.api.get('/api/events', { source: 'syslog', limit: 200 }).catch(() => null)]);
        merge(HG.api.listOf(a, 'events')); merge(HG.api.listOf(b, 'events'));
        renderTiles(); renderFeed(); renderChart();
      }
      const live = U.throttle(() => { renderTiles(); renderFeed(); }, 400);
      ctx.onEvent('event', (e) => { if (isRouterEv(e)) { merge([e]); live(); } });
      ctx.onEvent('reset', () => { events = []; loadEvents(); loadLeases(); });
      loadEvents(); loadLeases();
      ctx.interval(loadLeases, 15000);
      ctx.interval(renderChart, 10000);
    },
  };
})();
