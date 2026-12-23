/* Alerts — severity filter, per-minute chart, expandable detail with MITRE mapping and recommendations. */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;
  const SEV_COL = { critical: '#f43f7a', high: '#fb7140', medium: '#fbbf24', low: '#34d399', info: '#94a3b8' };

  function mitreUrl(id) {
    const m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(String(id || ''));
    return m ? `https://attack.mitre.org/techniques/T${m[1]}/${m[2] ? m[2] + '/' : ''}` : null;
  }
  HG.mitreUrl = mitreUrl;

  function mitreBox(m) {
    if (!m || !(m.tactic || m.technique || m.id)) return null;
    const url = mitreUrl(m.id);
    return h('div', { class: 'mitre-box' }, h('span', { class: 'chip', style: { background: 'rgba(167,139,250,.2)', color: '#ddd6fe' } }, 'MITRE ATT&CK'),
      h('span', null, h('span', { class: 'hint' }, 'Tactic '), h('b', null, m.tactic || '—')), h('span', null, h('span', { class: 'hint' }, 'Technique '), h('b', null, m.technique || '—')),
      m.id ? (url ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', class: 'mono' }, m.id, ' ', icon('external', 'sm')) : h('span', { class: 'mono' }, m.id)) : null);
  }
  HG.mitreBox = mitreBox;

  function alertBody(a) {
    let details = null;
    try { details = typeof a.details === 'string' && a.details ? JSON.parse(a.details) : a.details || null; } catch (_) { details = null; }
    const geo = [a.geo_city, a.geo_country].filter(Boolean).join(', ');
    const external = a.src_ip && !U.isPrivate(a.src_ip) ? a.src_ip : a.dst_ip && !U.isPrivate(a.dst_ip) ? a.dst_ip : null;
    const kv = (k, v) => h('div', null, h('div', { class: 'k' }, k), h('div', { class: 'v' }, v === null || v === undefined || v === '' ? h('span', { class: 'dim' }, '—') : v));
    return h('div', null,
      h('p', { style: { margin: '6px 0 10px', fontSize: '14px', color: 'var(--text)' } }, a.description || 'No description available.'),
      a.recommendation ? h('div', { class: 'reco' }, h('b', null, 'What you should do'), a.recommendation) : null,
      mitreBox(a.mitre),
      h('div', { class: 'kv', style: { marginTop: '14px' } },
        kv('Source', h('span', null, U.ipLink(a.src_ip), a.src_port ? h('span', { class: 'mono dim' }, ':' + a.src_port) : null)),
        kv('Destination', h('span', null, U.ipLink(a.dst_ip), a.dst_port ? h('span', { class: 'mono dim' }, ':' + a.dst_port) : null)),
        kv('Protocol / direction', [a.protocol, a.direction].filter(Boolean).join(' · ')), kv('Score', U.scoreChip(a.score)),
        kv('Detected', U.dateTime(a.timestamp)), kv('Location', geo || null),
        kv('Threat type', h('span', { class: 'mono' }, a.threat_type || '')),
        kv('Incident', a.incident_id ? h('a', { href: '#/incidents/' + a.incident_id }, `#${a.incident_id} →`) : null)),
      (a.signals || []).length ? h('div', null, h('div', { class: 'section-title' }, 'Signals that fired'),
        h('div', { class: 'signals' }, a.signals.map((s) => h('span', { class: 'signal' }, s.type, h('b', null, String(Math.round(+s.score || 0))))))) : null,
      details && details.detail ? h('div', { class: 'hint', style: { marginTop: '10px' } }, 'Detail: ', h('span', { class: 'mono' }, String(details.detail))) : null,
      h('div', { class: 'row wrap', style: { marginTop: '14px' } },
        external ? h('button', { class: 'btn sm danger', onclick: () => HG.ui.openIp(external) }, icon('lock', 'sm'), 'Contain ' + external) : null,
        h('button', { class: 'btn sm', onclick: () => HG.ui.openIp(a.src_ip) }, icon('ip', 'sm'), 'Source details'),
        a.incident_id ? h('a', { class: 'btn sm', href: '#/incidents/' + a.incident_id }, icon('incident', 'sm'), 'Open incident') : null,
        h('a', { class: 'btn sm ghost', href: '#/logs?q=' + encodeURIComponent('ip:' + (a.src_ip || '')) }, icon('logs', 'sm'), 'Related logs'),
        details ? h('details', { style: { width: '100%', marginTop: '8px' } }, h('summary', { class: 'hint', style: { cursor: 'pointer' } }, 'Raw detail'), h('pre', { class: 'json', style: { marginTop: '8px' } }, JSON.stringify(details, null, 2))) : null));
  }
  HG.alertBody = alertBody;

  HG.views.alerts = {
    title: 'Alerts', sub: 'Every detection, explained in plain language', icon: 'alert', key: 'a',
    mount(root, ctx) {
      let sev = 'all', q = '', type = '', openId = ctx.params[0] ? +ctx.params[0] : null;
      const stackC = h('canvas', { role: 'img', 'aria-label': 'Alerts per minute by severity' });
      const typeBars = h('div', { class: 'bars' });
      const seg = h('div', { class: 'seg', 'aria-label': 'Severity filter' });
      const typeSel = h('select', { class: 'input', style: { width: 'auto', minWidth: '180px' }, 'aria-label': 'Threat type', onchange: (e) => { type = e.target.value; renderList(); } });
      const search = h('input', { class: 'input', type: 'search', placeholder: 'Search title, IP, type…', 'data-search': '', 'aria-label': 'Search alerts', oninput: U.debounce((e) => { q = e.target.value.trim().toLowerCase(); renderList(); }, 150) });
      const list = h('div');
      const countEl = h('span', { class: 'hint' });
      U.append(root, h('div', { class: 'grid g-12', style: { marginBottom: '16px' } },
        h('div', { class: 'card span-8' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('alert'), 'Alerts per minute'), h('span', { class: 'sub' }, 'last 30 minutes'), h('span', { class: 'spacer' }),
          h('div', { class: 'legend' }, ['critical', 'high', 'medium', 'low'].map((s) => h('span', null, h('i', { style: { background: SEV_COL[s] } }), s)))), h('div', { class: 'chart sm' }, stackC)),
        h('div', { class: 'card span-4' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('layers'), 'By threat type')), h('div', { style: { maxHeight: '170px', overflow: 'auto' } }, typeBars))),
        h('div', { class: 'card flush' }, h('div', { style: { padding: '14px 16px 4px' } }, h('div', { class: 'toolbar' }, seg, typeSel, h('div', { class: 'search' }, icon('search', 'sm'), search), countEl)), list));

      const stacked = ctx.track(new HG.charts.Stacked(stackC));
      function renderChart() {
        const now = Math.floor(Date.now() / 60000);
        const labels = [], buckets = { critical: [], high: [], medium: [], low: [] };
        for (let m = now - 29; m <= now; m++) { const d = new Date(m * 60000); labels.push(`${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`); for (const k in buckets) buckets[k].push(0); }
        for (const a of S.alerts) {
          const idx = Math.floor((+a.timestamp || 0) / 60) - (now - 29);
          if (idx < 0 || idx > 29) continue;
          const s = U.sevNorm(a.severity), k = s === 'info' ? 'low' : s;
          buckets[k][idx]++;
        }
        stacked.setData({ labels, stacks: ['low', 'medium', 'high', 'critical'].map((k) => ({ label: k, color: SEV_COL[k], values: buckets[k] })) });
        const byType = {};
        for (const a of S.alerts) byType[a.threat_type] = (byType[a.threat_type] || 0) + 1;
        const ent = Object.entries(byType).sort((a, b) => b[1] - a[1]);
        const max = ent.length ? ent[0][1] : 1;
        U.replace(typeBars, ent.length ? ent.slice(0, 10).map(([t, n]) => h('div', { class: 'bar-row', onclick: () => { type = t; typeSel.value = t; renderList(); } },
          h('div', null, h('div', { class: 'bar-l' }, h('span', { class: 'mono ellipsis', style: { fontSize: '11.5px' } }, t)), h('div', { class: 'track' }, h('i', { style: { width: (100 * n) / max + '%' } }))), h('div', { class: 'v' }, String(n))))
          : U.empty('shield', 'No alerts yet'));
        const types = Object.keys(byType).sort();
        const cur = typeSel.value;
        U.replace(typeSel, h('option', { value: '' }, 'All threat types'), types.map((t) => h('option', { value: t }, t)));
        typeSel.value = types.includes(cur) ? cur : '';
        type = typeSel.value;
      }
      function renderSeg() {
        const n = (s) => S.alerts.filter((a) => U.sevNorm(a.severity) === s).length;
        U.replace(seg, [['all', 'All', S.alerts.length], ['critical', 'Critical', n('critical')], ['high', 'High', n('high')], ['medium', 'Medium', n('medium')], ['low', 'Low', n('low') + n('info')]].map(([id, l, c]) =>
          h('button', { class: (sev === id ? 'on' : '') + (id === 'critical' && c ? ' alarm' : ''), onclick: () => { sev = id; renderSeg(); renderList(); } }, l, h('span', { class: 'n' }, String(c)))));
      }
      let lastTop = null;
      function renderList() {
        let items = S.alerts;
        if (sev !== 'all') items = items.filter((a) => (sev === 'low' ? ['low', 'info'].includes(U.sevNorm(a.severity)) : U.sevNorm(a.severity) === sev));
        if (type) items = items.filter((a) => a.threat_type === type);
        if (q) items = items.filter((a) => `${a.title} ${a.threat_type} ${a.src_ip} ${a.dst_ip} ${a.description} ${(a.mitre || {}).technique || ''}`.toLowerCase().includes(q));
        countEl.textContent = `${items.length} alert${items.length === 1 ? '' : 's'}`;
        if (!items.length) { U.replace(list, S.loaded ? U.empty('shield', S.alerts.length ? 'No alerts match the filter' : 'No alerts yet', S.alerts.length ? '' : 'Run an attack from the Simulation view to see detections.') : U.skeleton(8)); return; }
        const top = items[0].id;
        U.replace(list, items.slice(0, 300).map((a) => {
          const isOpen = openId === a.id;
          const item = h('div', { class: 'alert-item' + (isOpen ? ' open' : '') + (lastTop !== null && a.id === top && top !== lastTop ? ' flash' : ''), id: 'alert-' + a.id },
            h('div', { class: 'alert-row', role: 'button', tabindex: '0', 'aria-expanded': String(isOpen), onclick: () => toggle(a.id), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(a.id); } } },
              h('span', { class: 'sev-bar ' + U.sevNorm(a.severity) }),
              h('div', { class: 'ar-sev' }, U.sevChip(a.severity)),
              h('div', { style: { minWidth: 0 } }, h('div', { class: 'li-t ellipsis' }, a.title || a.threat_type),
                h('div', { class: 'li-s ellipsis' }, h('span', { class: 'mono' }, `${a.src_ip || '?'} → ${a.dst_ip || '?'}${a.dst_port ? ':' + a.dst_port : ''}`), a.mitre && a.mitre.tactic ? ` · ${a.mitre.tactic}` : '', a.incident_id ? ` · incident #${a.incident_id}` : '')),
              h('div', { class: 'ar-time hint nowrap' }, U.ago(a.timestamp)),
              h('span', { style: { transition: 'transform .2s', transform: isOpen ? 'rotate(90deg)' : 'none', display: 'inline-flex' } }, icon('chevron', 'sm'))),
            isOpen ? h('div', { class: 'alert-body' }, alertBody(a)) : null);
          return item;
        }));
        lastTop = top;
      }
      function toggle(id) {
        openId = openId === id ? null : id;
        renderList();
        if (openId) U.setHashQuiet('#/alerts/' + id); else U.setHashQuiet('#/alerts');
      }
      async function focus(id) {
        openId = id;
        if (id && !S.alertMap.has(id)) {
          try { const a = await HG.api.get('/api/alerts/' + id); if (a && a.id !== undefined) { S.alerts.push(a); S.alertMap.set(a.id, a); S.alerts.sort((x, y) => (y.timestamp || 0) - (x.timestamp || 0)); } } catch (_) { /* not found */ }
        }
        sev = 'all'; type = ''; typeSel.value = ''; renderSeg(); renderList();
        const el = document.getElementById('alert-' + id);
        if (el) { el.scrollIntoView({ block: 'center', behavior: U.reducedMotion() ? 'auto' : 'smooth' }); el.classList.add('flash'); }
      }
      renderChart(); renderSeg(); renderList();
      if (openId) setTimeout(() => focus(openId), 50);
      ctx.on(['alerts', 'loaded'], U.throttle(() => { renderChart(); renderSeg(); renderList(); }, 500));
      ctx.interval(renderChart, 15000);
      this._focus = focus;
    },
    update(params) { if (this._focus) this._focus(params[0] ? +params[0] : null); },
    unmount() { this._focus = null; },
  };
})();
