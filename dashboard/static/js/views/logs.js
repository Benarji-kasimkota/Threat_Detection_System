/* SIEM Logs — q-language search, quick filters, time range, live tail, export. */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;
  const PAGE = 100;
  const RANGES = [['15m', 900], ['1h', 3600], ['24h', 86400], ['7d', 604800], ['All', 0]];
  const QUICK = {
    source: ['router', 'syslog', 'sensor', 'detection', 'response', 'simulation', 'system'],
    category: ['alert', 'auth', 'dhcp', 'firewall', 'nat', 'wifi', 'dns', 'arp', 'inventory', 'incident', 'scenario'],
    severity: ['severity>=low', 'severity>=medium', 'severity>=high', 'severity:critical'],
  };
  const EXAMPLES = [
    ['severity>=high', 'High and critical events only'],
    ['source:router action:deny', 'Router firewall drops'],
    ['ip:192.168.1.30 port:22', 'Anything involving the camera on port 22'],
    ['"DHCPACK"', 'Exact phrase in the message'],
    ['-source:simulation', 'Hide simulator narration'],
    ['category:auth action:login_failed', 'Failed logins'],
    ['src_ip:203.0.113.*', 'Wildcards work on fields'],
    ['tag:T1110', 'Events tagged with a MITRE technique'],
  ];
  const CAT_ICON = { dhcp: 'plug', wifi: 'wifi', nat: 'swap', firewall: 'shield', auth: 'key', dns: 'globe', arp: 'layers', alert: 'alert', incident: 'incident',
    inventory: 'ip', config: 'settings', system: 'server', scenario: 'sim', traffic: 'traffic' };
  HG.CAT_ICON = CAT_ICON;

  HG.views.logs = {
    title: 'SIEM Logs', sub: 'Search every router, system, detection and response event', icon: 'logs', key: 'l',
    mount(root, ctx) {
      let q = (ctx.query && ctx.query.get('q')) || '';
      let range = 0, offset = 0, total = 0, rows = [], tail = true, pendingNew = 0, open = new Set(), loading = false;
      const input = h('input', { class: 'input mono', type: 'search', value: q, placeholder: 'Search — e.g. severity>=high source:router -source:simulation', 'data-search': '', 'aria-label': 'Search events (q language)',
        onkeydown: (e) => { if (e.key === 'Enter') { q = input.value.trim(); offset = 0; load(); } },
        oninput: U.debounce(() => { if (input.value.trim() !== q) { q = input.value.trim(); offset = 0; load(); renderChips(); } }, 500) });
      const helpWrap = h('div', { style: { position: 'relative' } });
      const helpBtn = h('button', { class: 'btn sm', 'aria-expanded': 'false', 'aria-label': 'Search syntax help', onclick: (e) => { e.stopPropagation(); togglePop(); } }, icon('help', 'sm'), 'Syntax');
      helpWrap.appendChild(helpBtn);
      const rangeSeg = h('div', { class: 'seg', 'aria-label': 'Time range' });
      const tailSw = h('input', { type: 'checkbox', checked: tail, onchange: (e) => { tail = e.target.checked; pendingNew = 0; if (tail) { offset = 0; load(); } renderMeta(); } });
      const chipsBox = h('div', { class: 'col', style: { gap: '8px', marginBottom: '12px' } });
      const meta = h('div', { class: 'row hint', style: { marginBottom: '10px' } });
      const tbody = h('tbody');
      const pager = h('div', { class: 'pager' });
      const exportBtn = (fmt) => h('button', { class: 'btn sm', onclick: () => {
        HG.api.download('/api/events/export', Object.assign({ format: fmt }, params(true)), `homeguard-events.${fmt}`);
        HG.ui.toast({ kind: 'ok', icon: 'download', title: `Exporting ${fmt.toUpperCase()}`, text: q ? `Filter: ${q}` : 'All events in range', timeout: 2500 });
      } }, icon('download', 'sm'), fmt.toUpperCase());

      U.append(root,
        h('div', { class: 'card', style: { marginBottom: '16px' } },
          h('div', { class: 'toolbar', style: { marginBottom: '12px' } },
            h('div', { class: 'search', style: { flex: '1 1 420px' } }, icon('search', 'sm'), input), helpWrap,
            h('button', { class: 'btn sm primary', onclick: () => { q = input.value.trim(); offset = 0; load(); } }, 'Search'),
            rangeSeg, h('label', { class: 'switch', title: 'Prepend new matching events as they arrive' }, tailSw, 'Live tail'),
            h('span', { class: 'spacer' }), exportBtn('csv'), exportBtn('json')),
          chipsBox),
        h('div', { class: 'card flush' }, h('div', { style: { padding: '12px 16px 0' } }, meta),
          h('div', { class: 'table-wrap', style: { maxHeight: 'calc(100vh - 380px)', minHeight: '320px' } }, h('table', { class: 't compact' },
            h('thead', null, h('tr', null, ['Time', 'Severity', 'Source', 'Category', 'Action', 'Src → Dst', 'Message'].map((x) => h('th', null, x)))), tbody)), pager));

      function togglePop() {
        const ex = helpWrap.querySelector('.popover');
        if (ex) { ex.remove(); helpBtn.setAttribute('aria-expanded', 'false'); return; }
        const pop = h('div', { class: 'popover', role: 'dialog', 'aria-label': 'Search syntax', onclick: (e) => e.stopPropagation() },
          h('b', null, 'Query language'),
          h('p', { class: 'hint', style: { margin: '4px 0 10px' } }, 'Free text matches the message and tags. Combine terms (AND). Fields: src_ip, dst_ip, ip, source, category, action, severity, protocol, port, tag. Use * as a wildcard, >= / <= for severity and ports, quotes for phrases and - to negate. Click an example to use it.'),
          h('table', null, h('tbody', null, EXAMPLES.map(([ex, d]) => h('tr', null, h('td', null, h('code', { tabindex: '0', onclick: () => use(ex), onkeydown: (e) => { if (e.key === 'Enter') use(ex); } }, ex)), h('td', { class: 'hint' }, d))))));
        helpWrap.appendChild(pop);
        helpBtn.setAttribute('aria-expanded', 'true');
        const close = (e) => { if (!helpWrap.contains(e.target)) { pop.remove(); helpBtn.setAttribute('aria-expanded', 'false'); document.removeEventListener('click', close); } };
        setTimeout(() => document.addEventListener('click', close), 0);
      }
      function use(ex) { input.value = ex; q = ex; offset = 0; const p = helpWrap.querySelector('.popover'); if (p) p.remove(); load(); renderChips(); input.focus(); }
      function params(forExport) {
        const p = { q: q || undefined };
        if (range) p.from_ts = Math.floor(Date.now() / 1000 - range);
        if (!forExport) { p.limit = PAGE; p.offset = offset; }
        return p;
      }
      function hasTok(tok) { return U.tokenizeQ(q).some((t) => !t.neg && t.field && `${t.field}${t.op}${t.value}` === tok); }
      function toggleTok(tok) {
        const toks = q.split(/\s+/).filter(Boolean);
        const [field] = tok.split(/:|>=|<=|[<>]/);
        let next;
        if (toks.includes(tok)) next = toks.filter((t) => t !== tok);
        else next = toks.filter((t) => !(field === 'severity' && t.startsWith('severity'))).concat([tok]);
        q = next.join(' ');
        input.value = q; offset = 0; load(); renderChips();
      }
      function renderChips() {
        U.replace(chipsBox, Object.entries(QUICK).map(([grp, vals]) => h('div', { class: 'row wrap', style: { gap: '6px' } },
          h('span', { class: 'hint', style: { width: '70px', textTransform: 'uppercase', letterSpacing: '.07em', fontSize: '11px' } }, grp),
          vals.map((v) => {
            const tok = grp === 'severity' ? v : `${grp}:${v}`;
            const on = hasTok(tok);
            const label = grp === 'severity' ? v.replace('severity', '').replace(':', '= ') : v;
            return h('button', { class: 'btn xs' + (on ? ' primary' : ''), 'aria-pressed': String(on), onclick: () => toggleTok(tok) }, grp === 'category' ? icon(CAT_ICON[v] || 'logs', 'sm') : null, label);
          }))));
      }
      function renderRange() {
        U.replace(rangeSeg, RANGES.map(([l, s]) => h('button', { class: range === s ? 'on' : '', onclick: () => { range = s; offset = 0; renderRange(); load(); } }, l)));
      }
      function evRow(e, fresh) {
        const sev = U.sevNorm(e.severity);
        const isOpen = open.has(e.id);
        const tr = h('tr', { class: 'log-row click' + (fresh ? ' fresh' : '') + (sev === 'critical' || sev === 'high' ? ' threat' : ''), tabindex: '0', 'aria-expanded': String(isOpen),
          onclick: () => { if (open.has(e.id)) open.delete(e.id); else open.add(e.id); renderRows(); }, onkeydown: (k) => { if (k.key === 'Enter') tr.click(); } },
          h('td', { class: 'mono nowrap dim' }, U.dateTime(e.ts).slice(5)),
          h('td', null, U.sevChip(sev)),
          h('td', null, h('span', { class: 'chip' }, e.source || '?')),
          h('td', { class: 'nowrap' }, h('span', { class: 'row', style: { gap: '6px' } }, icon(CAT_ICON[e.category] || 'logs', 'sm'), e.category || '')),
          h('td', { class: 'mono' }, e.action || ''),
          h('td', { class: 'mono nowrap' }, e.src_ip ? U.ipLink(e.src_ip) : '', e.src_ip || e.dst_ip ? h('span', { class: 'arrow-r' }, '→') : '', e.dst_ip ? U.ipLink(e.dst_ip) : '', e.dst_port ? h('span', { class: 'dim' }, ':' + e.dst_port) : null),
          h('td', { class: 'msg' }, e.message || ''));
        if (!isOpen) return [tr];
        const json = JSON.stringify(e, null, 2);
        return [tr, h('tr', null, h('td', { colspan: '7', style: { background: 'rgba(2,6,14,.4)' } },
          h('div', { class: 'row', style: { marginBottom: '8px' } }, (e.tags || []).map((t) => h('span', { class: 'tag' }, t)), h('span', { class: 'spacer' }),
            h('button', { class: 'btn xs', onclick: (x) => { x.stopPropagation(); if (navigator.clipboard) navigator.clipboard.writeText(json).then(() => HG.ui.toast({ kind: 'ok', title: 'Copied event JSON', timeout: 1500 })); } }, 'Copy JSON')),
          h('pre', { class: 'json' }, json)))];
      }
      function renderRows(freshIds) {
        if (loading && !rows.length) { U.replace(tbody, h('tr', null, h('td', { colspan: '7' }, U.skeleton(10)))); return; }
        if (!rows.length) { U.replace(tbody, h('tr', null, h('td', { colspan: '7' }, U.empty('logs', 'No events match', q ? 'Try a broader search or a longer time range.' : 'Events will appear as the router and sensors report them.')))); return; }
        U.replace(tbody, rows.map((e) => evRow(e, freshIds && freshIds.has(e.id))));
      }
      function renderMeta() {
        U.replace(meta, h('span', null, total ? `Showing ${offset + 1}–${Math.min(offset + rows.length, total)} of ${U.num(total)} events` : loading ? 'Searching…' : '0 events'),
          q ? h('span', { class: 'mono', style: { marginLeft: '10px', color: 'var(--accent)' } }, q) : null, h('span', { class: 'spacer' }),
          !tail && pendingNew ? h('button', { class: 'btn xs primary', onclick: () => { pendingNew = 0; offset = 0; load(); } }, `${pendingNew} new — refresh`) : null,
          tail ? h('span', { class: 'row', style: { gap: '6px' } }, h('span', { class: 'live-dot', style: { width: '8px', height: '8px', background: 'var(--ok)' } }), 'live tail') : null);
        U.replace(pager, h('button', { class: 'btn sm', disabled: offset <= 0, onclick: () => { offset = Math.max(0, offset - PAGE); load(); } }, 'Previous'),
          h('button', { class: 'btn sm', disabled: offset + PAGE >= total, onclick: () => { offset += PAGE; load(); } }, 'Next'),
          h('span', null, `Page ${Math.floor(offset / PAGE) + 1} of ${Math.max(1, Math.ceil(total / PAGE))}`));
      }
      let seq = 0;
      async function load() {
        const my = ++seq;
        loading = true; renderMeta(); if (!rows.length) renderRows();
        try {
          const r = await HG.api.get('/api/events', params(false));
          if (my !== seq) return;
          rows = HG.api.listOf(r, 'events');
          total = r && r.total !== undefined ? +r.total : rows.length;
        } catch (e) {
          if (my !== seq) return;
          // server unavailable: fall back to events held in the store
          const f = U.compileQ(q), from = range ? Date.now() / 1000 - range : 0;
          const all = S.events.filter((x) => (x.ts || 0) >= from && f(x));
          total = all.length; rows = all.slice(offset, offset + PAGE);
          if (e.status && e.status !== 0) HG.ui.toast({ kind: 'err', title: 'Search failed', text: e.message });
        }
        loading = false;
        renderRows(); renderMeta();
      }
      ctx.onEvent('event', (e) => {
        if (!e) return;
        const f = U.compileQ(q);
        if (!f(e)) return;
        if (tail && offset === 0) {
          rows.unshift(e); total++;
          if (rows.length > PAGE) rows.length = PAGE;
          renderRows(new Set([e.id])); renderMeta();
        } else { pendingNew++; renderMeta(); }
      });
      ctx.onEvent('reset', () => { offset = 0; load(); });
      renderRange(); renderChips(); load();
      this._setQ = (nq) => { if (nq !== null && nq !== q) { q = nq; input.value = q; offset = 0; renderChips(); load(); } };
    },
    update(params, query) { if (this._setQ) this._setQ(query ? query.get('q') : null); },
    unmount() { this._setQ = null; },
  };
})();
