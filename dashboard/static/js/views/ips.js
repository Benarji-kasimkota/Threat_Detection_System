/* IP Table — every asset, with unexpected IPs called out. */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;

  const FILTERS = [
    ['all', 'All', () => true],
    ['lan', 'LAN', (a) => a.zone === 'lan'],
    ['wan', 'WAN', (a) => a.zone === 'wan'],
    ['unexpected', 'Unexpected', (a) => store.isUnexpected(a)],
    ['blocked', 'Blocked', (a) => a.status === 'blocked' || a.blocked === true],
    ['risky', 'Risky', (a) => (+a.risk || 0) >= 40 || ['suspicious', 'malicious'].includes(a.status) || (+a.alerts || 0) > 0],
  ];
  const COLS = [
    ['status', 'Status'], ['ip', 'IP'], ['hostname', 'Name'], ['mac', 'MAC'], ['vendor', 'Vendor'], ['device_type', 'Type'], ['zone', 'Zone'],
    ['expected', 'Expected'], ['first_seen', 'First seen'], ['last_seen', 'Last seen'], ['bytes_in', 'In'], ['bytes_out', 'Out'], ['alerts', 'Alerts'], ['risk', 'Risk'], ['flags', 'Flags'],
  ];
  const STATUS_RANK = { malicious: 6, blocked: 5, suspicious: 4, new: 3, unknown: 2, known: 1, trusted: 0 };
  const ipKey = (ip) => String(ip).split('.').map((x) => x.padStart(3, '0')).join('.');

  function reasons(a) {
    const r = [];
    const f = a.flags || [];
    if (f.includes('rogue')) r.push('MAC does not match its DHCP lease / cloned MAC');
    if (f.includes('mac_changed')) r.push('MAC address changed');
    if (f.includes('unexpected_subnet') || a.zone === 'foreign_private') r.push('address outside your home subnet');
    if (f.includes('blocklisted')) r.push('on a threat blocklist');
    if (a.expected === false && a.zone === 'lan') r.push('not a known device and no DHCP lease');
    if (a.status === 'new') r.push('first seen recently');
    if (['suspicious', 'malicious'].includes(a.status)) r.push('marked ' + a.status + ' by detections');
    return r.length ? r : ['not in your known devices'];
  }

  HG.views.ips = {
    title: 'IP Table', sub: 'Every device and internet host seen on your network', icon: 'ip', key: 'i',
    mount(root, ctx) {
      let filt = (ctx.query && ctx.query.get('f')) || 'all';
      let q = '', sortKey = null, sortDir = -1;
      const seg = h('div', { class: 'seg', role: 'tablist', 'aria-label': 'Filter assets' });
      const search = h('input', { class: 'input mono', type: 'search', placeholder: 'Search IP, name, MAC, vendor…', 'data-search': '', 'aria-label': 'Search assets', oninput: U.debounce((e) => { q = e.target.value.trim().toLowerCase(); render(); }, 120) });
      const unexpBox = h('div');
      const thead = h('thead');
      const tbody = h('tbody');
      const foot = h('div', { class: 'pager' });
      U.append(root, unexpBox, h('div', { class: 'card flush' },
        h('div', { style: { padding: '14px 16px 0' } }, h('div', { class: 'toolbar' }, seg, h('div', { class: 'search' }, icon('search', 'sm'), search))),
        h('div', { class: 'table-wrap', style: { maxHeight: 'calc(100vh - 300px)', minHeight: '300px' } }, h('table', { class: 't' }, thead, tbody)), foot));

      function renderHead() {
        U.replace(thead, h('tr', null, COLS.map(([k, label]) => h('th', {
          class: 'sortable' + (sortKey === k ? ' sorted' : '') + (['bytes_in', 'bytes_out', 'alerts'].includes(k) ? ' num' : ''), tabindex: '0', 'aria-sort': sortKey === k ? (sortDir > 0 ? 'ascending' : 'descending') : 'none',
          onclick: () => sortBy(k), onkeydown: (e) => { if (e.key === 'Enter') sortBy(k); } }, label, h('span', { class: 'arrow' }, sortKey === k ? (sortDir > 0 ? '▲' : '▼') : '↕')))));
      }
      function sortBy(k) { if (sortKey === k) sortDir = -sortDir; else { sortKey = k; sortDir = ['ip', 'hostname', 'mac', 'vendor', 'device_type', 'zone'].includes(k) ? 1 : -1; } renderHead(); render(); }
      function renderSeg() {
        U.replace(seg, FILTERS.map(([id, label, fn]) => {
          const n = S.ips.filter(fn).length;
          return h('button', { class: (filt === id ? 'on' : '') + (id === 'unexpected' && n ? ' alarm' : ''), role: 'tab', 'aria-selected': String(filt === id), onclick: () => { filt = id; renderSeg(); render(); } }, label, h('span', { class: 'n' }, String(n)));
        }));
      }
      function cmpFn() {
        if (!sortKey) return (a, b) => (store.isUnexpected(b) - store.isUnexpected(a)) || ((+b.risk || 0) - (+a.risk || 0)) || (a.zone === b.zone ? 0 : a.zone === 'lan' ? -1 : 1) || ipKey(a.ip).localeCompare(ipKey(b.ip));
        return (a, b) => {
          let x = a[sortKey], y = b[sortKey];
          if (sortKey === 'status') { x = STATUS_RANK[x] || 0; y = STATUS_RANK[y] || 0; }
          if (sortKey === 'ip') { x = ipKey(a.ip); y = ipKey(b.ip); }
          if (sortKey === 'flags') { x = (a.flags || []).length; y = (b.flags || []).length; }
          if (sortKey === 'expected') { x = a.expected ? 1 : 0; y = b.expected ? 1 : 0; }
          if (x === undefined || x === null) x = ''; if (y === undefined || y === null) y = '';
          return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y))) * sortDir;
        };
      }
      function render() {
        const fn = (FILTERS.find((f) => f[0] === filt) || FILTERS[0])[2];
        let list = S.ips.filter(fn);
        if (q) list = list.filter((a) => `${a.ip} ${a.hostname || ''} ${a.mac || ''} ${a.vendor || ''} ${a.device_type || ''} ${a.status} ${(a.flags || []).join(' ')}`.toLowerCase().includes(q));
        list.sort(cmpFn());
        if (!list.length) U.replace(tbody, h('tr', null, h('td', { colspan: String(COLS.length) }, S.loaded ? U.empty('ip', 'No assets match', filt === 'unexpected' ? 'Good news: every device on your LAN is expected.' : '') : U.skeleton(8))));
        else U.replace(tbody, list.slice(0, 500).map((a) => {
          const unexp = store.isUnexpected(a), blocked = a.status === 'blocked' || a.blocked === true;
          const hot = store.hotLevel(a.ip);
          return h('tr', { class: 'click' + (unexp ? ' unexpected' : '') + (blocked ? ' blocked' : ''), tabindex: '0', onclick: () => HG.ui.openIp(a.ip), onkeydown: (e) => { if (e.key === 'Enter') HG.ui.openIp(a.ip); } },
            h('td', null, HG.ui.statusChip(a.status), hot ? h('span', { class: 'sev-dot ' + hot.sev, title: 'active ' + hot.sev + ' activity', style: { marginLeft: '6px' } }) : null),
            h('td', { class: 'mono nowrap' }, a.ip, unexp ? h('span', { class: 'chip unexpected', style: { marginLeft: '8px' } }, 'unexpected') : null),
            h('td', { class: 'ellipsis', style: { maxWidth: '180px' } }, a.hostname || h('span', { class: 'dim' }, '—')),
            h('td', { class: 'mono dim nowrap' }, a.mac || '—'),
            h('td', { class: 'ellipsis', style: { maxWidth: '140px' } }, a.vendor || h('span', { class: 'dim' }, '—')),
            h('td', null, h('span', { class: 'row', style: { gap: '6px' } }, icon(U.deviceIcon(a.device_type || (a.zone === 'wan' ? 'external' : '')), 'sm'), U.titleCase(a.device_type || (a.zone === 'wan' ? 'internet' : '—')))),
            h('td', null, h('span', { class: 'chip ' + (a.zone === 'lan' ? 'st-known' : a.zone === 'wan' ? 'st-unknown' : 'flag') }, a.zone || '?')),
            h('td', null, a.expected ? h('span', { class: 'ok-t' }, '✓ yes') : a.zone === 'lan' || a.zone === 'foreign_private' ? h('span', { class: 'bad-t', style: { fontWeight: 700 } }, '✕ no') : h('span', { class: 'dim' }, 'n/a')),
            h('td', { class: 'nowrap hint' }, a.first_seen ? U.dateTime(a.first_seen).slice(5) : '—'),
            h('td', { class: 'nowrap hint' }, a.last_seen ? U.ago(a.last_seen) : '—'),
            h('td', { class: 'num mono' }, U.bytes(a.bytes_in)), h('td', { class: 'num mono' }, U.bytes(a.bytes_out)),
            h('td', { class: 'num' }, a.alerts ? h('b', { style: { color: 'var(--sev-high)' } }, String(a.alerts)) : h('span', { class: 'dim' }, '0')),
            h('td', null, HG.ui.riskBar(a.risk)),
            h('td', null, h('div', { class: 'row wrap', style: { gap: '4px' } }, (a.flags || []).map((f) => h('span', { class: 'chip flag' }, f.replace(/_/g, ' '))))));
        }));
        foot.textContent = `${list.length} of ${S.ips.length} assets · ${S.ips.filter((a) => a.zone === 'lan').length} on the LAN · click a row for details and actions`;
        renderUnexpected();
      }
      async function trust(a) {
        try {
          const r = await HG.api.post(`/api/ips/${encodeURIComponent(a.ip)}/status`, { status: 'trusted', note: 'Recognised by the user' });
          Object.assign(a, (r && (r.asset || (r.ip ? r : null))) || { status: 'trusted' });
          store.changed('ips');
          HG.ui.toast({ kind: 'ok', title: 'Marked as trusted', text: a.ip });
        } catch (err) { HG.ui.toast({ kind: 'err', title: 'Failed', text: err.message }); }
      }
      function renderUnexpected() {
        const list = S.ips.filter(store.isUnexpected);
        if (!list.length) { U.replace(unexpBox, S.loaded ? h('div', { class: 'banner ok' }, icon('check'), h('div', null, h('b', null, 'All devices on your LAN are expected. '), 'Nothing is on your network that should not be there.')) : null); return; }
        U.replace(unexpBox, h('div', { class: 'card alarm', style: { marginBottom: '16px' } },
          h('div', { class: 'card-h' }, h('div', { class: 'card-t', style: { color: '#fda4af' } }, icon('alert'), `${list.length} IP${list.length > 1 ? 's' : ''} not supposed to be on your network`), h('span', { class: 'spacer' }),
            h('span', { class: 'hint hide-sm' }, 'Block what you do not recognise; trust what you do.')),
          h('div', { class: 'scen-grid' }, list.slice(0, 8).map((a) => h('div', { class: 'inc-card crit', style: { marginBottom: 0 }, onclick: () => HG.ui.openIp(a.ip) },
            h('div', { class: 'row' }, h('span', { class: 'chip unexpected' }, 'unexpected'), HG.ui.statusChip(a.status), h('span', { class: 'spacer' }), h('span', { class: 'hint' }, a.first_seen ? 'since ' + U.time(a.first_seen) : '')),
            h('div', { class: 'ic-t mono' }, a.ip, h('span', { class: 'hint', style: { fontFamily: 'var(--font)' } }, '  ' + (a.hostname && a.hostname !== 'unknown' ? a.hostname : a.vendor || 'unknown device'))),
            h('div', { class: 'hint' }, a.mac ? h('span', { class: 'mono' }, a.mac + ' · ') : null, reasons(a).join('; ')),
            h('div', { class: 'row', style: { marginTop: '10px' } },
              a.status === 'blocked' ? h('span', { class: 'chip st-blocked' }, 'blocked') : h('button', { class: 'btn xs danger', onclick: (e) => { e.stopPropagation(); HG.ui.openIp(a.ip); } }, icon('lock', 'sm'), 'Review & block'),
              h('button', { class: 'btn xs', onclick: (e) => { e.stopPropagation(); trust(a); } }, icon('usercheck', 'sm'), 'I know this device')))))));
      }
      renderHead(); renderSeg(); render();
      ctx.on(['ips', 'loaded'], U.throttle(() => { renderSeg(); render(); }, 700));
      this._setFilter = (f) => { filt = FILTERS.some((x) => x[0] === f) ? f : 'all'; renderSeg(); render(); };
    },
    update(params, query) { if (this._setFilter) this._setFilter((query && query.get('f')) || 'all'); },
    unmount() { this._setFilter = null; },
  };
})();
