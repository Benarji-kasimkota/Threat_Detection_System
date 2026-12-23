/* HomeGuard SOC — app shell: router, top bar, toasts, drawer, modals, sound, shortcuts, IP detail. */
(function () {
  'use strict';
  const HG = (window.HG = window.HG || {});
  const U = HG.util, { h, icon, esc } = U;
  const store = HG.store, S = store.state;
  HG.views = HG.views || {};

  const NAV = [
    { sec: 'Monitor', items: ['overview', 'traffic', 'ips', 'logs'] },
    { sec: 'Respond', items: ['alerts', 'incidents', 'router'] },
    { sec: 'Lab', items: ['sim'] },
    { sec: 'System', items: ['settings'] },
  ];
  const KEYS = { o: 'overview', t: 'traffic', i: 'ips', l: 'logs', a: 'alerts', n: 'incidents', r: 'router', s: 'sim', e: 'settings' };

  // ================================================================ sound (WebAudio, never before a user gesture)
  const Sound = {
    ctx: null,
    unlock() {
      try {
        if (!this.ctx) { const AC = window.AudioContext || window.webkitAudioContext; if (!AC) return; this.ctx = new AC(); }
        if (this.ctx.state === 'suspended') this.ctx.resume();
      } catch (_) { /* no audio */ }
    },
    tone(freq, start, len, type, gain) {
      const c = this.ctx, o = c.createOscillator(), g = c.createGain();
      o.type = type || 'sine'; o.frequency.setValueAtTime(freq, start);
      g.gain.setValueAtTime(0.0001, start);
      g.gain.exponentialRampToValueAtTime(gain || 0.09, start + 0.015);
      g.gain.exponentialRampToValueAtTime(0.0001, start + len);
      o.connect(g); g.connect(c.destination);
      o.start(start); o.stop(start + len + 0.02);
    },
    play(sev) {
      if (!S.settings.sound || !this.ctx || this.ctx.state !== 'running') return;
      const now = this.ctx.currentTime + 0.01;
      if (sev === 'critical') {
        [0, 0.22, 0.44].forEach((d, i) => { this.tone(988, now + d, 0.14, 'triangle', 0.11); this.tone(740, now + d + 0.1, 0.12, 'triangle', 0.09); if (i === 2) this.tone(1318, now + d + 0.24, 0.3, 'sine', 0.08); });
      } else if (sev === 'high') {
        this.tone(660, now, 0.14, 'sine', 0.09); this.tone(880, now + 0.16, 0.2, 'sine', 0.09);
      } else if (sev === 'ok') {
        this.tone(523, now, 0.12, 'sine', 0.06); this.tone(784, now + 0.12, 0.22, 'sine', 0.06);
      }
    },
  };
  document.addEventListener('pointerdown', () => { if (S.settings.sound) Sound.unlock(); }, { once: true, capture: true });
  document.addEventListener('keydown', () => { if (S.settings.sound) Sound.unlock(); }, { once: true, capture: true });

  // ================================================================ toasts
  const toastBox = () => document.getElementById('toasts');
  function toast(o) {
    const box = toastBox();
    if (!box) return;
    const kind = o.kind || 'info';
    const ms = o.timeout || (kind === 'critical' ? 9000 : 6000);
    const el = h('div', { class: 'toast ' + kind, role: kind === 'critical' ? 'alert' : 'status' },
      h('div', { class: 'ti' }, icon(o.icon || (kind === 'ok' ? 'check' : kind === 'err' ? 'x' : kind === 'info' ? 'info' : 'alert'))),
      h('div', { class: 'grow' }, h('div', { class: 'tt' }, o.title || ''), o.text ? h('div', { class: 'ts' }, o.text) : null),
      h('button', { class: 'icon-btn', style: { width: '26px', height: '26px', border: '0' }, 'aria-label': 'Dismiss', onclick: (e) => { e.stopPropagation(); close(); } }, icon('x', 'sm')),
      h('div', { class: 'tbar', style: { animationDuration: ms + 'ms' } }));
    let closed = false;
    function close() { if (closed) return; closed = true; el.classList.add('out'); setTimeout(() => el.remove(), 320); }
    el.addEventListener('click', () => { if (o.href) go(o.href); if (o.onClick) o.onClick(); close(); });
    box.appendChild(el);
    while (box.children.length > 4) box.firstChild.remove();
    setTimeout(close, ms);
    return close;
  }

  // ================================================================ modal
  function modal(o) {
    return new Promise((resolve) => {
      const root = document.getElementById('modal-root');
      const prev = document.activeElement;
      let input = null;
      if (o.input) input = h(o.input.multiline ? 'textarea' : 'input', { class: 'input', placeholder: o.input.placeholder || '', 'aria-label': o.input.label || 'Value', rows: 3, value: o.input.value || '' });
      const done = (v) => { wrap.remove(); document.removeEventListener('keydown', onKey, true); if (prev && prev.focus) prev.focus(); resolve(v); };
      const okBtn = h('button', { class: 'btn ' + (o.danger ? 'danger' : 'primary'), onclick: () => done({ ok: true, value: input ? input.value.trim() : '' }) }, o.confirmText || 'Confirm');
      const box = h('div', { class: 'modal' + (o.wide ? ' wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': o.title || 'Dialog' },
        h('h3', null, o.title || ''),
        o.body instanceof Node ? o.body : o.body ? h('p', null, o.body) : null,
        o.input ? h('label', { class: 'hint', style: { display: 'block', marginBottom: '6px' } }, o.input.label || '') : null,
        input,
        o.noActions ? null : h('div', { class: 'actions' }, o.cancel === false ? null : h('button', { class: 'btn ghost', onclick: () => done(false) }, o.cancelText || 'Cancel'), okBtn));
      const wrap = h('div', { class: 'modal-wrap', onclick: (e) => { if (e.target === wrap) done(false); } }, box);
      const onKey = (e) => {
        if (e.key === 'Escape') { e.stopPropagation(); done(false); }
        if (e.key === 'Enter' && input && !o.input.multiline && document.activeElement === input) { e.preventDefault(); okBtn.click(); }
        if (e.key === 'Tab') { // focus trap
          const f = U.$$('button, input, textarea, select, a[href]', box).filter((x) => !x.disabled);
          if (!f.length) return;
          const first = f[0], last = f[f.length - 1];
          if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
          else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        }
      };
      document.addEventListener('keydown', onKey, true);
      root.appendChild(wrap);
      setTimeout(() => (input || okBtn).focus(), 30);
    });
  }
  const confirm = (o) => modal(o);

  // ================================================================ drawer
  let drawerCleanup = null;
  function openDrawer(build, label) {
    const d = document.getElementById('drawer'), scrim = document.getElementById('scrim');
    if (drawerCleanup) { drawerCleanup(); drawerCleanup = null; }
    U.clear(d);
    d.setAttribute('aria-label', label || 'Details');
    drawerCleanup = build(d) || null;
    d.classList.add('show'); scrim.classList.add('show');
    d.dataset.prevFocus = '';
    HG.ui._prevFocus = document.activeElement;
    setTimeout(() => { const f = d.querySelector('button, a[href], input'); if (f) f.focus(); }, 60);
  }
  function closeDrawer() {
    const d = document.getElementById('drawer'), scrim = document.getElementById('scrim');
    if (!d.classList.contains('show')) return false;
    d.classList.remove('show'); scrim.classList.remove('show');
    if (drawerCleanup) { drawerCleanup(); drawerCleanup = null; }
    if (HG.ui._prevFocus && HG.ui._prevFocus.focus) HG.ui._prevFocus.focus();
    return true;
  }
  function drawerHead(titleNodes, sub) {
    return h('div', { class: 'drawer-h' }, h('div', { class: 'grow' }, titleNodes, sub || null),
      h('button', { class: 'icon-btn', 'aria-label': 'Close panel', onclick: closeDrawer }, icon('x')));
  }

  // ================================================================ IP detail drawer
  function statusChip(st) { const s = String(st || 'unknown').toLowerCase(); return h('span', { class: 'chip st-' + s }, s); }
  function riskBar(v) { const n = U.clamp(+v || 0, 0, 100); return h('span', { class: 'nowrap' }, h('span', { class: 'riskbar' }, h('i', { style: { width: n + '%' } })), h('span', { class: 'rv' }, String(Math.round(n)))); }

  function openIp(ip) {
    openDrawer((d) => {
      let detail = null, tab = 'alerts', alive = true;
      const head = h('div'), body = h('div', { class: 'drawer-b' }, U.skeleton(6));
      d.appendChild(head); d.appendChild(body);
      const act = async (kind) => {
        const enc = encodeURIComponent(ip);
        try {
          let res;
          if (kind === 'trust') res = await HG.api.post(`/api/ips/${enc}/status`, { status: 'trusted', note: 'Marked trusted from the console' });
          else if (kind === 'watch') res = await HG.api.post(`/api/ips/${enc}/status`, { status: 'suspicious', note: 'Watching from the console' });
          else if (kind === 'unblock') res = await HG.api.post(`/api/ips/${enc}/unblock`, {});
          else if (kind === 'block') {
            const r = await confirm({ title: `Block ${ip}?`, danger: true, confirmText: 'Block IP',
              body: h('p', null, 'HomeGuard will flag all traffic to and from this address as blocked and add it to any open incident. ',
                h('span', { class: 'muted' }, 'It does not change your router firewall — add the rule there to actually drop the traffic.')),
              input: { label: 'Reason (optional)', placeholder: 'e.g. brute-forcing the NAS' } });
            if (!r) return;
            res = await HG.api.post(`/api/ips/${enc}/block`, { reason: r.value || 'Blocked from the console' });
          }
          const asset = res && (res.asset || (res.ip ? res : null));
          if (asset && asset.ip) { const i = S.ips.findIndex((a) => a.ip === asset.ip); if (i >= 0) S.ips[i] = Object.assign({}, S.ips[i], asset); else S.ips.push(asset); store.setIps(S.ips.slice()); store.changed('ips'); }
          toast({ kind: 'ok', title: { trust: 'Marked as trusted', watch: 'Now watching', block: 'IP blocked', unblock: 'IP unblocked' }[kind], text: ip + (HG.api.isReplay ? ' (replay — local only)' : '') });
          load();
        } catch (e) { toast({ kind: 'err', title: 'Action failed', text: e.message }); }
      };
      async function load() {
        try { detail = await HG.api.get(`/api/ips/${encodeURIComponent(ip)}`); }
        catch (e) { if (e.status === 404) detail = { asset: S.ipMap.get(ip) || { ip, status: 'unknown', flags: [] }, alerts: [], events: [], packets: [], incidents: [] }; else { U.replace(body, U.empty('x', 'Could not load ' + ip, e.message)); return; } }
        if (!alive) return;
        render();
      }
      function render() {
        const a = Object.assign({}, detail.asset || {}, S.ipMap.get(ip) || {});
        const unexpected = store.isUnexpected(a);
        const blocked = a.status === 'blocked' || a.blocked === true;
        const flags = a.flags || [];
        U.replace(head, drawerHead(
          h('div', { class: 'row', style: { alignItems: 'flex-start', gap: '14px' } },
            h('div', { class: 'cat-icon', style: { width: '44px', height: '44px', borderRadius: '12px' } }, icon(U.deviceIcon(a.device_type || (a.zone === 'wan' ? 'external' : 'computer')), 'lg')),
            h('div', { class: 'grow' },
              h('div', { class: 'big-ip', id: 'drawer-title' }, ip),
              h('div', { class: 'muted' }, a.hostname || a.vendor || (a.zone === 'wan' ? 'Internet host' : 'Unknown device')),
              h('div', { class: 'row wrap', style: { marginTop: '8px', gap: '6px' } }, statusChip(a.status),
                unexpected ? h('span', { class: 'chip unexpected' }, '⚠ not supposed to be here') : null,
                flags.map((f) => h('span', { class: 'chip flag' }, f.replace(/_/g, ' '))))))));
        const actions = h('div', { class: 'row wrap', style: { marginBottom: '14px' } },
          h('button', { class: 'btn sm', onclick: () => act('trust') }, icon('usercheck', 'sm'), 'Trust'),
          h('button', { class: 'btn sm', onclick: () => act('watch') }, icon('eye', 'sm'), 'Watch'),
          blocked ? h('button', { class: 'btn sm', onclick: () => act('unblock') }, icon('unlock', 'sm'), 'Unblock')
            : h('button', { class: 'btn sm danger', onclick: () => act('block') }, icon('lock', 'sm'), 'Block'),
          h('span', { class: 'spacer' }),
          h('a', { class: 'btn sm ghost', href: '#/logs?q=' + encodeURIComponent('ip:' + ip), onclick: closeDrawer }, icon('logs', 'sm'), 'Logs'));
        const kv = (k, v) => h('div', null, h('div', { class: 'k' }, k), h('div', { class: 'v' }, v === null || v === undefined || v === '' ? h('span', { class: 'dim' }, '—') : v));
        const geo = a.geo && (a.geo.country || a.geo.city) ? [a.geo.city, a.geo.country].filter(Boolean).join(', ') : null;
        const grid = h('div', { class: 'kv' },
          kv('MAC address', a.mac ? h('span', { class: 'mono' }, a.mac) : null), kv('Vendor', a.vendor),
          kv('Device type', a.device_type ? U.titleCase(a.device_type) : null), kv('Zone / role', [a.zone, a.role].filter(Boolean).join(' · ')),
          kv('Expected on network', a.expected === undefined ? null : a.expected ? h('span', { class: 'ok-t' }, 'Yes') : h('span', { class: 'bad-t' }, 'No')),
          kv('Risk', riskBar(a.risk)), kv('First seen', a.first_seen ? U.dateTime(a.first_seen) : null), kv('Last seen', a.last_seen ? U.ago(a.last_seen) : null),
          kv('Traffic in / out', `${U.bytes(a.bytes_in)} / ${U.bytes(a.bytes_out)}`), kv('Packets in / out', `${U.num(a.packets_in)} / ${U.num(a.packets_out)}`),
          kv('Alerts', String(a.alerts || (detail.alerts || []).length || 0)), kv('Top ports', (a.top_ports || []).length ? h('span', { class: 'mono' }, a.top_ports.slice(0, 8).join(', ')) : null),
          geo ? kv('Location', geo) : null, a.lease_expires ? kv('DHCP lease expires', U.dateTime(a.lease_expires)) : null, a.notes ? kv('Notes', a.notes) : null);
        const lists = { alerts: detail.alerts || [], incidents: detail.incidents || [], events: detail.events || [], packets: detail.packets || [] };
        const tabs = h('div', { class: 'tabs', role: 'tablist' }, Object.keys(lists).map((k) =>
          h('button', { class: tab === k ? 'on' : '', role: 'tab', 'aria-selected': String(tab === k), onclick: () => { tab = k; render(); } }, U.titleCase(k), h('span', { class: 'n' }, String(lists[k].length)))));
        U.replace(body, unexpected ? h('div', { class: 'banner bad' }, icon('alert'), h('div', null, h('b', null, 'This device is not supposed to be on your network. '),
          'It is not in your known devices and has no matching DHCP lease' + (flags.length ? ` (${flags.join(', ').replace(/_/g, ' ')})` : '') + '. If you do not recognise it, block it and change your Wi-Fi password.')) : null,
          !unexpected && store.isAtRisk(a) && a.zone === 'lan' ? h('div', { class: 'banner warn' }, icon('alert'), h('div', null, h('b', null, 'This device may be compromised. '),
            'It is one of your devices, but detections link it to an attack. Check it for malware, update it and change its passwords.')) : null,
          actions, grid, tabs, renderTab(tab, lists[tab]));
      }
      function renderTab(k, list) {
        if (!list.length) return U.empty('check', 'No ' + k + ' for this IP');
        if (k === 'alerts') return h('div', { class: 'list' }, list.slice(0, 50).map((a) => h('div', { class: 'li', onclick: () => { closeDrawer(); go('#/alerts/' + a.id); } },
          h('span', { class: 'sev-bar ' + U.sevNorm(a.severity) }), h('div', { class: 'grow' }, h('div', { class: 'li-t' }, a.title || a.threat_type), h('div', { class: 'li-s' }, `${a.src_ip} → ${a.dst_ip}${a.dst_port ? ':' + a.dst_port : ''} · ${U.ago(a.timestamp)}`)), U.sevChip(a.severity))));
        if (k === 'incidents') return h('div', { class: 'list' }, list.map((i) => h('div', { class: 'li', onclick: () => { closeDrawer(); go('#/incidents/' + i.id); } },
          h('span', { class: 'sev-bar ' + U.sevNorm(i.severity) }), h('div', { class: 'grow' }, h('div', { class: 'li-t' }, `#${i.id} ${i.title || ''}`), h('div', { class: 'li-s' }, `${i.status} · ${i.alert_count || (i.alert_ids || []).length} alerts · ${U.ago(i.updated_at)}`)), h('span', { class: 'chip inc-' + i.status }, i.status))));
        if (k === 'events') return h('div', { class: 'list' }, list.slice(0, 50).map((e) => h('div', { class: 'li', style: { cursor: 'default' } },
          h('span', { class: 'sev-bar ' + U.sevNorm(e.severity) }), h('div', { class: 'grow' }, h('div', { class: 'li-t', style: { fontWeight: 500, fontSize: '13px' } }, e.message || ''), h('div', { class: 'li-s mono' }, `${U.time(e.ts)} · ${e.source}/${e.category} · ${e.action || ''}`)))));
        return h('div', { class: 'table-wrap' }, h('table', { class: 't compact' }, h('thead', null, h('tr', null, ['Time', 'Flow', 'Proto', 'Size', 'Score'].map((x) => h('th', null, x)))),
          h('tbody', null, list.slice(0, 50).map((p) => h('tr', { class: store.isThreat(p) ? 'threat' : '' },
            h('td', { class: 'mono' }, U.time(p.timestamp)), h('td', { class: 'mono' }, `${p.src_ip}:${p.src_port || ''} → ${p.dst_ip}:${p.dst_port || ''}`),
            h('td', null, p.protocol || ''), h('td', { class: 'num' }, U.bytes(p.pkt_size)), h('td', null, U.scoreChip(p.threat_score)))))));
      }
      load();
      const t = setInterval(load, 7000);
      const un = store.on(['ips'], () => detail && render());
      return () => { alive = false; clearInterval(t); un(); };
    }, 'IP detail ' + ip);
  }

  // ================================================================ notifications drawer
  function openNotifs() {
    openDrawer((d) => {
      const body = h('div', { class: 'drawer-b' });
      d.appendChild(drawerHead(h('div', { class: 'row' }, icon('bell'), h('b', { id: 'drawer-title', style: { fontSize: '17px' } }, 'Notifications')),
        h('div', { class: 'hint', style: { marginTop: '4px' } }, 'New alerts, incidents and simulation results')));
      d.appendChild(body);
      const render = () => {
        if (!S.notifs.length) { U.replace(body, U.empty('bell', 'All quiet', 'New alerts and incidents will show up here.')); return; }
        U.replace(body, h('div', { class: 'row', style: { justifyContent: 'flex-end', marginBottom: '8px' } }, h('button', { class: 'btn xs ghost', onclick: () => { S.notifs.length = 0; store.markRead(); } }, 'Clear all')),
          h('div', { class: 'list notif-list' }, S.notifs.map((n) => h('div', { class: 'li' + (n.unread ? ' unread' : ''), onclick: () => { closeDrawer(); if (n.href) go(n.href); } },
            h('span', { class: 'sev-bar ' + (n.sev || 'info') }),
            h('div', { class: 'grow' }, h('div', { class: 'li-t' }, n.title), h('div', { class: 'li-s' }, (n.text ? n.text + ' · ' : '') + U.ago(n.ts))),
            n.sev ? U.sevChip(n.sev) : null))));
        setTimeout(() => store.markRead(), 1200);
      };
      render();
      const un = store.on(['notifs'], render);
      return un;
    }, 'Notifications');
  }

  // ================================================================ help overlay
  function help() {
    const rows = [['g o', 'Overview'], ['g t', 'Live traffic'], ['g i', 'IP table'], ['g l', 'SIEM logs'], ['g a', 'Alerts'], ['g n', 'Incidents'],
      ['g r', 'Router'], ['g s', 'Attack simulation'], ['g e', 'Settings & rules'], ['/', 'Focus search'], ['?', 'This help'], ['Esc', 'Close panel / dialog']];
    modal({ title: 'Keyboard shortcuts', wide: true, cancel: false, confirmText: 'Got it',
      body: h('div', null, h('div', { class: 'shortcuts' }, rows.map(([k, v]) => h('div', null, h('span', null, v), h('span', null, k.split(' ').map((x) => h('kbd', null, x)))))),
        h('p', { class: 'hint', style: { marginTop: '14px' } }, 'Tip: the Attack Simulation view lets you launch a synthetic attack and watch HomeGuard detect it in real time.')) });
  }

  // ================================================================ spotlight (critical)
  let spotT = null;
  function spotlight(a) {
    const el = document.getElementById('spotlight');
    if (!el) return;
    U.replace(el, h('div', { class: 'siren' }, icon('alert', 'lg')),
      h('div', { class: 'grow' }, h('div', { class: 't' }, 'CRITICAL — ' + (a.title || a.threat_type)), h('div', { class: 's' }, `${a.src_ip || '?'} → ${a.dst_ip || '?'}${a.dst_port ? ':' + a.dst_port : ''} · ${a.mitre && a.mitre.tactic ? a.mitre.tactic : ''}`)),
      h('button', { class: 'btn sm', onclick: () => { el.classList.remove('show'); go(a.incident_id ? '#/incidents/' + a.incident_id : '#/alerts/' + a.id); } }, 'Investigate'),
      h('button', { class: 'icon-btn', 'aria-label': 'Dismiss', onclick: () => el.classList.remove('show') }, icon('x')));
    el.classList.add('show');
    clearTimeout(spotT);
    spotT = setTimeout(() => el.classList.remove('show'), 11000);
  }

  // ================================================================ router
  let current = null; // {name, view, ctx}
  function parseHash() {
    const raw = (location.hash || '#/overview').replace(/^#\/?/, '');
    const [pathPart, query] = raw.split('?');
    const parts = pathPart.split('/').filter(Boolean).map(decodeURIComponent);
    const name = HG.views[parts[0]] ? parts[0] : 'overview';
    return { name, params: parts.slice(1), query: new URLSearchParams(query || '') };
  }
  function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }
  function makeCtx() {
    const disp = [];
    return {
      on: (keys, fn) => disp.push(store.on(keys, fn)),
      onEvent: (n, fn) => disp.push(store.onEvent(n, fn)),
      interval: (fn, ms) => { const t = setInterval(fn, ms); disp.push(() => clearInterval(t)); return t; },
      timeout: (fn, ms) => { const t = setTimeout(fn, ms); disp.push(() => clearTimeout(t)); return t; },
      track: (obj) => { disp.push(() => obj && obj.destroy && obj.destroy()); return obj; },
      dispose: (fn) => disp.push(fn),
      _destroy: () => { while (disp.length) { try { disp.pop()(); } catch (e) { console.error(e); } } },
    };
  }
  function route() {
    const r = parseHash();
    const root = document.getElementById('view');
    if (current && current.name === r.name && current.view.update) {
      try { current.view.update(r.params, r.query); } catch (e) { console.error(e); }
      highlightNav(r.name);
      return;
    }
    if (current) { current.ctx._destroy(); if (current.view.unmount) current.view.unmount(); }
    const view = HG.views[r.name] || HG.views.overview;
    if (!view) { console.error('no views registered'); return; }
    const ctx = makeCtx();
    ctx.params = r.params; ctx.query = r.query;
    U.clear(root);
    const el = h('div', { class: 'view', 'data-view': r.name });
    root.appendChild(el);
    current = { name: r.name, view, ctx };
    document.getElementById('page-title').textContent = view.title;
    document.getElementById('page-sub').textContent = view.sub || '';
    document.title = view.title + ' · HomeGuard SOC';
    highlightNav(r.name);
    try { view.mount(el, ctx); } catch (e) { console.error('view mount failed', e); U.replace(el, U.empty('x', 'This view failed to load', String(e.message || e))); }
    document.getElementById('sidebar').classList.remove('open');
    const main = document.getElementById('main');
    if (main) main.scrollTop = 0;
  }
  function highlightNav(name) { U.$$('.nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === name)); }

  // ================================================================ shell
  function buildNav() {
    const nav = document.getElementById('nav');
    U.clear(nav);
    for (const sec of NAV) {
      nav.appendChild(h('div', { class: 'nav-sec' }, sec.sec));
      for (const id of sec.items) {
        const v = HG.views[id];
        if (!v) continue;
        nav.appendChild(h('a', { href: '#/' + id, dataset: { view: id }, title: v.title + (v.key ? ` (g ${v.key})` : '') }, icon(v.icon), h('span', { class: 'lbl' }, v.title), h('span', { class: 'count zero', id: 'nav-count-' + id })));
      }
    }
  }
  function setCount(id, n, cls) {
    const el = document.getElementById('nav-count-' + id);
    if (!el) return;
    el.textContent = typeof n === 'string' ? n : String(n || 0);
    el.className = 'count' + (!n ? ' zero' : '') + (cls ? ' ' + cls : '');
  }
  function updateTop() {
    const st = S.stats || {}, risk = S.risk || {};
    const mode = String(st.mode || (HG.api.isReplay ? 'simulation' : '')).toLowerCase();
    const mp = document.getElementById('mode-pill');
    mp.textContent = mode === 'live' ? 'LIVE' : mode ? 'SIMULATION' : '—';
    mp.className = 'pill ' + (mode === 'live' ? 'mode-live' : mode ? 'mode-sim' : '');
    mp.title = mode === 'live' ? 'Capturing real packets from the network interface' : 'Synthetic traffic from the built-in simulator';
    const rp = document.getElementById('risk-pill');
    const lvl = String(risk.level || 'low').toLowerCase();
    U.replace(rp, icon('shield', 'sm'), `RISK ${Math.round(+risk.score || 0)} · ${lvl}`);
    rp.className = 'pill risk-' + lvl;
    const openInc = S.incidents.filter((i) => i.status !== 'resolved' && !i.merged_into).length;
    setCount('incidents', openInc);
    const recentHigh = S.alerts.filter((a) => U.sevRank(a.severity) >= 3 && (+a.timestamp || 0) > Date.now() / 1000 - 3600).length;
    setCount('alerts', recentHigh);
    setCount('ips', store.unexpectedCount());
    const running = S.sim && S.sim.scenario && S.sim.scenario.running;
    setCount('sim', running ? 'LIVE' : 0);
    const foot = document.getElementById('side-foot');
    if (foot) U.replace(foot, h('div', { class: 'row' }, icon('shield', 'sm'), `HomeGuard ${st.version || 'v3'}`),
      h('div', null, st.uptime_s ? 'Up ' + U.dur(st.uptime_s) : ''), HG.api.isReplay ? h('div', { style: { color: 'var(--violet)' } }, 'Offline replay demo') : null);
  }
  function updateConn() {
    const c = S.conn, el = document.getElementById('conn'), banner = document.getElementById('conn-banner');
    const labels = { open: 'Live', connecting: 'Connecting…', reconnecting: 'Reconnecting…', closed: 'Offline', replay: 'Replay' };
    el.className = 'conn ' + c.state;
    U.replace(el, h('span', { class: 'dot' }), h('span', { class: 'hide-sm' }, labels[c.state] || c.state));
    el.title = c.state === 'replay' ? 'Playing a recorded session (no server connection)' : 'WebSocket: ' + c.state;
    const bad = (c.state === 'reconnecting' || c.state === 'closed');
    banner.classList.toggle('hidden', !bad);
    if (bad) {
      const secs = c.info && c.info.delay ? Math.ceil(c.info.delay / 1000) : null;
      U.replace(banner, icon('refresh', 'spin'), h('div', { class: 'grow' }, h('b', null, 'Disconnected from HomeGuard'), ' — ', secs ? `reconnecting in ${secs}s (attempt ${c.info.attempt})…` : 'reconnecting…', h('span', { class: 'hint' }, ' Data on screen may be out of date.')),
        h('button', { class: 'btn sm', onclick: () => HG.api.retryNow() }, 'Retry now'));
      banner.className = 'banner warn';
    }
  }
  function updateBell() { const b = document.getElementById('bell-badge'); b.textContent = S.unread > 99 ? '99+' : String(S.unread); b.dataset.n = String(S.unread); }
  function updateSoundBtn() {
    const b = document.getElementById('sound-btn');
    U.replace(b, icon(S.settings.sound ? 'volume' : 'mute'));
    b.classList.toggle('on', !!S.settings.sound);
    b.setAttribute('aria-pressed', String(!!S.settings.sound));
    b.title = S.settings.sound ? 'Alert sound on' : 'Alert sound off';
  }
  function applyMotion() { document.documentElement.classList.toggle('reduce-motion', S.settings.motion === 'reduce'); }

  // ================================================================ alerts → notifications
  function wireNotifications() {
    let burst = [], burstT = null;
    store.onEvent('newAlert', (a) => {
      const sev = U.sevNorm(a.severity);
      store.notify({ kind: 'alert', sev, title: a.title || a.threat_type, text: `${a.src_ip || '?'} → ${a.dst_ip || '?'}`, href: '#/alerts/' + a.id });
      if (S.settings.toastMin !== 'off' && U.sevRank(sev) >= U.sevRank(S.settings.toastMin)) {
        burst.push(a);
        clearTimeout(burstT);
        burstT = setTimeout(() => {
          const list = burst; burst = [];
          if (list.length > 3) {
            const top = list.reduce((m, x) => (U.sevRank(x.severity) > U.sevRank(m.severity) ? x : m), list[0]);
            toast({ kind: U.sevNorm(top.severity), title: `${list.length} new alerts`, text: `Highest: ${top.title || top.threat_type} (${top.severity})`, href: '#/alerts' });
          } else list.forEach((x) => toast({ kind: U.sevNorm(x.severity), title: x.title || x.threat_type, text: `${U.sevNorm(x.severity).toUpperCase()} · ${x.src_ip || '?'} → ${x.dst_ip || '?'}${x.dst_port ? ':' + x.dst_port : ''}`, href: '#/alerts/' + x.id }));
        }, 350);
      }
      if (sev === 'critical' || sev === 'high') Sound.play(sev);
      if (sev === 'critical' && S.settings.spotlight) spotlight(a);
    });
    store.onEvent('newIncident', (i) => {
      store.notify({ kind: 'incident', sev: U.sevNorm(i.severity), title: 'New incident #' + i.id, text: i.title, href: '#/incidents/' + i.id });
    });
    store.onEvent('missedAlerts', (list) => {
      store.notify({ kind: 'info', sev: 'medium', title: `${list.length} alert(s) arrived while disconnected`, href: '#/alerts' });
      toast({ kind: 'medium', title: 'Back online', text: `${list.length} alert(s) arrived while the console was disconnected.`, href: '#/alerts' });
    });
    store.onEvent('narration', (n) => {
      if (n.kind === 'done') {
        const r = n.result || {}, miss = (r.missing || []).length;
        store.notify({ kind: 'sim', sev: miss ? 'high' : 'low', title: miss ? 'Simulation: detections missed' : 'Simulation: attack detected', text: n.detail, href: '#/sim' });
        toast({ kind: miss ? 'err' : 'ok', icon: miss ? 'x' : 'shield', title: miss ? `Attack partly missed (${miss})` : 'Attack fully detected', text: `${(r.detected || []).length}/${(n.expected_detections || []).length} expected detections · ${(r.alert_ids || []).length} alerts`, href: '#/sim', timeout: 8000 });
        if (!miss) Sound.play('ok');
      }
    });
  }

  // ================================================================ keyboard
  function wireKeys() {
    let g = false, gT = null;
    document.addEventListener('keydown', (e) => {
      const t = e.target;
      const typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
      if (e.key === 'Escape') {
        if (document.querySelector('.modal-wrap')) return;
        const pop = document.querySelector('.popover');
        if (pop) { pop.remove(); return; }
        if (closeDrawer()) return;
        document.getElementById('spotlight').classList.remove('show');
        if (typing) t.blur();
        return;
      }
      if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
      if (document.querySelector('.modal-wrap')) return;
      if (g) {
        g = false; clearTimeout(gT);
        const v = KEYS[e.key.toLowerCase()];
        if (v) { e.preventDefault(); go('#/' + v); }
        return;
      }
      if (e.key === 'g') { g = true; gT = setTimeout(() => (g = false), 1200); return; }
      if (e.key === '?') { e.preventDefault(); help(); return; }
      if (e.key === '/') {
        const s = document.querySelector('#view [data-search]');
        if (s) { e.preventDefault(); s.focus(); s.select && s.select(); }
      }
    });
  }

  // ================================================================ boot
  async function bootstrapFallback() {
    if (S.loaded || HG.api.isReplay) return;
    try {
      const [stats, risk, alerts, incidents, ips, topology, sim] = await Promise.all([
        HG.api.get('/api/stats').catch(() => null), HG.api.get('/api/risk').catch(() => null), HG.api.get('/api/alerts', { limit: 200 }).catch(() => null),
        HG.api.get('/api/incidents').catch(() => null), HG.api.get('/api/ips').catch(() => null), HG.api.get('/api/topology').catch(() => null),
        HG.api.get('/api/sim/status').catch(() => null)]);
      const snap = { stats, risk, alerts: HG.api.listOf(alerts, 'alerts'), incidents: HG.api.listOf(incidents, 'incidents'), ips: ips ? HG.api.listOf(ips, 'ips') : undefined, topology, sim };
      store.apply('snapshot', snap, { poll: true });
    } catch (e) { console.warn('bootstrap failed', e); }
  }
  async function boot() {
    buildNav();
    applyMotion();
    document.getElementById('menu-btn').addEventListener('click', () => document.getElementById('sidebar').classList.toggle('open'));
    document.getElementById('scrim').addEventListener('click', closeDrawer);
    document.getElementById('bell-btn').addEventListener('click', openNotifs);
    document.getElementById('help-btn').addEventListener('click', help);
    document.getElementById('risk-pill').addEventListener('click', () => go('#/overview'));
    document.getElementById('sound-btn').addEventListener('click', () => {
      const on = !S.settings.sound;
      store.setSetting('sound', on);
      if (on) { Sound.unlock(); setTimeout(() => Sound.play('high'), 80); }
      toast({ kind: 'info', icon: on ? 'volume' : 'mute', title: on ? 'Alert sound on' : 'Alert sound off', text: on ? 'Two-tone for HIGH, urgent chime for CRITICAL.' : '', timeout: 2500 });
    });
    const clock = document.getElementById('clock');
    const tick = () => { clock.textContent = U.time(Date.now() / 1000); };
    tick(); setInterval(tick, 1000);
    updateSoundBtn(); updateTop(); updateConn(); updateBell();
    store.on(['stats', 'risk', 'incidents', 'alerts', 'ips', 'sim'], U.throttle(updateTop, 500));
    store.on(['conn'], updateConn);
    store.on(['notifs'], updateBell);
    store.on(['settings'], () => { updateSoundBtn(); applyMotion(); });
    wireNotifications();
    wireKeys();
    window.addEventListener('hashchange', route);

    const kind = await HG.api.init();
    if (kind === 'replay') {
      const rp = document.getElementById('replay-pill');
      rp.classList.remove('hidden');
      rp.title = 'Offline demo: playing a recorded HomeGuard session' + (HG.api.replayMeta && HG.api.replayMeta.scenarios ? ' (' + HG.api.replayMeta.scenarios + ')' : '');
    } else if (HG.api.replayError) {
      toast({ kind: 'err', title: 'Replay not loaded', text: HG.api.replayError });
    }
    route();
    HG.api.connect({ onMessage: (t, d, m) => store.apply(t, d, m), onStatus: (s, info) => store.setConn(s, info) });
    setTimeout(bootstrapFallback, 2500);
    // polling fallback while the socket is down
    setInterval(() => { if (!HG.api.isReplay && S.conn.state !== 'open') { S.loaded = false; bootstrapFallback(); } }, 10000);
    HG.api.get('/api/sim/scenarios').then((r) => { S.scenarios = HG.api.listOf(r, 'scenarios'); store.changed('scenarios'); }).catch(() => {});
  }

  HG.ui = { toast, confirm, modal, openIp, openNotifs, openDrawer, closeDrawer, drawerHead, help, go, spotlight, Sound, statusChip, riskBar };
  HG.boot = boot;
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else setTimeout(boot, 0);
})();
