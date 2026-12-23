/* HomeGuard SOC — utilities: escaping, safe DOM builder, icons, formatters, query matcher. */
(function () {
  'use strict';
  const HG = (window.HG = window.HG || {});
  HG.views = HG.views || {}; // view modules register here before app.js loads

  // ---------------------------------------------------------------- escaping
  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
  /** HTML-escape any value. Use for every interpolation into an HTML string. */
  function esc(v) {
    return String(v === null || v === undefined ? '' : v).replace(/[&<>"'`]/g, (c) => ESC[c]);
  }

  /** Only allow same-origin relative links, hash links and http(s). Never javascript:/data:. */
  function safeUrl(u) {
    const s = String(u || '').trim();
    if (s.startsWith('#') || (s.startsWith('/') && !s.startsWith('//'))) return s;
    if (/^https?:\/\//i.test(s)) return s;
    return '#';
  }

  // ---------------------------------------------------------------- icons
  // Stroke icons on a 24×24 grid, written as SVG path data only so the same
  // strings can be drawn on canvas with Path2D (network map).
  const ICONS = {
    shield: ['M12 2.5l7.5 3v5.6c0 4.7-3.2 8.9-7.5 10.4-4.3-1.5-7.5-5.7-7.5-10.4V5.5z', 'M8.8 12.2l2.2 2.2 4.4-4.6'],
    overview: ['M3.5 3.5h7v7h-7z', 'M13.5 3.5h7v4.5h-7z', 'M13.5 11h7v9.5h-7z', 'M3.5 13.5h7v7h-7z'],
    traffic: ['M2.5 12h4l2.5-6.5 5 13 2.5-6.5h5'],
    ip: ['M4 4.5h16v5H4z', 'M4 14.5h16v5H4z', 'M7.5 7h.01', 'M7.5 17h.01', 'M11 7h6', 'M11 17h6'],
    logs: ['M6 2.5h8.5l4 4v15H6z', 'M14 2.5v4.5h4.5', 'M9 12h7', 'M9 15.5h7', 'M9 8.5h2.5'],
    alert: ['M12 3.2l9.3 16.3H2.7z', 'M12 9.5v4.5', 'M12 17.2h.01'],
    incident: ['M12 2.8c1.6 3.1 5.6 5.4 5.6 10.2a5.6 5.6 0 0 1-11.2 0c0-2.4 1.1-4 2.4-5.2.2 1.6 1 2.8 2.2 3.4-.6-3 .1-5.8 1-8.4z'],
    router: ['M3 14.5h18v5H3z', 'M7 17h.01', 'M10.5 17h.01', 'M8 14.5l-1.5-5', 'M16 14.5l1.5-5', 'M8.8 6.4a5 5 0 0 1 6.4 0', 'M6.6 4.1a8.2 8.2 0 0 1 10.8 0'],
    sim: ['M12 2.5v3', 'M12 18.5v3', 'M2.5 12h3', 'M18.5 12h3', 'M12 5.5a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13z', 'M12 10a2 2 0 1 1 0 4 2 2 0 0 1 0-4z'],
    settings: ['M12 8.6a3.4 3.4 0 1 1 0 6.8 3.4 3.4 0 0 1 0-6.8z', 'M19.4 13.5l1.6 1.2-1.9 3.3-1.9-.7a7.6 7.6 0 0 1-2 1.2l-.3 2h-3.8l-.3-2a7.6 7.6 0 0 1-2-1.2l-1.9.7L5 14.7l1.6-1.2a7.7 7.7 0 0 1 0-3L5 9.3 6.9 6l1.9.7a7.6 7.6 0 0 1 2-1.2l.3-2h3.8l.3 2a7.6 7.6 0 0 1 2 1.2l1.9-.7L21 9.3l-1.6 1.2a7.7 7.7 0 0 1 0 3z'],
    bell: ['M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15z', 'M10 20.5a2 2 0 0 0 4 0'],
    volume: ['M4 9.5h3.5L12 5.5v13l-4.5-4H4z', 'M15.5 9a4 4 0 0 1 0 6', 'M18 6.5a7.5 7.5 0 0 1 0 11'],
    mute: ['M4 9.5h3.5L12 5.5v13l-4.5-4H4z', 'M16 9.5l5 5', 'M21 9.5l-5 5'],
    search: ['M10.5 4a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13z', 'M15.5 15.5l5 5'],
    x: ['M6 6l12 12', 'M18 6L6 18'],
    check: ['M5 12.5l4.5 4.5L19 7.5'],
    chevron: ['M9 6l6 6-6 6'],
    chevdown: ['M6 9l6 6 6-6'],
    download: ['M12 4v11', 'M7.5 10.5L12 15l4.5-4.5', 'M4.5 19.5h15'],
    refresh: ['M19.5 12a7.5 7.5 0 1 1-2.2-5.3', 'M19.5 4.5v4h-4'],
    lock: ['M6 10.5h12v10H6z', 'M8.5 10.5V7.5a3.5 3.5 0 0 1 7 0v3'],
    unlock: ['M6 10.5h12v10H6z', 'M8.5 10.5V7.5a3.5 3.5 0 0 1 6.8-1.2'],
    eye: ['M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z', 'M12 9.2a2.8 2.8 0 1 1 0 5.6 2.8 2.8 0 0 1 0-5.6z'],
    usercheck: ['M9 4.5a3.5 3.5 0 1 1 0 7 3.5 3.5 0 0 1 0-7z', 'M2.5 20a6.5 6.5 0 0 1 13 0', 'M16 11l2 2 4-4'],
    play: ['M7 4.5l12 7.5-12 7.5z'],
    stop: ['M6 6h12v12H6z'],
    pause: ['M7.5 5v14', 'M16.5 5v14'],
    globe: ['M12 2.8a9.2 9.2 0 1 1 0 18.4 9.2 9.2 0 0 1 0-18.4z', 'M2.8 12h18.4', 'M12 2.8c2.6 2.6 3.8 5.7 3.8 9.2s-1.2 6.6-3.8 9.2c-2.6-2.6-3.8-5.7-3.8-9.2S9.4 5.4 12 2.8z'],
    laptop: ['M5 5.5h14v9.5H5z', 'M2.5 18.5h19l-1.5-3.5h-16z'],
    phone: ['M7.5 2.5h9v19h-9z', 'M11 18.5h2'],
    tv: ['M3 5h18v11.5H3z', 'M8 20h8', 'M12 16.5V20'],
    nas: ['M5 3h14v18H5z', 'M5 9h14', 'M5 15h14', 'M8 6h.01', 'M8 12h.01', 'M8 18h.01'],
    camera: ['M3 8h4l1.8-2.5h6.4L17 8h4v11H3z', 'M12 10a3.5 3.5 0 1 1 0 7 3.5 3.5 0 0 1 0-7z'],
    thermostat: ['M10 4a2 2 0 0 1 4 0v9.3a4 4 0 1 1-4 0z', 'M12 9v6.5'],
    printer: ['M6.5 3.5h11v5h-11z', 'M4 8.5h16v8h-3.5', 'M7.5 16.5H4', 'M7.5 13.5h9v7h-9z'],
    computer: ['M3.5 4h17v12h-17z', 'M8.5 20h7', 'M12 16v4'],
    skull: ['M12 3a7.5 7.5 0 0 0-5 13.1V19h10v-2.9A7.5 7.5 0 0 0 12 3z', 'M9.2 10.5a1.3 1.3 0 1 1 0 2.6 1.3 1.3 0 0 1 0-2.6z', 'M14.8 10.5a1.3 1.3 0 1 1 0 2.6 1.3 1.3 0 0 1 0-2.6z', 'M10.5 19v2', 'M13.5 19v2'],
    server: ['M4 4h16v6H4z', 'M4 14h16v6H4z', 'M7.5 7h.01', 'M7.5 17h.01'],
    cloud: ['M7 18.5a4.5 4.5 0 0 1-.6-9 6 6 0 0 1 11.5 1.5 3.8 3.8 0 0 1-.4 7.5z'],
    wifi: ['M2.5 9a14 14 0 0 1 19 0', 'M5.5 12.3a9.5 9.5 0 0 1 13 0', 'M8.6 15.6a5 5 0 0 1 6.8 0', 'M12 19h.01'],
    help: ['M12 2.8a9.2 9.2 0 1 1 0 18.4 9.2 9.2 0 0 1 0-18.4z', 'M9.3 9.3a2.8 2.8 0 1 1 3.8 2.6c-.8.3-1.1.9-1.1 1.7v.6', 'M12 17.3h.01'],
    filter: ['M3.5 5h17l-6.5 7.8V19l-4 1.5v-7.7z'],
    external: ['M14 4.5h5.5V10', 'M19.5 4.5L11 13', 'M18 14v5.5H4.5V6H10'],
    info: ['M12 2.8a9.2 9.2 0 1 1 0 18.4 9.2 9.2 0 0 1 0-18.4z', 'M12 11v5.5', 'M12 7.8h.01'],
    zap: ['M13 2.5L4.5 13.5H12l-1 8 8.5-11H12z'],
    target: ['M12 2.8a9.2 9.2 0 1 1 0 18.4 9.2 9.2 0 0 1 0-18.4z', 'M12 7a5 5 0 1 1 0 10 5 5 0 0 1 0-10z', 'M12 11a1 1 0 1 1 0 2 1 1 0 0 1 0-2z'],
    menu: ['M4 6.5h16', 'M4 12h16', 'M4 17.5h16'],
    clock: ['M12 2.8a9.2 9.2 0 1 1 0 18.4 9.2 9.2 0 0 1 0-18.4z', 'M12 7v5l3.5 2'],
    key: ['M8 10.5a4 4 0 1 1 0 .01z', 'M11.6 12.5H21', 'M18 12.5v3', 'M15 12.5v2'],
    flame: ['M12 2.8c1.6 3.1 5.6 5.4 5.6 10.2a5.6 5.6 0 0 1-11.2 0c0-2.4 1.1-4 2.4-5.2.2 1.6 1 2.8 2.2 3.4-.6-3 .1-5.8 1-8.4z'],
    plug: ['M9 3v4.5', 'M15 3v4.5', 'M6.5 7.5h11V11a5.5 5.5 0 0 1-11 0z', 'M12 16.5v4.5'],
    note: ['M5 3.5h14v17H5z', 'M8.5 8h7', 'M8.5 12h7', 'M8.5 16h4'],
    file: ['M6 2.5h8.5l4 4v15H6z', 'M14 2.5v4.5h4.5'],
    user: ['M12 4a4 4 0 1 1 0 8 4 4 0 0 1 0-8z', 'M4.5 20.5a7.5 7.5 0 0 1 15 0'],
    swap: ['M4 8h14', 'M14.5 4.5L18 8l-3.5 3.5', 'M20 16H6', 'M9.5 12.5L6 16l3.5 3.5'],
    radar: ['M12 2.8a9.2 9.2 0 1 1 0 18.4 9.2 9.2 0 0 1 0-18.4z', 'M12 7a5 5 0 1 1-5 5', 'M12 12l6-6'],
    layers: ['M12 3l9 5-9 5-9-5z', 'M3 13l9 5 9-5'],
    unknown: ['M12 2.8a9.2 9.2 0 1 1 0 18.4 9.2 9.2 0 0 1 0-18.4z', 'M9.3 9.3a2.8 2.8 0 1 1 3.8 2.6c-.8.3-1.1.9-1.1 1.7v.6', 'M12 17.3h.01'],
  };
  const SVGNS = 'http://www.w3.org/2000/svg';
  /** <svg> icon element (paths are static constants, never data). */
  function icon(name, cls) {
    const s = document.createElementNS(SVGNS, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('class', 'i' + (cls ? ' ' + cls : ''));
    s.setAttribute('aria-hidden', 'true');
    for (const d of ICONS[name] || ICONS.unknown) {
      const p = document.createElementNS(SVGNS, 'path');
      p.setAttribute('d', d);
      s.appendChild(p);
    }
    return s;
  }
  const DEVICE_ICON = {
    router: 'router', gateway: 'router', laptop: 'laptop', computer: 'computer', desktop: 'computer', pc: 'computer', phone: 'phone',
    mobile: 'phone', tablet: 'phone', tv: 'tv', nas: 'nas', storage: 'nas', camera: 'camera', thermostat: 'thermostat',
    printer: 'printer', iot: 'thermostat', server: 'server', attacker: 'skull', c2: 'skull', service: 'cloud', external: 'globe',
  };
  function deviceIcon(type) { return DEVICE_ICON[String(type || '').toLowerCase()] || 'unknown'; }

  // ---------------------------------------------------------------- DOM builder
  /**
   * h('div', {class:'x', onclick: fn, dataset:{id:1}}, 'text', child, [more])
   * Strings become text nodes (never parsed as HTML). Event handlers must be
   * functions. href/src go through safeUrl.
   */
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const k in attrs) {
        const v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class' || k === 'className') el.className = Array.isArray(v) ? v.filter(Boolean).join(' ') : v;
        else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
        else if (k === 'dataset') Object.assign(el.dataset, v);
        else if (k.startsWith('on')) { if (typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v); }
        else if (k === 'href' || k === 'src' || k === 'action') el.setAttribute(k, safeUrl(v));
        else if (k === 'text') el.textContent = v;
        else if (k === 'value') el.value = v;
        else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = !!v;
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    append(el, kids);
    return el;
  }
  /** append(el, child, child, ...) or append(el, [children]) — nulls/false skipped, strings become text nodes. */
  function append(el, ...args) {
    const kids = args.length === 1 && Array.isArray(args[0]) ? args[0] : args;
    for (const c of kids) {
      if (c === null || c === undefined || c === false) continue;
      if (Array.isArray(c)) append(el, c);
      else if (c instanceof Node) el.appendChild(c);
      else el.appendChild(document.createTextNode(String(c)));
    }
    return el;
  }
  function clear(el) { while (el && el.firstChild) el.removeChild(el.firstChild); return el; }
  function replace(el, ...kids) { clear(el); return append(el, kids); }
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  // ---------------------------------------------------------------- formatting
  const SEV = ['info', 'low', 'medium', 'high', 'critical'];
  function sevNorm(s) { const v = String(s || 'info').toLowerCase(); return SEV.includes(v) ? v : 'info'; }
  function sevRank(s) { return SEV.indexOf(sevNorm(s)); }
  function sevFromScore(score) { const n = +score || 0; return n >= 95 ? 'critical' : n >= 85 ? 'high' : n >= 70 ? 'medium' : n >= 40 ? 'low' : 'info'; }
  function num(n, d) {
    const v = +n || 0;
    const a = Math.abs(v);
    if (a >= 1e9) return (v / 1e9).toFixed(1) + 'B';
    if (a >= 1e6) return (v / 1e6).toFixed(1) + 'M';
    if (a >= 1e4) return (v / 1e3).toFixed(1) + 'k';
    if (d !== undefined) return v.toFixed(d);
    return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(1);
  }
  function bytes(n) {
    const v = +n || 0;
    if (v < 1024) return v + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let x = v / 1024, i = 0;
    while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
    return (x >= 100 ? x.toFixed(0) : x.toFixed(1)) + ' ' + u[i];
  }
  function bits(n) {
    const v = +n || 0;
    if (v < 1000) return v.toFixed(0) + ' b/s';
    const u = ['Kb/s', 'Mb/s', 'Gb/s'];
    let x = v / 1000, i = 0;
    while (x >= 1000 && i < u.length - 1) { x /= 1000; i++; }
    return (x >= 100 ? x.toFixed(0) : x.toFixed(1)) + ' ' + u[i];
  }
  const pad = (n) => String(n).padStart(2, '0');
  function toDate(ts) { const n = +ts; return new Date(n > 1e12 ? n : n * 1000); }
  function time(ts) { if (!ts) return '—'; const d = toDate(ts); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; }
  function dateTime(ts) {
    if (!ts) return '—';
    const d = toDate(ts);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${time(ts)}`;
  }
  function ago(ts) {
    if (!ts) return '—';
    const s = Math.max(0, (Date.now() - toDate(ts).getTime()) / 1000);
    if (s < 5) return 'just now';
    if (s < 60) return Math.floor(s) + 's ago';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  }
  function dur(sec) {
    const s = Math.max(0, Math.round(+sec || 0));
    if (s < 60) return s + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm ' + pad(s % 60) + 's';
    const hh = Math.floor(s / 3600);
    return hh + 'h ' + pad(Math.floor((s % 3600) / 60)) + 'm';
  }
  function titleCase(s) { return String(s || '').replace(/_/g, ' ').toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase()); }
  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }

  function debounce(fn, ms) { let t; return function (...a) { clearTimeout(t); t = setTimeout(() => fn.apply(this, a), ms); }; }
  function throttle(fn, ms) {
    let last = 0, t = null, args = null;
    return function (...a) {
      args = a;
      const now = Date.now();
      const run = () => { last = Date.now(); t = null; fn.apply(this, args); };
      if (now - last >= ms) run();
      else if (!t) t = setTimeout(run, ms - (now - last));
    };
  }
  function isPrivate(ip) {
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fe80:|fc|fd)/i.test(String(ip || ''));
  }
  const reducedMotion = () => document.documentElement.classList.contains('reduce-motion') ||
    (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);

  // ---------------------------------------------------------------- common bits
  function sevChip(sev) { const s = sevNorm(sev); return h('span', { class: 'chip sev-' + s }, s); }
  function scoreChip(score) {
    const n = Math.round(+score || 0);
    const c = n >= 95 ? 's-crit' : n >= 85 ? 's-high' : n >= 70 ? 's-med' : '';
    return h('span', { class: 'score ' + c, title: 'threat score' }, String(n));
  }
  function empty(iconName, title, sub) {
    return h('div', { class: 'empty' }, icon(iconName || 'info'), h('div', { class: 'e-t' }, title || 'Nothing here yet'), sub ? h('div', { class: 'hint' }, sub) : null);
  }
  function skeleton(lines) {
    const w = h('div', { 'aria-busy': 'true', 'aria-label': 'Loading' });
    for (let i = 0; i < (lines || 4); i++) w.appendChild(h('div', { class: 'skel line', style: { width: (60 + ((i * 37) % 40)) + '%' } }));
    return w;
  }
  function ipLink(ip, label) {
    if (!ip) return h('span', { class: 'dim' }, '—');
    return h('a', { href: '#', class: 'ip', title: 'Open IP detail', onclick: (e) => { e.preventDefault(); e.stopPropagation(); HG.ui && HG.ui.openIp(ip); } }, label || ip);
  }

  // ---------------------------------------------------------------- q language (client side)
  // Mirrors engine/siem.py parse_query closely enough for live tail and the
  // replay data source: free text, field:value (wildcard *), field>=value,
  // "quoted phrase", -negation.
  const Q_FIELDS = ['src_ip', 'dst_ip', 'ip', 'source', 'category', 'action', 'severity', 'protocol', 'port', 'tag', 'src_port', 'dst_port'];
  function tokenizeQ(q) {
    const out = [];
    const re = /(-?)(?:([a-z_]+)(:|>=|<=|>|<|=)("[^"]*"|\S+)|"([^"]*)"|(\S+))/gi;
    let m;
    while ((m = re.exec(String(q || '')))) {
      const neg = m[1] === '-';
      if (m[2] && Q_FIELDS.includes(m[2].toLowerCase())) {
        out.push({ neg, field: m[2].toLowerCase(), op: m[3] === '=' ? ':' : m[3], value: m[4].replace(/^"|"$/g, '') });
      } else if (m[2]) {
        out.push({ neg, text: (m[2] + m[3] + m[4]).toLowerCase() });
      } else {
        out.push({ neg, text: (m[5] !== undefined ? m[5] : m[6]).toLowerCase() });
      }
    }
    return out;
  }
  function cmp(a, op, b) {
    if (op === '>=') return a >= b; if (op === '<=') return a <= b; if (op === '>') return a > b; if (op === '<') return a < b; return a === b;
  }
  function globMatch(val, pat) {
    const v = String(val === null || val === undefined ? '' : val).toLowerCase();
    const p = String(pat).toLowerCase();
    if (p.includes('*')) {
      const rx = new RegExp('^' + p.split('*').map((x) => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');
      return rx.test(v);
    }
    return v === p;
  }
  function compileQ(q) {
    const toks = tokenizeQ(q);
    if (!toks.length) return () => true;
    return (ev) => toks.every((t) => {
      let ok;
      if (t.text !== undefined) {
        const hay = ((ev.message || '') + ' ' + (ev.tags || []).join(' ') + ' ' + (ev.action || '')).toLowerCase();
        ok = hay.includes(t.text);
      } else if (t.field === 'severity') {
        ok = t.op === ':' ? sevNorm(ev.severity) === sevNorm(t.value) : cmp(sevRank(ev.severity), t.op, sevRank(t.value));
      } else if (t.field === 'ip') {
        ok = globMatch(ev.src_ip, t.value) || globMatch(ev.dst_ip, t.value);
      } else if (t.field === 'port' || t.field === 'src_port' || t.field === 'dst_port') {
        const ports = t.field === 'port' ? [ev.src_port, ev.dst_port] : [ev[t.field]];
        const want = +t.value;
        ok = ports.some((p) => p !== null && p !== undefined && cmp(+p, t.op, want));
      } else if (t.field === 'tag') {
        ok = (ev.tags || []).some((x) => globMatch(x, t.value));
      } else {
        ok = globMatch(ev[t.field], t.value);
      }
      return t.neg ? !ok : ok;
    });
  }

  function download(name, text, mime) {
    const blob = new Blob([text], { type: mime || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = h('a', { download: name });
    a.href = url;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 1000);
  }
  function toCSV(rows, cols) {
    const q = (v) => {
      let s = v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // neutralise spreadsheet formulas
      return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    return [cols.join(',')].concat(rows.map((r) => cols.map((c) => q(r[c])).join(','))).join('\n');
  }

  // ---------------------------------------------------------------- storage / history that never throw
  // (file:// pages, private windows and sandboxed frames can make these throw)
  const mem = new Map();
  const store = {
    get(k) { try { const v = window.localStorage.getItem(k); return v === null ? (mem.has(k) ? mem.get(k) : null) : v; } catch (_) { return mem.has(k) ? mem.get(k) : null; } },
    set(k, v) { mem.set(k, String(v)); try { window.localStorage.setItem(k, String(v)); } catch (_) { /* memory only */ } },
  };
  /** Change the hash without adding a history entry or re-routing; no-op if the browser refuses. */
  function setHashQuiet(hash) { try { history.replaceState(null, '', hash); } catch (_) { /* file:// in some browsers */ } }

  HG.util = {
    esc, safeUrl, icon, ICONS, deviceIcon, h, append, clear, replace, $, $$,
    SEV, sevNorm, sevRank, sevFromScore, num, bytes, bits, time, dateTime, ago, dur, toDate, titleCase, clamp,
    debounce, throttle, isPrivate, reducedMotion, sevChip, scoreChip, empty, skeleton, ipLink,
    tokenizeQ, compileQ, download, toCSV, store, setHashQuiet,
  };
})();
