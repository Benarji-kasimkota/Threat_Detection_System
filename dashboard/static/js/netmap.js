/* HomeGuard SOC — animated network map.
 * Router in the middle, the home LAN on the left arc, the internet on the right arc.
 * Packets travel as dots along the edges (throttled); nodes involved in alerts glow and pulse.
 *   const m = new HG.NetMap(wrapEl, {mini:false, onSelect: ip => …}); m.destroy();
 */
(function () {
  'use strict';
  const HG = (window.HG = window.HG || {});
  const U = HG.util;
  const { h } = U;

  const PATHS = {};
  function path2d(name) {
    if (typeof Path2D === 'undefined') return null;
    if (!PATHS[name]) PATHS[name] = (U.ICONS[name] || U.ICONS.unknown).map((d) => new Path2D(d));
    return PATHS[name];
  }
  const COL = {
    accent: '#22d3ee', teal: '#2dd4bf', blue: '#60a5fa', violet: '#a78bfa', crit: '#f43f7a', high: '#fb7140', med: '#fbbf24', low: '#34d399',
    slate: '#94a3b8', node: '#0e1729', ring: 'rgba(148,163,184,0.45)', edge: 'rgba(130,170,255,0.13)',
  };
  const SEVCOL = { critical: COL.crit, high: COL.high, medium: COL.med, low: COL.low, info: COL.slate };
  const INTERNET = '__internet__';

  class NetMap {
    constructor(wrap, opts) {
      this.wrap = wrap;
      this.opts = Object.assign({ mini: false, onSelect: null }, opts || {});
      this.S = HG.store.state;
      wrap.classList.add('netmap-wrap');
      if (this.opts.mini) wrap.classList.add('mini');
      this.canvas = h('canvas', { role: 'img', 'aria-label': 'Animated network map of the home network and the internet hosts it talks to' });
      this.tip = h('div', { class: 'netmap-tip', role: 'tooltip' });
      this.legend = h('div', { class: 'netmap-legend', 'aria-hidden': 'true' },
        h('span', null, h('i', { style: { background: COL.accent } }), 'outbound'),
        h('span', null, h('i', { style: { background: COL.blue } }), 'inbound'),
        h('span', null, h('i', { style: { background: COL.violet } }), 'internal'),
        h('span', null, h('i', { style: { background: COL.crit } }), 'threat'));
      this.a11y = h('ul', { class: 'sr-only', 'aria-label': 'Network map nodes' });
      U.append(wrap, [this.canvas, this.tip, this.opts.mini ? null : this.legend, this.a11y]);
      let ctx = null;
      try { ctx = this.canvas.getContext ? this.canvas.getContext('2d') : null; } catch (_) { ctx = null; }
      this.ctx = ctx;
      this.nodes = new Map();
      this.edges = new Map();
      this.dots = [];
      this.ripples = [];
      this.hoverId = null;
      this.w = 0; this.h = 0; this.dpr = 1;
      this.visible = true;
      this.lastFrame = 0;
      this.unsubs = [
        HG.store.on(['topology', 'ips', 'alerts', 'reset'], () => this.rebuild()),
        HG.store.onEvent('packets', (b) => this.spawn(b)),
        HG.store.onEvent('newAlert', (a) => this.onAlert(a)),
        HG.store.onEvent('reset', () => { this.nodes.clear(); this.edges.clear(); this.dots = []; this.rebuild(); }),
      ];
      this._resize = () => this.resize();
      if (window.ResizeObserver) { this.ro = new ResizeObserver(this._resize); this.ro.observe(wrap); }
      window.addEventListener('resize', this._resize);
      if (window.IntersectionObserver) {
        this.io = new IntersectionObserver((es) => { this.visible = es.some((e) => e.isIntersecting); if (this.visible) this.kick(); });
        this.io.observe(wrap);
      }
      this.canvas.addEventListener('mousemove', (e) => this.onMove(e));
      this.canvas.addEventListener('mouseleave', () => { this.hoverId = null; this.tip.classList.remove('show'); this.canvas.style.cursor = ''; });
      this.canvas.addEventListener('click', () => { if (this.hoverId && this.hoverId !== INTERNET && this.opts.onSelect) this.opts.onSelect(this.hoverId); });
      this.resize();
      this.rebuild();
      this.kick();
      this.rebuildT = setInterval(() => this.rebuild(), 2500);
    }

    // ---------------------------------------------------------- model
    rebuild() {
      const S = this.S;
      const topo = S.topology || {};
      const want = new Map();
      const add = (ip, o) => { if (!ip || want.has(ip)) return; want.set(ip, o); };
      const router = topo.router || S.ips.find((a) => a.role === 'gateway') || { ip: '192.168.1.1', name: 'router' };
      add(router.ip, { ip: router.ip, name: router.name || router.hostname || 'router', type: 'router', side: 'core' });
      this.routerIp = router.ip;
      for (const d of topo.devices || []) add(d.ip, { ip: d.ip, name: d.name, type: d.type, side: 'lan', fixed: true });
      const now = Date.now();
      // LAN assets not in the topology (new / rogue / foreign-subnet devices)
      for (const a of S.ips) {
        if (a.role === 'gateway') continue;
        if (a.zone === 'lan' || a.zone === 'foreign_private') add(a.ip, { ip: a.ip, name: a.hostname || a.vendor || 'unknown device', type: a.device_type || 'computer', side: 'lan' });
      }
      // WAN: hot first, then recently seen, then known services
      const lanCap = this.opts.mini ? 12 : 18, wanCap = this.opts.mini ? 8 : 13;
      const wan = [];
      const recent = new Set();
      const pk = S.packets;
      for (let i = pk.length - 1, n = 0; i >= 0 && n < 400; i--, n++) { recent.add(pk[i].src_ip); recent.add(pk[i].dst_ip); }
      const inetMeta = new Map((topo.internet || []).map((x) => [x.ip, x]));
      const isLan = (ip) => want.has(ip) && want.get(ip).side !== 'wan';
      const consider = (ip, score) => { if (!ip || isLan(ip) || U.isPrivate(ip)) return; wan.push({ ip, score }); };
      for (const [ip, hv] of S.hot) if (hv.until > now) consider(ip, 100 + U.sevRank(hv.sev) * 10);
      for (const a of S.alerts.slice(0, 30)) { consider(a.src_ip, 60); consider(a.dst_ip, 60); }
      for (const ip of recent) consider(ip, inetMeta.has(ip) ? 30 : 20);
      for (const x of topo.internet || []) if (x.kind === 'service') consider(x.ip, 10);
      const seen = new Set();
      wan.sort((a, b) => b.score - a.score);
      for (const w of wan) {
        if (seen.has(w.ip) || seen.size >= wanCap) continue;
        seen.add(w.ip);
        const meta = inetMeta.get(w.ip);
        const asset = S.ipMap.get(w.ip);
        add(w.ip, { ip: w.ip, name: (meta && meta.name) || (asset && asset.hostname) || w.ip, type: meta ? (meta.kind === 'service' ? 'service' : meta.kind) : 'external', side: 'wan', kind: meta && meta.kind });
      }
      add(INTERNET, { ip: INTERNET, name: 'Internet', type: 'globe', side: 'inet' });
      // cap LAN
      let lanN = 0;
      for (const [ip, o] of Array.from(want)) if (o.side === 'lan' && ++lanN > lanCap) want.delete(ip);

      for (const ip of Array.from(this.nodes.keys())) if (!want.has(ip)) this.nodes.delete(ip);
      for (const [ip, o] of want) {
        const n = this.nodes.get(ip);
        if (n) Object.assign(n, o);
        else this.nodes.set(ip, Object.assign({ x: this.w / 2 || 200, y: this.h / 2 || 150, act: 0, born: now }, o));
      }
      for (const n of this.nodes.values()) {
        const a = S.ipMap.get(n.ip);
        n.status = a ? a.status : n.side === 'core' ? 'trusted' : 'unknown';
        n.unexpected = a ? HG.store.isUnexpected(a) : false;
        n.blocked = a ? a.status === 'blocked' || a.blocked === true : false;
        if (n.kind === 'attacker' || n.kind === 'c2') n.danger = true;
      }
      this.layout();
      this.renderA11y();
      this.kick();
    }
    layout() {
      const W = this.w || 600, H = this.h || 400;
      const cx = W * 0.5, cy = H * 0.52;
      const lan = [], wan = [];
      for (const n of this.nodes.values()) {
        if (n.side === 'core') { n.tx = cx; n.ty = cy; }
        else if (n.side === 'lan') lan.push(n);
        else if (n.side === 'wan') wan.push(n);
        else if (n.side === 'inet') { n.tx = W - (this.opts.mini ? 34 : 44); n.ty = cy; }
      }
      const ipNum = (ip) => ip.split('.').reduce((a, x) => a * 256 + (+x || 0), 0);
      lan.sort((a, b) => (a.fixed === b.fixed ? ipNum(a.ip) - ipNum(b.ip) : a.fixed ? -1 : 1));
      const rxL = Math.min(W * 0.36, W * 0.5 - 50), ryL = H * 0.40;
      lan.forEach((n, i) => {
        const t = lan.length === 1 ? 0.5 : i / (lan.length - 1);
        const a = Math.PI * (0.62 + 0.76 * t);   // upper-left → lower-left arc
        n.tx = cx + Math.cos(a) * rxL;
        n.ty = cy - Math.sin(a) * ryL;
      });
      const rxW = W * 0.34, ryW = H * 0.42;
      wan.sort((a, b) => (a.danger === b.danger ? ipNum(a.ip) - ipNum(b.ip) : a.danger ? 1 : -1));
      wan.forEach((n, i) => {
        const t = wan.length === 1 ? 0.5 : i / (wan.length - 1);
        const a = Math.PI * (0.38 - 0.76 * t);
        n.tx = cx + Math.cos(a) * rxW;
        n.ty = cy - Math.sin(a) * ryW;
      });
      for (const n of this.nodes.values()) if (n.x === undefined || n.born > Date.now() - 50) { n.x = n.tx; n.y = n.ty; }
    }
    renderA11y() {
      U.clear(this.a11y);
      for (const n of this.nodes.values()) {
        if (n.ip === INTERNET) continue;
        this.a11y.appendChild(h('li', null, h('button', { type: 'button', onclick: () => this.opts.onSelect && this.opts.onSelect(n.ip) },
          `Open ${n.name} ${n.ip}${n.unexpected ? ' (unexpected device)' : ''}${n.blocked ? ' (blocked)' : ''}`)));
      }
    }
    nodeFor(ip) {
      if (this.nodes.has(ip)) return ip;
      if (!ip) return null;
      return U.isPrivate(ip) ? null : INTERNET;
    }
    edgeKey(a, b) { return a < b ? a + '|' + b : b + '|' + a; }
    route(src, dst) {
      const r = this.routerIp;
      const a = this.nodeFor(src), b = this.nodeFor(dst);
      if (!a && !b) return null;
      const hops = [];
      const push = (x) => { if (x && hops[hops.length - 1] !== x) hops.push(x); };
      push(a || r); push(r); push(b || r);
      return hops.length >= 2 ? hops : null;
    }
    spawn(batch) {
      if (!this.ctx || U.reducedMotion() || !this.visible || document.hidden) return;
      const budget = Math.max(4, +(this.S.settings.mapRate || 40)) / (this.opts.mini ? 1.6 : 1);
      const threats = [], normal = [];
      for (const p of batch) (HG.store.isThreat(p) ? threats : normal).push(p);
      const pick = threats.slice(-24);
      const room = Math.max(0, budget - pick.length);
      const stepN = normal.length > room ? normal.length / room : 1;
      for (let i = 0; i < normal.length && pick.length < budget + 24; i += stepN) pick.push(normal[Math.floor(i)]);
      const now = performance.now();
      for (const p of pick) {
        const hops = this.route(p.src_ip, p.dst_ip);
        if (!hops) continue;
        const threat = HG.store.isThreat(p);
        const color = threat ? COL.crit : p.direction === 'inbound' ? COL.blue : p.direction === 'internal' ? COL.violet : COL.accent;
        this.dots.push({ hops, seg: 0, t0: now + Math.random() * 950, dur: threat ? 820 : 640 + Math.random() * 260, color, threat, size: threat ? 3.4 : 2.1 + Math.min(1.2, (p.pkt_size || 0) / 1200) });
        for (let i = 0; i < hops.length - 1; i++) {
          const k = this.edgeKey(hops[i], hops[i + 1]);
          const e = this.edges.get(k) || { act: 0, hot: 0 };
          e.act = Math.min(1, e.act + 0.08);
          if (threat) e.hot = Math.max(e.hot, Date.now() + 5000);
          this.edges.set(k, e);
        }
      }
      if (this.dots.length > 600) this.dots.splice(0, this.dots.length - 600);
      this.kick();
    }
    onAlert(a) {
      const hops = this.route(a.src_ip, a.dst_ip);
      if (hops) for (let i = 0; i < hops.length - 1; i++) {
        const k = this.edgeKey(hops[i], hops[i + 1]);
        const e = this.edges.get(k) || { act: 0, hot: 0 };
        e.hot = Date.now() + 25000; this.edges.set(k, e);
      }
      const target = this.nodeFor(a.dst_ip);
      if (target) this.ripples.push({ ip: target, t0: performance.now(), col: SEVCOL[U.sevNorm(a.severity)] || COL.crit });
      setTimeout(() => this.rebuild(), 30);
    }

    // ---------------------------------------------------------- drawing
    resize() {
      const r = this.wrap.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2.5);
      const w = Math.max(1, Math.round(r.width)), hh = Math.max(1, Math.round(r.height));
      if (w !== this.w || hh !== this.h || dpr !== this.dpr) {
        this.w = w; this.h = hh; this.dpr = dpr;
        this.canvas.width = Math.round(w * dpr); this.canvas.height = Math.round(hh * dpr);
        this.layout();
        for (const n of this.nodes.values()) { n.x = n.tx; n.y = n.ty; }
      }
      this.kick();
    }
    kick() {
      if (!this.ctx || this.raf || this.dead) return;
      this.raf = requestAnimationFrame((t) => this.frame(t));
    }
    frame(t) {
      this.raf = null;
      if (this.dead) return;
      const reduce = U.reducedMotion();
      const interval = reduce ? 500 : 1000 / 45;
      if (t - this.lastFrame >= interval) { this.lastFrame = t; this.draw(t); }
      const busy = this.dots.length || this.ripples.length || this.anyHot() || !reduce;
      if (this.visible && !document.hidden && busy) this.kick();
      else if (!this.idleT) this.idleT = setTimeout(() => { this.idleT = null; this.kick(); }, 1000);
    }
    anyHot() { const now = Date.now(); for (const v of this.S.hot.values()) if (v.until > now) return true; return false; }
    draw(t) {
      const c = this.ctx, W = this.w, H = this.h, mini = this.opts.mini;
      if (!c || W < 10) return;
      c.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
      c.clearRect(0, 0, W, H);
      const now = Date.now();
      const router = this.nodes.get(this.routerIp);
      // zones
      if (router) {
        const g = c.createRadialGradient(router.x, router.y, 10, router.x, router.y, Math.max(W, H) * 0.5);
        g.addColorStop(0, 'rgba(34,211,238,0.07)'); g.addColorStop(1, 'rgba(34,211,238,0)');
        c.fillStyle = g; c.fillRect(0, 0, W, H);
        c.font = `700 10px ${HG.charts.css('--font', 'system-ui')}`;
        c.fillStyle = 'rgba(148,163,184,0.45)'; c.textAlign = 'left'; c.textBaseline = 'top';
        c.fillText('HOME NETWORK', 14, 12);
        c.textAlign = 'right'; c.fillText('INTERNET', W - 14, 12);
        c.strokeStyle = 'rgba(130,170,255,0.10)'; c.setLineDash([4, 6]); c.lineWidth = 1;
        c.beginPath(); c.moveTo(router.x + (mini ? 46 : 64), 26); c.lineTo(router.x + (mini ? 46 : 64), H - 26); c.stroke(); c.setLineDash([]);
      }
      // ease node positions
      for (const n of this.nodes.values()) { n.x += (n.tx - n.x) * 0.12; n.y += (n.ty - n.y) * 0.12; }
      // edges
      if (router) {
        for (const n of this.nodes.values()) {
          if (n === router) continue;
          const k = this.edgeKey(n.ip, router.ip);
          const e = this.edges.get(k) || { act: 0, hot: 0 };
          e.act *= 0.985;
          const hot = e.hot > now || (this.hotOf(n.ip) && this.hotOf(router.ip));
          c.beginPath();
          const mx = (n.x + router.x) / 2, my = (n.y + router.y) / 2 - (n.side === 'wan' ? 0 : 0);
          c.moveTo(n.x, n.y); c.quadraticCurveTo(mx, my + (n.y - router.y) * 0.08, router.x, router.y);
          if (hot) {
            const pulse = 0.55 + 0.45 * Math.sin(t / 180);
            c.strokeStyle = `rgba(244,63,122,${0.35 + 0.45 * pulse})`; c.lineWidth = 2.4; c.shadowColor = COL.crit; c.shadowBlur = 12;
          } else {
            c.strokeStyle = n.side === 'lan' ? `rgba(34,211,238,${0.12 + e.act * 0.4})` : `rgba(167,139,250,${0.10 + e.act * 0.35})`;
            c.lineWidth = 1 + e.act * 1.2; c.shadowBlur = 0;
          }
          if (n.side === 'inet') c.setLineDash([3, 5]);
          c.stroke(); c.setLineDash([]); c.shadowBlur = 0;
          e.ctrl = [mx, my + (n.y - router.y) * 0.08];
          this.edges.set(k, e);
        }
      }
      // dots
      const pt = performance.now();
      const keep = [];
      for (const d of this.dots) {
        if (pt < d.t0) { keep.push(d); continue; }
        let f = (pt - d.t0) / d.dur;
        while (f >= 1 && d.seg < d.hops.length - 2) { d.seg++; d.t0 += d.dur; f = (pt - d.t0) / d.dur; }
        if (f >= 1) continue;
        const a = this.nodes.get(d.hops[d.seg]), b = this.nodes.get(d.hops[d.seg + 1]);
        if (!a || !b) continue;
        const other = a === router ? b : a;
        const e = router && this.edges.get(this.edgeKey(other.ip, router.ip));
        let x, y;
        if (e && e.ctrl) {
          const [qx, qy] = e.ctrl; const u = 1 - f;
          x = u * u * a.x + 2 * u * f * qx + f * f * b.x; y = u * u * a.y + 2 * u * f * qy + f * f * b.y;
        } else { x = a.x + (b.x - a.x) * f; y = a.y + (b.y - a.y) * f; }
        c.fillStyle = d.color; c.shadowColor = d.color; c.shadowBlur = d.threat ? 14 : 8;
        c.beginPath(); c.arc(x, y, d.size, 0, Math.PI * 2); c.fill();
        keep.push(d);
      }
      c.shadowBlur = 0;
      this.dots = keep;
      // ripples
      this.ripples = this.ripples.filter((r) => pt - r.t0 < 1800);
      for (const r of this.ripples) {
        const n = this.nodes.get(r.ip); if (!n) continue;
        const f = (pt - r.t0) / 1800;
        c.strokeStyle = HG.charts.rgba(r.col, 0.8 * (1 - f)); c.lineWidth = 2.5;
        c.beginPath(); c.arc(n.x, n.y, (mini ? 16 : 22) + f * 60, 0, Math.PI * 2); c.stroke();
      }
      // nodes
      for (const n of this.nodes.values()) this.drawNode(c, n, t, n === router);
    }
    hotOf(ip) { const hv = this.S.hot.get(ip); return hv && hv.until > Date.now() ? hv : null; }
    drawNode(c, n, t, isRouter) {
      const mini = this.opts.mini;
      const r = isRouter ? (mini ? 22 : 28) : n.side === 'inet' ? (mini ? 16 : 20) : (mini ? 14 : 18);
      const hot = this.hotOf(n.ip);
      const sevc = hot ? SEVCOL[hot.sev] || COL.crit : null;
      const hover = this.hoverId === n.ip;
      if (hot) {
        const p = 0.5 + 0.5 * Math.sin(t / 160 + n.x);
        const g = c.createRadialGradient(n.x, n.y, r * 0.6, n.x, n.y, r + 18 + p * 10);
        g.addColorStop(0, HG.charts.rgba(sevc, 0.55)); g.addColorStop(1, HG.charts.rgba(sevc, 0));
        c.fillStyle = g; c.beginPath(); c.arc(n.x, n.y, r + 18 + p * 10, 0, Math.PI * 2); c.fill();
      }
      if (isRouter) {
        const g = c.createRadialGradient(n.x, n.y, 4, n.x, n.y, r + 16);
        g.addColorStop(0, 'rgba(34,211,238,0.35)'); g.addColorStop(1, 'rgba(34,211,238,0)');
        c.fillStyle = g; c.beginPath(); c.arc(n.x, n.y, r + 16, 0, Math.PI * 2); c.fill();
      }
      c.beginPath(); c.arc(n.x, n.y, r, 0, Math.PI * 2);
      c.fillStyle = n.danger ? '#2a0d1b' : COL.node; c.fill();
      let ring = isRouter ? COL.accent : n.side === 'wan' ? 'rgba(167,139,250,0.55)' : n.side === 'inet' ? 'rgba(148,163,184,0.35)' : 'rgba(34,211,238,0.55)';
      if (n.danger) ring = COL.crit;
      if (n.status === 'suspicious') ring = COL.med;
      if (n.status === 'malicious') ring = COL.crit;
      if (n.blocked) ring = '#ef4444';
      if (n.unexpected) ring = '#e11d48';
      if (hot) ring = sevc;
      c.lineWidth = hover ? 3 : isRouter ? 2.4 : 1.8;
      c.strokeStyle = ring;
      if (n.unexpected && !hot) c.setLineDash([4, 3]);
      c.stroke(); c.setLineDash([]);
      // icon
      const paths = path2d(U.deviceIcon(n.type));
      if (paths) {
        const s = (r * 1.08) / 24;
        c.save(); c.translate(n.x - 12 * s, n.y - 12 * s); c.scale(s, s);
        c.strokeStyle = hot ? '#fff' : n.danger ? '#ff9fbc' : isRouter ? COL.accent : '#c7d2e6';
        c.lineWidth = 1.8; c.lineCap = 'round'; c.lineJoin = 'round';
        for (const p of paths) c.stroke(p);
        c.restore();
      }
      // badges
      const badge = (txt, col) => {
        const bx = n.x + r * 0.72, by = n.y - r * 0.72;
        c.fillStyle = col; c.beginPath(); c.arc(bx, by, 7, 0, Math.PI * 2); c.fill();
        c.fillStyle = '#fff'; c.font = `800 9px ${HG.charts.css('--font', 'system-ui')}`; c.textAlign = 'center'; c.textBaseline = 'middle'; c.fillText(txt, bx, by + 0.5);
      };
      if (n.blocked) badge('⨯', '#ef4444');
      else if (n.unexpected) badge('!', '#e11d48');
      // labels
      c.textAlign = 'center'; c.textBaseline = 'top';
      const font = HG.charts.css('--font', 'system-ui'), mono = HG.charts.css('--mono', 'monospace');
      c.font = `${hover ? 700 : 600} ${mini ? 10 : 11}px ${font}`;
      c.fillStyle = hot ? '#ffd0dd' : n.unexpected ? '#fecdd3' : '#d5deec';
      const name = String(n.name || '').length > 18 ? String(n.name).slice(0, 17) + '…' : String(n.name || '');
      c.fillText(name, n.x, n.y + r + 5);
      if (!mini && n.ip !== INTERNET) { c.font = `10px ${mono}`; c.fillStyle = 'rgba(148,163,184,0.75)'; c.fillText(n.ip, n.x, n.y + r + 19); }
    }
    onMove(e) {
      const rect = this.canvas.getBoundingClientRect();
      const x = e.clientX - rect.left, y = e.clientY - rect.top;
      let best = null, bd = 1e9;
      for (const n of this.nodes.values()) {
        const d = Math.hypot(n.x - x, n.y - y);
        if (d < bd && d < (n.ip === this.routerIp ? 34 : 26)) { bd = d; best = n; }
      }
      this.hoverId = best ? best.ip : null;
      this.canvas.style.cursor = best && best.ip !== INTERNET ? 'pointer' : '';
      if (!best) { this.tip.classList.remove('show'); return; }
      const a = this.S.ipMap.get(best.ip);
      const hot = this.hotOf(best.ip);
      U.replace(this.tip,
        h('b', null, best.name || best.ip),
        best.ip !== INTERNET ? h('div', { class: 'mono muted' }, best.ip) : h('div', { class: 'muted' }, 'Hosts not shown individually'),
        a ? h('div', null, `${U.titleCase(a.device_type || best.type || '')} · ${a.status || 'unknown'}${a.vendor ? ' · ' + a.vendor : ''}`) : null,
        best.unexpected ? h('div', { style: { color: '#fda4af', fontWeight: 700 } }, '⚠ Not supposed to be on this network') : null,
        best.blocked ? h('div', { style: { color: '#fca5a5' } }, 'Blocked by HomeGuard') : null,
        hot ? h('div', { style: { color: SEVCOL[hot.sev] || COL.crit, fontWeight: 700 } }, `Involved in ${hot.sev} activity`) : null,
        best.ip !== INTERNET ? h('div', { class: 'dim', style: { marginTop: '3px' } }, 'Click for details') : null);
      const tx = Math.min(this.w - 250, x + 14), ty = Math.max(8, Math.min(this.h - 110, y - 10));
      this.tip.style.left = tx + 'px'; this.tip.style.top = ty + 'px';
      this.tip.classList.add('show');
      this.kick();
    }
    destroy() {
      this.dead = true;
      this.unsubs.forEach((u) => u());
      clearInterval(this.rebuildT); clearTimeout(this.idleT);
      if (this.ro) this.ro.disconnect();
      if (this.io) this.io.disconnect();
      window.removeEventListener('resize', this._resize);
      cancelAnimationFrame(this.raf);
    }
  }
  HG.NetMap = NetMap;
})();
