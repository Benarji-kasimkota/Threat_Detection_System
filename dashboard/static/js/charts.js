/* HomeGuard SOC — tiny canvas chart library (HiDPI, resize-aware, reduced-motion aware).
 *   new HG.charts.Area(canvas, {series:[{key,label,color}], bars:{key,label,color}, yFmt})  .setData(points)
 *   new HG.charts.Donut(canvas, {center:'packets'})  .setData([{label,value,color}])
 *   new HG.charts.Stacked(canvas, {})  .setData({labels:[], stacks:[{label,color,values:[]}]})
 *   new HG.charts.Spark(canvas, {color})  .setData([numbers])
 *   new HG.charts.Gauge(canvas, {})  .setValue(score, level)
 */
(function () {
  'use strict';
  const HG = (window.HG = window.HG || {});
  const U = HG.util;

  const css = (name, fb) => {
    try { return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fb; } catch (_) { return fb; }
  };
  function rgba(hex, a) {
    const h = String(hex || '#22d3ee').replace('#', '');
    const n = parseInt(h.length === 3 ? h.split('').map((c) => c + c).join('') : h, 16);
    return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
  }
  function mix(c1, c2, t) {
    const p = (h) => { const n = parseInt(String(h || '#22d3ee').replace('#', ''), 16) || 0; return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; };
    const a = p(c1), b = p(c2);
    return `rgb(${Math.round(a[0] + (b[0] - a[0]) * t)},${Math.round(a[1] + (b[1] - a[1]) * t)},${Math.round(a[2] + (b[2] - a[2]) * t)})`;
  }
  function niceMax(v) {
    if (v <= 0) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    const f = v / p;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p;
  }
  const PAL = () => ({
    text: css('--muted', '#7f8ea9'), dim: css('--dim', '#56647d'), grid: 'rgba(130,170,255,0.08)', accent: css('--accent', '#22d3ee'),
    crit: css('--sev-critical', '#f43f7a'), high: css('--sev-high', '#fb7140'), med: css('--sev-medium', '#fbbf24'), low: css('--sev-low', '#34d399'),
    violet: css('--violet', '#a78bfa'), mono: css('--mono', 'monospace'), font: css('--font', 'system-ui'),
  });

  class Base {
    constructor(canvas, opts) {
      this.canvas = canvas;
      this.opts = opts || {};
      let ctx = null;
      try { ctx = canvas.getContext ? canvas.getContext('2d') : null; } catch (_) { ctx = null; }
      this.ctx = ctx;
      this.w = 0; this.h = 0; this.dpr = 1;
      this.pal = PAL();
      this.hover = null;
      this._onResize = () => this.resize();
      if (window.ResizeObserver) { this._ro = new ResizeObserver(this._onResize); this._ro.observe(canvas.parentElement || canvas); }
      window.addEventListener('resize', this._onResize);
      if (this.opts.hover !== false) {
        this._mm = (e) => { const r = canvas.getBoundingClientRect(); this.hover = { x: e.clientX - r.left, y: e.clientY - r.top }; this.schedule(); };
        this._ml = () => { this.hover = null; this.schedule(); };
        canvas.addEventListener('mousemove', this._mm);
        canvas.addEventListener('mouseleave', this._ml);
      }
      // first layout after the subclass constructor has set its fields
      Promise.resolve().then(() => { if (!this._dead) this.resize(); });
    }
    resize() {
      if (this._dead) return;
      const r = this.canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 3);
      const w = Math.max(1, Math.round(r.width)), h = Math.max(1, Math.round(r.height));
      if (w !== this.w || h !== this.h || dpr !== this.dpr) {
        this.w = w; this.h = h; this.dpr = dpr;
        this.canvas.width = Math.round(w * dpr);
        this.canvas.height = Math.round(h * dpr);
      }
      this.render();
    }
    render() {
      if (!this.ctx || this.w < 4 || this.h < 4) return;
      const c = this.ctx;
      c.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
      c.clearRect(0, 0, this.w, this.h);
      this.draw(c, this.w, this.h);
    }
    schedule() {
      if (this._raf || !this.ctx) return;
      this._raf = requestAnimationFrame(() => { this._raf = null; this.render(); });
    }
    tween(ms, step) {
      if (!this.ctx) return;
      cancelAnimationFrame(this._tw);
      if (U.reducedMotion()) { step(1); this.render(); return; }
      const t0 = performance.now();
      const f = (now) => {
        const t = Math.min(1, (now - t0) / ms);
        step(1 - Math.pow(1 - t, 3));
        this.render();
        if (t < 1) this._tw = requestAnimationFrame(f);
      };
      this._tw = requestAnimationFrame(f);
    }
    destroy() {
      this._dead = true;
      if (this._ro) this._ro.disconnect();
      window.removeEventListener('resize', this._onResize);
      if (this._mm) { this.canvas.removeEventListener('mousemove', this._mm); this.canvas.removeEventListener('mouseleave', this._ml); }
      cancelAnimationFrame(this._raf); cancelAnimationFrame(this._tw);
    }
    tooltip(c, x, y, lines) {
      c.font = `600 11.5px ${this.pal.font}`;
      const w = Math.max(...lines.map((l) => c.measureText(l.text).width)) + 26;
      const hgt = lines.length * 17 + 10;
      let tx = x + 12, ty = y - hgt / 2;
      if (tx + w > this.w - 4) tx = x - w - 12;
      ty = Math.max(4, Math.min(this.h - hgt - 4, ty));
      c.fillStyle = 'rgba(8,13,25,0.95)';
      c.strokeStyle = 'rgba(130,170,255,0.25)';
      c.lineWidth = 1;
      roundRect(c, tx, ty, w, hgt, 8); c.fill(); c.stroke();
      lines.forEach((l, i) => {
        const ly = ty + 14 + i * 17;
        if (l.color) { c.fillStyle = l.color; c.beginPath(); c.arc(tx + 11, ly - 4, 3.5, 0, Math.PI * 2); c.fill(); }
        c.fillStyle = l.color ? '#e3eaf6' : this.pal.text;
        c.fillText(l.text, tx + (l.color ? 20 : 9), ly);
      });
    }
  }
  function roundRect(c, x, y, w, h, r) {
    c.beginPath();
    c.moveTo(x + r, y); c.lineTo(x + w - r, y); c.quadraticCurveTo(x + w, y, x + w, y + r);
    c.lineTo(x + w, y + h - r); c.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    c.lineTo(x + r, y + h); c.quadraticCurveTo(x, y + h, x, y + h - r);
    c.lineTo(x, y + r); c.quadraticCurveTo(x, y, x + r, y);
    c.closePath();
  }

  // ------------------------------------------------------------ time-series area + threat bars
  class Area extends Base {
    constructor(canvas, opts) { super(canvas, opts); this.data = []; }
    setData(points) { this.data = points || []; this.schedule(); }
    draw(c, W, H) {
      const o = this.opts, P = this.pal, d = this.data;
      const pl = 46, pr = o.bars ? 34 : 12, pt = 10, pb = 22;
      const iw = W - pl - pr, ih = H - pt - pb;
      const series = o.series || [];
      let max = 0;
      for (const p of d) for (const s of series) max = Math.max(max, +p[s.key] || 0);
      max = niceMax(max * 1.1 || 1);
      let bmax = 0;
      if (o.bars) for (const p of d) bmax = Math.max(bmax, +p[o.bars.key] || 0);
      bmax = niceMax(bmax || 1);
      const fmt = o.yFmt || ((v) => U.num(v));
      c.font = `11px ${P.mono}`;
      c.textBaseline = 'middle';
      for (let i = 0; i <= 4; i++) {
        const y = pt + ih - (ih * i) / 4;
        c.strokeStyle = P.grid; c.lineWidth = 1;
        c.beginPath(); c.moveTo(pl, Math.round(y) + 0.5); c.lineTo(W - pr, Math.round(y) + 0.5); c.stroke();
        c.fillStyle = P.dim; c.textAlign = 'right';
        c.fillText(fmt((max * i) / 4), pl - 8, y);
        if (o.bars && i > 0) { c.textAlign = 'left'; c.fillStyle = rgba(P.crit, 0.7); c.fillText(U.num((bmax * i) / 4), W - pr + 6, y); }
      }
      if (d.length < 2) {
        c.fillStyle = P.dim; c.textAlign = 'center'; c.font = `12px ${P.font}`;
        c.fillText(o.emptyText || 'Waiting for traffic…', pl + iw / 2, pt + ih / 2);
        return;
      }
      const x = (i) => pl + (iw * i) / (d.length - 1);
      const y = (v) => pt + ih - (ih * Math.min(v, max)) / max;
      // threat bars (own scale, bottom 40%)
      if (o.bars) {
        const bw = Math.max(1.5, iw / d.length - 1.5);
        for (let i = 0; i < d.length; i++) {
          const v = +d[i][o.bars.key] || 0;
          if (!v) continue;
          const bh = (ih * 0.42 * v) / bmax;
          const g = c.createLinearGradient(0, pt + ih - bh, 0, pt + ih);
          g.addColorStop(0, rgba(o.bars.color || P.crit, 0.95)); g.addColorStop(1, rgba(o.bars.color || P.crit, 0.25));
          c.fillStyle = g;
          c.fillRect(x(i) - bw / 2, pt + ih - bh, bw, bh);
        }
      }
      for (const s of series) {
        const col = s.color || P.accent;
        c.beginPath();
        for (let i = 0; i < d.length; i++) {
          const px = x(i), py = y(+d[i][s.key] || 0);
          if (i === 0) c.moveTo(px, py);
          else { const ppx = x(i - 1), ppy = y(+d[i - 1][s.key] || 0), mx = (ppx + px) / 2; c.bezierCurveTo(mx, ppy, mx, py, px, py); }
        }
        if (s.fill !== false) {
          const g = c.createLinearGradient(0, pt, 0, pt + ih);
          g.addColorStop(0, rgba(col, 0.32)); g.addColorStop(1, rgba(col, 0));
          c.save(); c.lineTo(x(d.length - 1), pt + ih); c.lineTo(x(0), pt + ih); c.closePath(); c.fillStyle = g; c.fill(); c.restore();
          c.beginPath();
          for (let i = 0; i < d.length; i++) {
            const px = x(i), py = y(+d[i][s.key] || 0);
            if (i === 0) c.moveTo(px, py);
            else { const ppx = x(i - 1), ppy = y(+d[i - 1][s.key] || 0), mx = (ppx + px) / 2; c.bezierCurveTo(mx, ppy, mx, py, px, py); }
          }
        }
        c.strokeStyle = col; c.lineWidth = 2; c.shadowColor = rgba(col, 0.6); c.shadowBlur = 8;
        c.stroke(); c.shadowBlur = 0;
        const lx = x(d.length - 1), ly = y(+d[d.length - 1][s.key] || 0);
        c.fillStyle = col; c.beginPath(); c.arc(lx, ly, 3.2, 0, Math.PI * 2); c.fill();
      }
      // x labels
      c.fillStyle = P.dim; c.font = `10.5px ${P.mono}`; c.textAlign = 'center'; c.textBaseline = 'alphabetic';
      const ticks = Math.min(5, d.length);
      for (let i = 0; i < ticks; i++) {
        const idx = Math.round(((d.length - 1) * i) / Math.max(1, ticks - 1));
        const t = d[idx] && d[idx].ts;
        if (t) c.fillText(U.time(t).slice(0, 8), Math.min(W - pr - 24, Math.max(pl + 24, x(idx))), H - 6);
      }
      // hover
      if (this.hover && this.hover.x >= pl && this.hover.x <= W - pr) {
        const idx = Math.round(((this.hover.x - pl) / iw) * (d.length - 1));
        const p = d[Math.max(0, Math.min(d.length - 1, idx))];
        const hx = x(Math.max(0, Math.min(d.length - 1, idx)));
        c.strokeStyle = 'rgba(255,255,255,0.25)'; c.setLineDash([3, 3]);
        c.beginPath(); c.moveTo(hx, pt); c.lineTo(hx, pt + ih); c.stroke(); c.setLineDash([]);
        const lines = [{ text: U.time(p.ts) }];
        for (const s of series) lines.push({ text: `${s.label}: ${fmt(+p[s.key] || 0)}`, color: s.color || P.accent });
        if (o.bars) lines.push({ text: `${o.bars.label}: ${+p[o.bars.key] || 0}`, color: o.bars.color || P.crit });
        this.tooltip(c, hx, this.hover.y, lines);
      }
    }
  }

  // ------------------------------------------------------------ donut
  class Donut extends Base {
    constructor(canvas, opts) { super(canvas, opts); this.data = []; this.anim = 1; this.first = true; }
    setData(items) {
      this.data = (items || []).filter((x) => (+x.value || 0) > 0);
      if (this.first && this.data.length) { this.first = false; this.anim = 0; this.tween(900, (t) => (this.anim = t)); } else this.schedule();
    }
    draw(c, W, H) {
      const P = this.pal, d = this.data;
      const cx = W / 2, cy = H / 2, R = Math.min(W, H) / 2 - 6, r = R * 0.68;
      const total = d.reduce((a, x) => a + (+x.value || 0), 0);
      c.lineCap = 'butt';
      c.beginPath(); c.arc(cx, cy, (R + r) / 2, 0, Math.PI * 2); c.strokeStyle = 'rgba(255,255,255,0.05)'; c.lineWidth = R - r; c.stroke();
      let hoverIdx = -1;
      if (this.hover) {
        const dx = this.hover.x - cx, dy = this.hover.y - cy, dist = Math.hypot(dx, dy);
        if (dist >= r && dist <= R + 4 && total) {
          let ang = Math.atan2(dy, dx) + Math.PI / 2; if (ang < 0) ang += Math.PI * 2;
          let acc = 0;
          for (let i = 0; i < d.length; i++) { acc += (d[i].value / total) * Math.PI * 2; if (ang <= acc) { hoverIdx = i; break; } }
        }
      }
      let a0 = -Math.PI / 2;
      const sweep = Math.PI * 2 * this.anim;
      d.forEach((x, i) => {
        const a = (x.value / total) * sweep;
        const gap = d.length > 1 ? Math.min(0.03, a / 4) : 0;
        c.beginPath();
        c.arc(cx, cy, (R + r) / 2 + (i === hoverIdx ? 3 : 0), a0 + gap, a0 + a - gap);
        c.strokeStyle = x.color; c.lineWidth = R - r + (i === hoverIdx ? 4 : 0);
        c.shadowColor = rgba(x.color.startsWith('#') ? x.color : '#22d3ee', 0.5); c.shadowBlur = i === hoverIdx ? 14 : 0;
        c.stroke(); c.shadowBlur = 0;
        a0 += a;
      });
      c.textAlign = 'center'; c.textBaseline = 'middle';
      if (hoverIdx >= 0) {
        const x = d[hoverIdx];
        c.fillStyle = '#e3eaf6'; c.font = `750 ${Math.round(R * 0.3)}px ${P.font}`;
        c.fillText(Math.round((x.value / total) * 100) + '%', cx, cy - 6);
        c.fillStyle = P.text; c.font = `600 11px ${P.font}`; c.fillText(String(x.label).slice(0, 14), cx, cy + R * 0.22);
      } else {
        c.fillStyle = '#e3eaf6'; c.font = `750 ${Math.round(R * 0.28)}px ${P.font}`;
        c.fillText(total ? U.num(total) : '—', cx, cy - 6);
        c.fillStyle = P.text; c.font = `600 11px ${P.font}`; c.fillText(this.opts.center || 'total', cx, cy + R * 0.22);
      }
    }
  }

  // ------------------------------------------------------------ stacked bars
  class Stacked extends Base {
    constructor(canvas, opts) { super(canvas, opts); this.data = { labels: [], stacks: [] }; }
    setData(d) { this.data = d || { labels: [], stacks: [] }; this.schedule(); }
    draw(c, W, H) {
      const P = this.pal, { labels, stacks } = this.data;
      const pl = 34, pr = 8, pt = 8, pb = 20, iw = W - pl - pr, ih = H - pt - pb;
      const n = labels.length;
      let max = 0;
      for (let i = 0; i < n; i++) max = Math.max(max, stacks.reduce((a, s) => a + (+s.values[i] || 0), 0));
      max = niceMax(max || 1);
      c.font = `10.5px ${P.mono}`; c.textBaseline = 'middle';
      for (let g = 0; g <= 3; g++) {
        const y = pt + ih - (ih * g) / 3;
        c.strokeStyle = P.grid; c.beginPath(); c.moveTo(pl, Math.round(y) + 0.5); c.lineTo(W - pr, Math.round(y) + 0.5); c.stroke();
        c.fillStyle = P.dim; c.textAlign = 'right'; c.fillText(U.num((max * g) / 3), pl - 6, y);
      }
      if (!n) return;
      const slot = iw / n, bw = Math.max(2, Math.min(26, slot * 0.68));
      let hi = -1;
      if (this.hover && this.hover.x >= pl) hi = Math.min(n - 1, Math.floor((this.hover.x - pl) / slot));
      for (let i = 0; i < n; i++) {
        let y0 = pt + ih;
        const bx = pl + slot * i + (slot - bw) / 2;
        stacks.forEach((s) => {
          const v = +s.values[i] || 0;
          if (!v) return;
          const bh = (ih * v) / max;
          c.fillStyle = i === hi ? s.color : rgba(s.color, 0.82);
          roundRect(c, bx, y0 - bh, bw, Math.max(1, bh - 1), Math.min(3, bw / 3)); c.fill();
          y0 -= bh;
        });
      }
      c.fillStyle = P.dim; c.textAlign = 'center'; c.textBaseline = 'alphabetic';
      const every = Math.ceil(n / Math.max(1, Math.floor(iw / 54)));
      for (let i = 0; i < n; i += every) c.fillText(String(labels[i]), pl + slot * i + slot / 2, H - 5);
      if (hi >= 0 && this.hover.y < pt + ih + 4) {
        const lines = [{ text: String(labels[hi]) }].concat(stacks.filter((s) => +s.values[hi]).map((s) => ({ text: `${s.label}: ${s.values[hi]}`, color: s.color })));
        if (lines.length === 1) lines.push({ text: 'none' });
        this.tooltip(c, pl + slot * hi + slot / 2, this.hover.y, lines);
      }
    }
  }

  // ------------------------------------------------------------ sparkline
  class Spark extends Base {
    constructor(canvas, opts) { super(canvas, Object.assign({ hover: false }, opts)); this.data = []; }
    setData(v) { this.data = v || []; this.schedule(); }
    draw(c, W, H) {
      const d = this.data, col = this.opts.color || this.pal.accent;
      if (d.length < 2) { c.strokeStyle = 'rgba(255,255,255,0.08)'; c.beginPath(); c.moveTo(0, H - 2); c.lineTo(W, H - 2); c.stroke(); return; }
      let mn = Math.min(...d), mx = Math.max(...d);
      if (mx === mn) { mx += 1; mn = Math.max(0, mn - 1); }
      const x = (i) => (W * i) / (d.length - 1), y = (v) => H - 3 - ((H - 6) * (v - mn)) / (mx - mn);
      c.beginPath();
      d.forEach((v, i) => (i ? c.lineTo(x(i), y(v)) : c.moveTo(x(i), y(v))));
      c.strokeStyle = col; c.lineWidth = 1.6; c.lineJoin = 'round'; c.stroke();
      c.lineTo(W, H); c.lineTo(0, H); c.closePath();
      const g = c.createLinearGradient(0, 0, 0, H); g.addColorStop(0, rgba(col, 0.28)); g.addColorStop(1, rgba(col, 0));
      c.fillStyle = g; c.fill();
      c.fillStyle = col; c.beginPath(); c.arc(x(d.length - 1) - 1.5, y(d[d.length - 1]), 2.4, 0, Math.PI * 2); c.fill();
    }
  }

  // ------------------------------------------------------------ radial gauge
  class Gauge extends Base {
    constructor(canvas, opts) { super(canvas, Object.assign({ hover: false }, opts)); this.value = 0; this.shown = 0; this.level = ''; this.t = 0; }
    setValue(v, level) {
      const nv = U.clamp(+v || 0, 0, 100);
      this.level = level || '';
      if (Math.abs(nv - this.value) < 0.05) { this.schedule(); return; }
      const from = this.shown;
      this.value = nv;
      this.tween(900, (t) => (this.shown = from + (nv - from) * t));
    }
    colorAt(f) {
      const P = this.pal;
      const stops = [P.low, P.med, P.high, P.crit];
      f = U.clamp(+f || 0, 0, 1);
      const seg = Math.min(2, Math.floor(f * 3));
      return mix(stops[seg], stops[seg + 1], f * 3 - seg);
    }
    draw(c, W, H) {
      const P = this.pal;
      const cx = W / 2, cy = H * 0.58, R = Math.min(W / 2, H * 0.58) - 10;
      const a0 = Math.PI * 0.8, a1 = Math.PI * 2.2, span = a1 - a0;
      c.lineCap = 'round';
      c.beginPath(); c.arc(cx, cy, R, a0, a1); c.strokeStyle = 'rgba(255,255,255,0.06)'; c.lineWidth = 12; c.stroke();
      // ticks
      for (let i = 0; i <= 20; i++) {
        const a = a0 + (span * i) / 20, r1 = R - 14, r2 = R - (i % 5 === 0 ? 22 : 18);
        c.strokeStyle = i % 5 === 0 ? 'rgba(255,255,255,0.22)' : 'rgba(255,255,255,0.08)'; c.lineWidth = 1.2;
        c.beginPath(); c.moveTo(cx + Math.cos(a) * r1, cy + Math.sin(a) * r1); c.lineTo(cx + Math.cos(a) * r2, cy + Math.sin(a) * r2); c.stroke();
      }
      const f = this.shown / 100;
      const steps = Math.max(1, Math.round(60 * f));
      for (let i = 0; i < steps; i++) {
        const s = a0 + (span * f * i) / steps, e = a0 + (span * f * (i + 1)) / steps + 0.004;
        c.beginPath(); c.arc(cx, cy, R, s, e); c.strokeStyle = this.colorAt((f * i) / steps); c.lineWidth = 12; c.lineCap = i === 0 ? 'round' : 'butt'; c.stroke();
      }
      const col = this.colorAt(f);
      const ea = a0 + span * f;
      c.shadowColor = col; c.shadowBlur = 18;
      c.fillStyle = '#fff'; c.beginPath(); c.arc(cx + Math.cos(ea) * R, cy + Math.sin(ea) * R, 6.5, 0, Math.PI * 2); c.fill();
      c.shadowBlur = 0;
      c.fillStyle = col; c.beginPath(); c.arc(cx + Math.cos(ea) * R, cy + Math.sin(ea) * R, 3.5, 0, Math.PI * 2); c.fill();
      c.textAlign = 'center'; c.textBaseline = 'middle';
      c.fillStyle = '#f1f5ff'; c.font = `800 ${Math.round(R * 0.5)}px ${P.font}`;
      c.fillText(String(Math.round(this.shown)), cx, cy - 4);
      c.fillStyle = col; c.font = `750 ${Math.max(10, Math.round(R * 0.15))}px ${P.font}`;
      c.fillText(String(this.level || '').toUpperCase(), cx, cy + R * 0.38);
      c.fillStyle = P.dim; c.font = `10px ${P.mono}`;
      c.fillText('0', cx + Math.cos(a0) * (R + 2), cy + Math.sin(a0) * (R + 2) + 14);
      c.fillText('100', cx + Math.cos(a1) * (R + 2), cy + Math.sin(a1) * (R + 2) + 14);
    }
  }

  HG.charts = { Area, Donut, Stacked, Spark, Gauge, rgba, css, roundRect };
})();
