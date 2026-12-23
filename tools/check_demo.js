#!/usr/bin/env node
/*
 * Smoke-check a single-file demo built by tools/build_demo.py.
 *   NODE_PATH=/tmp/fe-test/node_modules node tools/check_demo.js /tmp/homeguard-demo.html
 * Loads it from file:// with every network fetch blocked, waits for the replay,
 * visits every view and checks nothing failed.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM, ResourceLoader, VirtualConsole } = require('jsdom');

const file = path.resolve(process.argv[2] || '/tmp/homeguard-demo.html');
const errors = [], blocked = [];
let fails = 0;
const ok = (c, m) => { console.log((c ? '  ✓ ' : '  ✗ ') + m); if (!c) fails++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class NoNet extends ResourceLoader { fetch(url) { blocked.push(url); return Promise.reject(new Error('network disabled')); } }

(async () => {
  const vc = new VirtualConsole();
  vc.on('jsdomError', (e) => { if (!/Not implemented/.test(e.message)) errors.push(e.message); });
  vc.on('error', (...a) => errors.push(a.join(' ')));
  const dom = new JSDOM(fs.readFileSync(file, 'utf8'), {
    url: 'file://' + file, runScripts: 'dangerously', resources: new NoNet(), pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(w) {
      const grad = { addColorStop() {} };
      w.HTMLCanvasElement.prototype.getContext = function () {
        return this.__c || (this.__c = new Proxy({ canvas: this }, { get: (t, p) => (p in t ? t[p] : p === 'measureText' ? (s) => ({ width: String(s).length * 6 }) : /Gradient$/.test(p) ? () => grad : () => undefined), set: (t, p, v) => ((t[p] = v), true) }));
      };
      w.Element.prototype.getBoundingClientRect = () => ({ x: 0, y: 0, left: 0, top: 0, right: 900, bottom: 420, width: 900, height: 420 });
      w.Path2D = function () {}; w.ResizeObserver = class { observe() {} disconnect() {} };
      w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
      w.HTMLElement.prototype.scrollIntoView = function () {};
      w.fetch = () => { blocked.push('fetch'); return Promise.reject(new Error('network disabled')); };
    },
  });
  const w = dom.window, d = w.document;
  console.log('Standalone demo check — ' + file);
  for (let i = 0; i < 60 && !(w.HG && w.HG.store && w.HG.store.state.loaded); i++) await sleep(100);
  ok(w.HG && w.HG.store.state.loaded, 'replay boots from file:// with the network disabled');
  ok(!d.getElementById('replay-pill').classList.contains('hidden'), 'REPLAY badge shown');
  for (let i = 0; i < 60 && w.HG.store.state.alerts.length < 3; i++) await sleep(250);
  ok(w.HG.store.state.alerts.length >= 3, `alerts stream in (${w.HG.store.state.alerts.length})`);
  for (const v of ['overview', 'traffic', 'ips', 'logs', 'alerts', 'incidents', 'router', 'sim', 'settings']) {
    w.location.hash = '#/' + v; await sleep(300);
    const el = d.querySelector('#view .view');
    ok(el && el.dataset.view === v && el.children.length && !/failed to load/.test(el.textContent), '#/' + v + ' renders');
  }
  ok(blocked.length === 0, 'no network requests' + (blocked.length ? ': ' + blocked.slice(0, 3).join(', ') : ''));
  ok(errors.length === 0, 'no script errors' + (errors.length ? ': ' + errors.slice(0, 3).join(' | ') : ''));
  w.close();
  console.log(fails ? `${fails} failed` : 'all passed');
  process.exit(fails ? 1 : 0);
})();
