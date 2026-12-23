/* Attack Simulation — scenario launcher and live "mission control". */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;
  const SPEEDS = [0.5, 1, 2, 5, 10];
  const SEV_COL = { CRITICAL: '#f43f7a', HIGH: '#fb7140', MEDIUM: '#fbbf24', LOW: '#34d399' };
  const SPEED_KEY = 'hg.sim.speed';

  function metaOf(id) { return S.scenarios.find((s) => s.id === id) || null; }
  function runProgress(run) {
    if (!run) return 0;
    if (run.done) return run.result && run.result.kind === 'done' ? 1 : run.progress || 0;
    const meta = metaOf(run.scenario_id);
    if (!meta || !(meta.stages || []).length || run.stage_index < 0) return run.progress || 0;
    const durs = meta.stages.map((s) => +s.duration_s || +s.duration || 0);
    const total = durs.reduce((a, b) => a + b, 0) || 1;
    const before = durs.slice(0, run.stage_index).reduce((a, b) => a + b, 0);
    const inStage = Math.min(durs[run.stage_index] || 0, ((Date.now() - run.stageClient) / 1000) * (run.speed || 1));
    return U.clamp(Math.max(run.progress || 0, (before + inStage) / total), 0, 0.995);
  }
  function remaining(run) {
    const meta = run && metaOf(run.scenario_id);
    if (!meta || run.done) return null;
    return ((1 - runProgress(run)) * (+meta.duration_s || 0)) / (run.speed || 1);
  }

  HG.views.sim = {
    title: 'Attack Simulation', sub: 'Launch a synthetic attack and watch HomeGuard detect it in real time', icon: 'sim', key: 's',
    mount(root, ctx) {
      let speed = +(U.store.get(SPEED_KEY) || 2);
      if (!SPEEDS.includes(speed)) speed = 2;
      const mission = h('div', { class: 'card', id: 'mission', style: { marginBottom: '16px' } });
      const controls = h('div', { class: 'card', style: { marginBottom: '16px' } });
      const grid = h('div', { class: 'scen-grid' });
      const replayNote = HG.api.isReplay ? h('div', { class: 'banner', style: { borderColor: 'rgba(167,139,250,.4)' } }, icon('info'),
        h('div', null, h('b', null, 'Offline replay. '), `This demo plays a recorded HomeGuard session${HG.api.replayMeta && HG.api.replayMeta.scenarios ? ' (' + HG.api.replayMeta.scenarios + ')' : ''} in a loop. Pressing Run restarts the recording; connect to a live HomeGuard server to launch any scenario.`)) : null;
      const mapWrap = h('div');
      U.append(root, replayNote, mission, controls, h('div', { class: 'section-title' }, 'Scenarios'), grid);
      // persistent pieces of mission control
      const narr = h('div', { class: 'narr', role: 'log', 'aria-live': 'polite', 'aria-label': 'Live narration' });
      const progI = h('i');
      const prog = h('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100' }, progI);
      const progTxt = h('span', { class: 'hint mono' });
      const elapsed = h('span', { class: 'mono hint' });
      let mapObj = null;

      async function run(id) {
        try {
          await HG.api.post(`/api/sim/scenarios/${encodeURIComponent(id)}/run`, { speed });
          const m = metaOf(id);
          HG.ui.toast({ kind: 'info', icon: 'sim', title: 'Launching attack', text: `${m ? m.name : id} at ${speed}×`, timeout: 3000 });
          mission.scrollIntoView({ behavior: U.reducedMotion() ? 'auto' : 'smooth', block: 'start' });
        } catch (e) {
          HG.ui.toast({ kind: 'err', title: e.status === 409 ? 'A scenario is already running' : 'Could not start scenario', text: e.status === 409 ? 'Stop it first or wait for it to finish.' : e.message });
        }
      }
      async function stop() {
        try { await HG.api.post('/api/sim/stop', {}); HG.ui.toast({ kind: 'info', icon: 'stop', title: 'Stopping scenario', timeout: 2500 }); }
        catch (e) { HG.ui.toast({ kind: 'err', title: 'Stop failed', text: e.message }); }
      }
      async function baseline(enabled, rate) {
        try { await HG.api.post('/api/sim/baseline', { enabled, rate }); if (S.sim && S.sim.baseline) { S.sim.baseline.enabled = enabled; S.sim.baseline.rate = rate; } renderControls(); }
        catch (e) { HG.ui.toast({ kind: 'err', title: 'Baseline change failed', text: e.message }); }
      }
      async function reset() {
        const r = await HG.ui.confirm({ title: 'Reset the demo?', danger: true, confirmText: 'Reset everything',
          body: 'This wipes all alerts, incidents, events and the IP table so you can start a clean demonstration. Rules and configuration are kept.' });
        if (!r) return;
        try {
          await HG.api.post('/api/system/reset', {});
          if (!HG.api.isReplay) { store.resetData(); HG.api.retryNow(); }
          HG.ui.toast({ kind: 'ok', title: 'Demo reset', text: 'Clean slate — launch a scenario.' });
        } catch (e) { HG.ui.toast({ kind: 'err', title: 'Reset failed', text: e.message }); }
      }

      // Reset wipes the database, so it is a demo-only control: the server answers 409 in live mode (R-10).
      const isLive = () => String((S.stats && S.stats.mode) || '').toLowerCase() === 'live';
      let shownLive = isLive();
      function renderControls() {
        shownLive = isLive();
        const bl = (S.sim && S.sim.baseline) || {};
        const running = !!(S.sim && S.sim.scenario && S.sim.scenario.running);
        const rate = h('input', { type: 'range', min: '1', max: '100', step: '1', value: String(Math.round(+bl.rate || 8)), 'aria-label': 'Baseline packets per second', style: { width: '160px' } });
        const rateVal = h('span', { class: 'mono', style: { minWidth: '64px' } }, `${Math.round(+bl.rate || 8)} pkt/s`);
        rate.addEventListener('input', () => { rateVal.textContent = rate.value + ' pkt/s'; });
        rate.addEventListener('change', () => baseline(true, +rate.value));
        U.replace(controls, h('div', { class: 'row wrap', style: { gap: '18px' } },
          h('div', null, h('div', { class: 'hint', style: { marginBottom: '6px' } }, 'Attack speed'),
            h('div', { class: 'seg', role: 'radiogroup', 'aria-label': 'Attack speed' }, SPEEDS.map((s) => h('button', { class: speed === s ? 'on' : '', role: 'radio', 'aria-checked': String(speed === s),
              onclick: () => { speed = s; U.store.set(SPEED_KEY, String(s)); renderControls(); renderCards(); } }, s + '×')))),
          h('div', null, h('div', { class: 'hint', style: { marginBottom: '6px' } }, 'Benign baseline traffic'),
            h('div', { class: 'row' }, h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: !!bl.enabled, onchange: (e) => baseline(e.target.checked, +rate.value) }), bl.enabled ? 'On' : 'Off'), rate, rateVal)),
          h('div', { class: 'hint' }, bl.packets_sent !== undefined ? `${U.num(bl.packets_sent)} baseline packets · ${U.num(bl.events_sent || 0)} router events` : ''),
          h('span', { class: 'spacer' }),
          running ? h('button', { class: 'btn danger', onclick: stop }, icon('stop', 'sm'), 'Stop scenario') : null,
          shownLive ? null : h('button', { class: 'btn', onclick: reset, title: 'Wipe alerts, incidents, events and the IP table' }, icon('refresh', 'sm'), 'Reset demo')));
      }

      function renderCards() {
        const list = S.scenarios;
        if (!list.length) { U.replace(grid, U.empty('sim', 'No scenarios available', 'The simulator lists its scenarios at /api/sim/scenarios.')); return; }
        const cur = S.sim && S.sim.scenario && S.sim.scenario.running ? S.sim.scenario.id : null;
        U.replace(grid, list.map((s) => {
          const sev = String(s.severity || 'MEDIUM').toUpperCase();
          const runningThis = cur === s.id;
          return h('div', { class: 'scen' + (runningThis ? ' running' : ''), style: { '--sc': SEV_COL[sev] || '#22d3ee' } },
            h('div', { class: 'row' }, h('span', { class: 'chip sev-' + sev.toLowerCase() }, sev), h('span', { class: 'hint' }, `${U.dur((+s.duration_s || 0) / speed)} at ${speed}×`), h('span', { class: 'spacer' }),
              runningThis ? h('span', { class: 'row', style: { gap: '6px', color: '#ff9fbc', fontWeight: 700, fontSize: '12px' } }, h('span', { class: 'live-dot' }), 'RUNNING') : null),
            h('h4', null, s.name || s.id), h('p', null, s.description || ''),
            h('ol', { class: 'stages' }, (s.stages || []).slice(0, 6).map((st) => h('li', null, st.title))),
            h('div', { class: 'tags' }, (s.mitre || []).map((m) => h('span', { class: 'tag', title: 'MITRE ATT&CK technique' }, m)), (s.expected_detections || []).map((d) => h('span', { class: 'tag det', title: 'Expected detection' }, d))),
            h('div', { class: 'row', style: { marginTop: 'auto' } }, h('button', { class: 'btn primary sm', disabled: !!cur && !HG.api.isReplay, onclick: () => run(s.id) }, icon('play', 'sm'), runningThis ? 'Running…' : 'Run attack'),
              h('span', { class: 'mono dim', style: { fontSize: '11px' } }, s.id)));
        }));
      }

      function checklist(run) {
        const missing = new Set((run.result && run.result.missing) || []);
        return h('ul', { class: 'checklist' }, run.expected.map((t) => {
          const hit = run.detected.get(t);
          const miss = run.done && !hit && (missing.has(t) || run.result);
          return h('li', { class: hit ? 'hit' : miss ? 'miss' : '' }, h('span', { class: 'ck' }, hit ? icon('check', 'sm') : miss ? icon('x', 'sm') : null), t,
            h('span', { class: 'when' }, hit && hit.ts ? `+${Math.max(0, (hit.ts - run.started_at)).toFixed(1)}s` : miss ? 'missed' : run.done ? '' : 'watching…'));
        }));
      }
      function resultBanner(run) {
        if (!run.done) return null;
        const r = run.result || {};
        const exp = run.expected.length, got = run.expected.filter((t) => run.detected.has(t)).length;
        const firstIncident = (r.incident_ids || [])[0] || Array.from(run.incidentIds)[0];
        if (r.kind === 'stopped') return h('div', { class: 'result', style: { border: '1px solid var(--line-2)', background: 'rgba(255,255,255,.03)' } }, h('div', { class: 'ri', style: { background: 'rgba(255,255,255,.08)' } }, icon('stop')),
          h('div', { class: 'grow' }, h('div', { class: 'big' }, 'Scenario stopped'), h('div', { class: 'hint' }, `${got}/${exp} expected detections fired before it was stopped.`)));
        const ok = got === exp && !(r.missing || []).length;
        const ttd = Array.from(run.detected.values()).map((d) => d.ts).filter(Boolean).sort((a, b) => a - b)[0];
        return h('div', { class: 'result ' + (ok ? 'ok' : 'bad') }, h('div', { class: 'ri' }, icon(ok ? 'shield' : 'alert', 'lg')),
          h('div', { class: 'grow' }, h('div', { class: 'big' }, ok ? 'Attack detected' : 'Attack partly missed'),
            h('div', null, `${got}/${exp} expected detections · ${(r.alert_ids || []).length || run.alertIds.size} alerts · ${(r.incident_ids || []).length || run.incidentIds.size} incident(s)` + (ttd ? ` · first detection after ${Math.max(0, ttd - run.started_at).toFixed(1)}s` : '')),
            !ok && (r.missing || []).length ? h('div', { class: 'hint' }, 'Missing: ' + r.missing.join(', ')) : null),
          firstIncident ? h('a', { class: 'btn sm', href: '#/incidents/' + firstIncident }, icon('incident', 'sm'), 'Investigate') : null,
          h('a', { class: 'btn sm ghost', href: '#/alerts' }, 'Alerts'));
      }
      function renderMission() {
        const run = S.run;
        if (!run) {
          if (mapObj) { mapObj.destroy(); mapObj = null; }
          U.replace(mission, h('div', { class: 'row wrap', style: { gap: '20px' } },
            h('div', { class: 'brand-mark', style: { width: '64px', height: '64px', borderRadius: '18px' } }, icon('sim', 'lg')),
            h('div', { class: 'grow' }, h('h2', { style: { margin: '0 0 6px' } }, 'Mission control'),
              h('p', { style: { margin: 0, color: 'var(--text-2)', maxWidth: '760px' } }, 'Pick an attack below and press ', h('b', null, 'Run attack'), '. The simulator injects synthetic packets and router logs into the real detection engine — nothing is sent on your network. ',
                'Watch the stages unfold, the network map light up, and the detection checklist tick green as HomeGuard raises alerts.')),
            S.scenarios.find((s) => s.id === 'apt_kill_chain') ? h('button', { class: 'btn primary', onclick: () => run('apt_kill_chain') }, icon('zap', 'sm'), 'Run the full kill chain') : null));
          return;
        }
        const meta = metaOf(run.scenario_id) || {};
        const stages = (meta.stages || []);
        const stageList = h('ol', { class: 'stage-list' }, stages.map((st, i) => h('li', { class: run.done && run.result && run.result.kind === 'done' ? 'done' : i < run.stage_index ? 'done' : i === run.stage_index && !run.done ? 'cur' : '' },
          h('span', { class: 'n' }, i < run.stage_index || (run.done && run.result && run.result.kind === 'done') ? '✓' : String(i + 1)),
          h('div', null, h('div', { class: 'st' }, st.title), h('div', { class: 'sd' }, st.detail || '')))));
        if (!mapObj) { U.clear(mapWrap); mapObj = ctx.track(new HG.NetMap(mapWrap, { mini: true, onSelect: (ip) => HG.ui.openIp(ip) })); }
        const counters = h('div', { class: 'counters' },
          h('div', null, h('b', null, String(run.alertIds.size || (run.result && run.result.alert_ids || []).length)), h('span', null, 'alerts raised')),
          h('div', null, h('b', null, String(run.incidentIds.size)), h('span', null, 'incidents')),
          h('div', null, h('b', null, `${run.expected.filter((t) => run.detected.has(t)).length}/${run.expected.length}`), h('span', null, 'detections')));
        U.replace(mission,
          h('div', { class: 'mission-h' }, run.done ? icon('check') : h('span', { class: 'live-dot' }),
            h('div', { class: 'grow' }, h('div', { style: { fontSize: '17px', fontWeight: 750 } }, meta.name || run.name || run.scenario_id),
              h('div', { class: 'hint' }, run.done ? (run.restored ? 'Last run' : 'Run finished') : `Stage ${Math.max(1, run.stage_index + 1)}/${run.stages_total || stages.length}: ${run.title || 'starting…'}`)),
            h('span', { class: 'chip' }, (run.speed || 1) + '×'), elapsed,
            !run.done ? h('button', { class: 'btn sm danger', onclick: stop }, icon('stop', 'sm'), 'Stop') : h('button', { class: 'btn sm', onclick: () => run_(run.scenario_id) }, icon('refresh', 'sm'), 'Run again')),
          h('div', { class: 'row', style: { marginBottom: '6px' } }, h('div', { class: 'grow' }, prog), progTxt),
          h('div', { class: 'mission' },
            h('div', null, stageList, h('div', { class: 'section-title' }, 'Live narration'), narr, counters),
            h('div', null, mapWrap, h('div', { class: 'section-title' }, 'Detection checklist'), checklist(run), resultBanner(run))));
        renderNarr(); tick();
      }
      const run_ = (id) => run(id);
      let narrN = -1;
      function renderNarr() {
        const run = S.run;
        if (!run) return;
        if (run.log.length === narrN && narr.childElementCount) return;
        narrN = run.log.length;
        U.replace(narr, run.log.length ? run.log.slice(-150).map((l) => h('div', { class: 'ln k-' + l.kind }, h('span', { class: 'tm' }, U.time(l.ts)), h('span', null, l.text))) : h('div', { class: 'dim' }, 'Waiting for the simulator…'));
        narr.scrollTop = narr.scrollHeight;
      }
      function tick() {
        const run = S.run;
        if (!run) return;
        const p = runProgress(run);
        progI.style.width = (p * 100).toFixed(1) + '%';
        prog.setAttribute('aria-valuenow', String(Math.round(p * 100)));
        prog.classList.toggle('run', !run.done);
        const rem = remaining(run);
        progTxt.textContent = `${Math.round(p * 100)}%` + (rem !== null ? ` · ~${U.dur(rem)} left` : '');
        const secs = ((run.done && run.result ? (run.endedClient || (run.endedClient = Date.now())) : Date.now()) - run.startedClient) / 1000;
        elapsed.textContent = run.restored ? '' : U.dur(secs);
      }
      renderControls(); renderCards(); renderMission();
      if (!S.scenarios.length) HG.api.get('/api/sim/scenarios').then((r) => { S.scenarios = HG.api.listOf(r, 'scenarios'); store.changed('scenarios'); }).catch(() => {});
      ctx.on(['scenarios'], () => { renderCards(); renderMission(); });
      ctx.on(['run', 'reset'], U.throttle(renderMission, 250));
      ctx.on(['sim'], U.throttle(() => { renderControls(); renderCards(); }, 500));
      ctx.on(['stats'], () => { if (isLive() !== shownLive) renderControls(); });
      ctx.interval(tick, 250);
      ctx.dispose(() => { if (mapObj) mapObj.destroy(); });
    },
  };
})();
