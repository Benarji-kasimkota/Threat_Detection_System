/* Incidents — correlated attacks with MITRE kill chain, timeline and response actions. */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;
  const STATUSES = ['open', 'investigating', 'contained', 'resolved'];

  function killChain(tactics) {
    const on = new Set(tactics || []);
    let n = 0;
    return h('div', { class: 'killchain', role: 'list', 'aria-label': 'MITRE ATT&CK kill chain' }, HG.TACTICS.map((t, i) => {
      const lit = on.has(t);
      if (lit) n++;
      return h('div', { class: 'kc' + (lit ? ' on' : ''), role: 'listitem', title: t + (lit ? ' — observed' : ''), style: lit ? { animationDelay: n * 90 + 'ms' } : null },
        h('span', { class: 'kn' }, String(i + 1).padStart(2, '0')), h('span', null, t), lit ? h('span', { class: 'sr-only' }, ' (observed)') : null);
    }));
  }
  HG.killChain = killChain;

  HG.views.incidents = {
    title: 'Incidents', sub: 'Alerts correlated into attacks, mapped to the MITRE ATT&CK kill chain', icon: 'incident', key: 'n',
    mount(root, ctx) {
      let selId = ctx.params[0] ? +ctx.params[0] : null, filt = 'active', detail = null, busy = false;
      const seg = h('div', { class: 'seg', style: { marginBottom: '12px' } });
      const listEl = h('div');
      const detailEl = h('div', { class: 'card' });
      U.append(root, h('div', { class: 'inc-layout' },
        h('div', { class: 'card', style: { position: 'sticky', top: '0' } }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('incident'), 'Incidents')), seg,
          h('div', { style: { maxHeight: 'calc(100vh - 250px)', overflow: 'auto' } }, listEl)),
        detailEl));

      const filtered = () => S.incidents.filter((i) => filt === 'all' ? true : filt === 'resolved' ? i.status === 'resolved' : i.status !== 'resolved' && !i.merged_into);
      function renderSeg() {
        const active = S.incidents.filter((i) => i.status !== 'resolved' && !i.merged_into).length;
        U.replace(seg, [['active', 'Active', active], ['resolved', 'Resolved', S.incidents.filter((i) => i.status === 'resolved').length], ['all', 'All', S.incidents.length]].map(([id, l, n]) =>
          h('button', { class: (filt === id ? 'on' : '') + (id === 'active' && n ? ' alarm' : ''), onclick: () => { filt = id; renderSeg(); renderList(); } }, l, h('span', { class: 'n' }, String(n)))));
      }
      function renderList() {
        const list = filtered();
        if (!list.length) { U.replace(listEl, S.loaded ? U.empty('check', filt === 'active' ? 'No active incidents' : 'No incidents', 'Related alerts are grouped here automatically.') : U.skeleton(5)); return; }
        U.replace(listEl, list.map((i) => { const c = HG.incidentCard(i, () => select(i.id)); if (i.id === selId) c.classList.add('sel'); return c; }));
      }
      function select(id) {
        selId = id; detail = null;
        U.setHashQuiet('#/incidents/' + id);
        renderList(); renderDetail(); loadDetail();
      }
      async function loadDetail() {
        if (!selId) return;
        const id = selId;
        try { const d = await HG.api.get('/api/incidents/' + id); if (id === selId && d && d.id !== undefined) { detail = d; if (!S.incMap.has(d.id)) store.upsertIncident(d); renderDetail(); } } catch (_) { /* use store copy */ }
      }
      async function setStatus(st) {
        if (busy) return; busy = true;
        try { const r = await HG.api.post('/api/incidents/' + selId, { status: st }); const inc = r && (r.incident || (r.id !== undefined ? r : null)); if (inc) { store.upsertIncident(inc); detail = Object.assign({}, detail || {}, inc); } HG.ui.toast({ kind: 'ok', title: `Incident #${selId} → ${st}` }); }
        catch (e) { HG.ui.toast({ kind: 'err', title: 'Could not update incident', text: e.message }); }
        busy = false; renderSeg(); renderList(); renderDetail();
      }
      async function addNote(text) {
        if (!text) return;
        try { const r = await HG.api.post('/api/incidents/' + selId, { note: text }); const inc = r && (r.incident || (r.id !== undefined ? r : null)); if (inc) { store.upsertIncident(inc); detail = Object.assign({}, detail || {}, inc); } HG.ui.toast({ kind: 'ok', title: 'Note added' }); }
        catch (e) { HG.ui.toast({ kind: 'err', title: 'Could not add note', text: e.message }); }
        renderDetail();
      }
      async function blockPrimary(ip) {
        const r = await HG.ui.confirm({ title: `Block ${ip}?`, danger: true, confirmText: 'Block IP', body: `All traffic to and from ${ip} will be flagged as blocked and logged on incident #${selId}. Add a firewall rule on your router to actually drop it.`, input: { label: 'Reason', value: `Containment for incident #${selId}` } });
        if (!r) return;
        try {
          const res = await HG.api.post(`/api/ips/${encodeURIComponent(ip)}/block`, { reason: r.value });
          const a = res && (res.asset || (res.ip ? res : null));
          if (a && a.ip) { const i = S.ips.findIndex((x) => x.ip === a.ip); if (i >= 0) S.ips[i] = Object.assign({}, S.ips[i], a); store.setIps(S.ips.slice()); store.changed('ips'); }
          HG.ui.toast({ kind: 'ok', icon: 'lock', title: 'Contained', text: `${ip} is now blocked` });
          if (detail && detail.status === 'open') setStatus('contained'); else loadDetail();
        } catch (e) { HG.ui.toast({ kind: 'err', title: 'Block failed', text: e.message }); }
      }
      function renderDetail() {
        const base = S.incMap.get(selId);
        const inc = Object.assign({}, detail || {}, base || {}, detail && detail.alerts ? { alerts: detail.alerts } : {});
        if (!selId || (!base && !detail)) {
          U.replace(detailEl, S.loaded ? U.empty('incident', selId ? `Incident #${selId} not found` : 'Select an incident', 'Incidents group related alerts into one attack story.') : U.skeleton(10));
          return;
        }
        const ipSt = (ip) => S.ipMap.get(ip);
        const primaryBlocked = inc.primary_ip && ipSt(inc.primary_ip) && ipSt(inc.primary_ip).status === 'blocked';
        const alerts = (inc.alerts && inc.alerts.length ? inc.alerts : (inc.alert_ids || []).map((id) => S.alertMap.get(id)).filter(Boolean)).slice().sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
        const tl = (inc.timeline || []).slice().sort((a, b) => (a.ts || 0) - (b.ts || 0));
        const note = h('textarea', { class: 'input', rows: 2, placeholder: 'Add an investigation note (what you checked, what you changed)…', 'aria-label': 'Incident note' });
        const isCrit = U.sevNorm(inc.severity) === 'critical';
        U.replace(detailEl,
          inc.merged_into ? h('div', { class: 'banner' }, icon('layers'), h('div', { class: 'grow' }, `This incident was merged into `, h('a', { href: '#/incidents/' + inc.merged_into }, '#' + inc.merged_into), ' — the same attack.')) : null,
          h('div', { class: 'row wrap', style: { alignItems: 'flex-start' } },
            h('div', { class: 'grow' }, h('div', { class: 'row wrap', style: { gap: '8px', marginBottom: '6px' } }, h('span', { class: 'chip inc-' + inc.status }, inc.status), U.sevChip(inc.severity), h('span', { class: 'hint' }, `#${inc.id} · opened ${U.dateTime(inc.created_at)} · updated ${U.ago(inc.updated_at)}`)),
              h('h2', { style: { margin: '4px 0 6px', fontSize: '20px', letterSpacing: '-.01em' } }, inc.title || 'Incident'),
              inc.summary ? h('p', { style: { margin: '0 0 8px', color: 'var(--text-2)' } }, inc.summary) : null)),
          h('div', { class: 'section-title' }, `Kill chain — ${(inc.tactics || []).length} of 14 ATT&CK tactics observed`),
          killChain(inc.tactics),
          h('div', { class: 'grid g-12' },
            h('div', { class: 'span-7' },
              h('div', { class: 'section-title', style: { marginTop: 0 } }, 'Response'),
              h('div', { class: 'row wrap', style: { marginBottom: '10px' } },
                h('div', { class: 'seg', 'aria-label': 'Incident status' }, STATUSES.map((s) => h('button', { class: inc.status === s ? 'on' : '', disabled: busy, onclick: () => inc.status !== s && setStatus(s) }, U.titleCase(s)))),
                inc.primary_ip ? (primaryBlocked ? h('span', { class: 'chip st-blocked' }, icon('lock', 'sm'), inc.primary_ip + ' blocked')
                  : h('button', { class: 'btn sm danger', onclick: () => blockPrimary(inc.primary_ip) }, icon('lock', 'sm'), 'Block ' + inc.primary_ip)) : null),
              h('div', { class: 'row', style: { alignItems: 'flex-end', gap: '8px' } }, note, h('button', { class: 'btn sm', onclick: () => { addNote(note.value.trim()); note.value = ''; } }, icon('note', 'sm'), 'Add note')),
              h('div', { class: 'section-title' }, `Timeline (${tl.length})`),
              tl.length ? h('ul', { class: 'timeline' }, tl.map((e) => h('li', { class: 'k-' + (e.kind || 'alert') + (U.sevNorm(e.severity) === 'critical' ? ' crit' : '') },
                h('span', { class: 'tdot' }), h('div', { class: 'grow' }, h('div', { class: 'tt' }, e.alert_id ? h('a', { href: '#/alerts/' + e.alert_id, style: { color: 'inherit' } }, e.text || '') : e.text || '',
                  e.tactic ? h('span', { class: 'tag', style: { marginLeft: '8px' } }, e.tactic) : null), h('div', { class: 'tm' }, `${U.time(e.ts)} · ${e.kind || ''}`))))) : U.empty('clock', 'No timeline entries')),
            h('div', { class: 'span-5' },
              h('div', { class: 'section-title', style: { marginTop: 0 } }, `Involved IPs (${(inc.ips || []).length})`),
              h('div', { class: 'list' }, (inc.ips || []).map((ip) => {
                const a = ipSt(ip);
                return h('div', { class: 'li', onclick: () => HG.ui.openIp(ip) }, h('span', { class: 'cat-icon' }, icon(U.deviceIcon(a ? a.device_type || (a.zone === 'wan' ? 'external' : '') : U.isPrivate(ip) ? 'computer' : 'external'), 'sm')),
                  h('div', { class: 'grow' }, h('div', { class: 'li-t mono' }, ip, ip === inc.primary_ip ? h('span', { class: 'chip flag', style: { marginLeft: '8px' } }, 'primary') : null),
                    h('div', { class: 'li-s' }, a ? `${a.hostname || a.vendor || (a.zone === 'wan' ? 'internet host' : 'device')} · risk ${Math.round(+a.risk || 0)}` : U.isPrivate(ip) ? 'local device' : 'internet host')),
                  a ? HG.ui.statusChip(a.status) : null);
              })),
              h('div', { class: 'section-title' }, `Alerts (${alerts.length || inc.alert_count || 0})`),
              alerts.length ? h('div', { class: 'list' }, alerts.map((a) => HG.alertItem(a))) : U.empty('alert', 'Alert details not loaded'),
              (inc.notes || []).length ? [h('div', { class: 'section-title' }, 'Notes'), h('div', { class: 'list' }, inc.notes.map((n) => h('div', { class: 'li', style: { cursor: 'default' } }, icon('note', 'sm'), h('div', { class: 'grow' }, h('div', null, n.text || ''), h('div', { class: 'li-s' }, U.dateTime(n.ts))))))] : null)));
        detailEl.classList.toggle('alarm', isCrit && inc.status !== 'resolved');
      }
      function autoSelect() {
        if (!selId) { const f = filtered()[0] || S.incidents[0]; if (f) { selId = f.id; U.setHashQuiet('#/incidents/' + f.id); loadDetail(); } }
      }
      renderSeg(); autoSelect(); renderList(); renderDetail(); loadDetail();
      ctx.on(['incidents', 'loaded'], U.throttle(() => { renderSeg(); autoSelect(); renderList(); renderDetail(); }, 500));
      ctx.on(['alerts', 'ips'], U.throttle(renderDetail, 1500));
      this._select = (id) => { if (id && id !== selId) select(id); };
    },
    update(params) { if (this._select && params[0]) this._select(+params[0]); },
    unmount() { this._select = null; },
  };
})();
