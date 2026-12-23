/* Settings & Rules — system status, notification preferences, detection rules, ATT&CK coverage, about. */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;

  HG.views.settings = {
    title: 'Settings & Rules', sub: 'System status, notifications, detection rules and coverage', icon: 'settings', key: 'e',
    mount(root, ctx) {
      const status = h('div', { class: 'stat-grid' });
      const notif = h('div');
      const rulesBody = h('tbody');
      const rulesMeta = h('span', { class: 'hint' });
      const coverage = h('div', { class: 'coverage' });
      const covMeta = h('span', { class: 'hint' });
      let rules = [], ruleQ = '';
      U.append(root, h('div', { class: 'grid g-12' },
        h('div', { class: 'card span-8' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('server'), 'System status')), status),
        h('div', { class: 'card span-4' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('file'), 'Security report')),
          h('p', { class: 'muted', style: { marginTop: 0 } }, 'A printable summary of the current risk, incidents, alerts, unexpected devices and recommendations, generated from live data.'),
          h('div', { class: 'row wrap' }, h('button', { class: 'btn primary', onclick: () => { const u = HG.api.reportUrl(); const w = window.open(u, '_blank', 'noopener'); if (!w) location.href = u; } }, icon('external', 'sm'), 'Open HTML report'),
            HG.api.isReplay ? null : h('a', { class: 'btn', href: '/api/report?format=json', target: '_blank', rel: 'noopener' }, 'JSON')),
          h('div', { class: 'section-title' }, 'Export'),
          h('div', { class: 'row wrap' }, h('button', { class: 'btn sm', onclick: () => HG.api.download('/api/events/export', { format: 'csv' }, 'homeguard-events.csv') }, icon('download', 'sm'), 'All events (CSV)'),
            h('button', { class: 'btn sm', onclick: () => HG.api.download('/api/events/export', { format: 'json' }, 'homeguard-events.json') }, icon('download', 'sm'), 'All events (JSON)'))),
        h('div', { class: 'card span-6' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('bell'), 'Notifications'), h('span', { class: 'sub' }, 'saved in this browser')), notif),
        h('div', { class: 'card span-6' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('shield'), 'About HomeGuard')),
          h('div', { class: 'about' }, h('div', { class: 'brand-mark' }, icon('shield', 'lg')), h('div', null, h('div', { style: { fontSize: '18px', fontWeight: 800 } }, 'HomeGuard SOC', h('span', { class: 'hint', id: 'about-ver' })),
            h('div', { class: 'muted' }, 'A home-network threat detection console: packet inspection, behavioural analytics, threat-intel blocklists, SIEM log search, incident correlation and MITRE ATT&CK mapping.'))),
          h('ul', { class: 'drivers', style: { marginTop: '14px' } },
            h('li', null, 'Detections run locally. The attack simulator only generates synthetic packets and logs in memory; it never sends traffic on your network.'),
            h('li', null, 'Blocking an IP here flags and logs its traffic. To drop packets, add the same rule on your router firewall.'),
            h('li', null, 'Keyboard: press ', h('kbd', null, '?'), ' for shortcuts, ', h('kbd', null, 'g'), ' then a letter to jump between views.'))),
        h('div', { class: 'card span-12 flush' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('filter'), 'Detection rules'), rulesMeta, h('span', { class: 'spacer' }),
          h('div', { class: 'search', style: { flex: '0 1 260px' } }, icon('search', 'sm'), h('input', { class: 'input', type: 'search', placeholder: 'Filter rules…', 'data-search': '', 'aria-label': 'Filter rules', oninput: (e) => { ruleQ = e.target.value.toLowerCase(); renderRules(); } })),
          h('button', { class: 'btn sm', onclick: reloadRules }, icon('refresh', 'sm'), 'Reload rules')),
          h('div', { class: 'table-wrap', style: { maxHeight: '520px' } }, h('table', { class: 't compact' }, h('thead', null, h('tr', null, ['Rule', 'Type', 'Kind', 'Score', 'MITRE', 'Logic / thresholds', 'Enabled'].map((x) => h('th', null, x)))), rulesBody))),
        h('div', { class: 'card span-12' }, h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('layers'), 'MITRE ATT&CK coverage'), covMeta), coverage)));

      function renderStatus() {
        const st = S.stats || {};
        const yes = (v, good) => h('span', { class: v ? (good === false ? 'warn-t' : 'ok-t') : 'warn-t' }, v ? 'Yes' : 'No');
        const learning = st.learning || (+st.learning_remaining_s || 0) > 0;
        const items = [
          ['Mode', h('span', { class: st.mode === 'live' ? 'ok-t' : '', style: st.mode === 'live' ? null : { color: 'var(--violet)' } }, String(st.mode || '—').toUpperCase())],
          ['Data source', HG.api.isReplay ? h('span', { style: { color: 'var(--violet)' } }, 'Offline replay') : `Server · WebSocket ${S.conn.state}`],
          ['Version', st.version || '—'], ['Uptime', st.uptime_s ? U.dur(st.uptime_s) : '—'],
          ['ML model trained', st.model_trained === undefined ? '—' : yes(st.model_trained)],
          ['GeoIP', st.geoip_available === undefined ? '—' : st.geoip_available ? h('span', { class: 'ok-t' }, 'Available') : h('span', { class: 'warn-t' }, 'Not installed')],
          ['Blocklist', st.blocklist_size !== undefined ? `${U.num(st.blocklist_size)} IPs/ranges` + (st.blocklist_stats && st.blocklist_stats.total_domains ? ` · ${st.blocklist_stats.total_domains} domains` : '') : '—'],
          ['Blocklist feeds', st.blocklist_stats ? (st.blocklist_stats.enabled ? (st.blocklist_stats.last_update ? 'updated ' + U.ago(st.blocklist_stats.last_update) : 'enabled') : 'local file only') : '—'],
          ['Learning period', learning ? h('span', { class: 'warn-t' }, `${U.dur(st.learning_remaining_s)} remaining`) : h('span', { class: 'ok-t' }, 'Complete')],
          ['Packets processed', U.num(st.total_packets || 0)], ['Alerts (total)', U.num(st.alerts_total || 0)],
          ['Threat intel', st.intel ? (st.intel.enabled ? `on · ${U.num(st.intel.checked || 0)} checked` : 'off') : '—'],
        ];
        U.replace(status, items.map(([k, v]) => h('div', { class: 'stat' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, v))));
        const av = root.querySelector('#about-ver'); if (av) av.textContent = st.version ? '  v' + String(st.version).replace(/^v/, '') : '';
      }
      function renderNotif() {
        const s = S.settings;
        const row = (label, desc, control) => h('div', { class: 'form-row' }, h('div', null, h('div', { class: 'fl' }, label), h('div', { class: 'fd' }, desc)), control);
        U.replace(notif,
          row('Alert sound', 'Two-tone chime for HIGH, urgent alarm for CRITICAL. Off by default.',
            h('div', { class: 'row' }, h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: !!s.sound, onchange: (e) => { store.setSetting('sound', e.target.checked); if (e.target.checked) HG.ui.Sound.unlock(); } }), s.sound ? 'On' : 'Off'),
              h('button', { class: 'btn xs', onclick: () => { HG.ui.Sound.unlock(); if (!S.settings.sound) store.setSetting('sound', true); setTimeout(() => HG.ui.Sound.play('critical'), 60); } }, 'Test'))),
          row('Toast notifications', 'Show a pop-up for new alerts at or above this severity.',
            h('div', { class: 'seg' }, ['medium', 'high', 'critical', 'off'].map((v) => h('button', { class: s.toastMin === v ? 'on' : '', onclick: () => store.setSetting('toastMin', v) }, U.titleCase(v))))),
          row('Critical spotlight', 'Flash a banner across the console when a CRITICAL alert arrives.',
            h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: s.spotlight !== false, onchange: (e) => store.setSetting('spotlight', e.target.checked) }), s.spotlight !== false ? 'On' : 'Off')),
          row('Motion', 'Follow the system setting, or reduce animations.',
            h('div', { class: 'seg' }, [['auto', 'System'], ['reduce', 'Reduced']].map(([v, l]) => h('button', { class: (s.motion || 'auto') === v ? 'on' : '', onclick: () => store.setSetting('motion', v) }, l)))),
          row('Network map density', 'Maximum packets per second drawn on the map.',
            h('div', { class: 'row' }, h('input', { type: 'range', min: '5', max: '120', value: String(s.mapRate || 40), 'aria-label': 'Map packets per second', onchange: (e) => store.setSetting('mapRate', +e.target.value) }), h('span', { class: 'mono hint' }, String(s.mapRate || 40)))));
      }
      function summary(r) {
        if (r.conditions) return (r.conditions || []).map((c) => `${c.field} ${c.op} ${Array.isArray(c.value) ? '[' + c.value.join(', ') + ']' : c.value}`).join(` ${r.logic || 'AND'} `);
        if (r.thresholds) return Object.entries(r.thresholds).map(([k, v]) => `${k}=${Array.isArray(v) ? (v.length > 6 ? v.slice(0, 6).join(',') + '…' : v.join(',')) : typeof v === 'object' ? JSON.stringify(v) : v}`).join(' · ');
        return r.description || '';
      }
      function renderRules() {
        const list = rules.filter((r) => !ruleQ || `${r.name} ${r.type} ${r.kind} ${r.description || ''} ${(r.mitre || {}).id || ''}`.toLowerCase().includes(ruleQ));
        rulesMeta.textContent = rules.length ? `${rules.length} rules · ${rules.filter((r) => r.kind === 'custom').length} custom (rules.yaml)` : '';
        U.replace(rulesBody, list.length ? list.map((r) => h('tr', null,
          h('td', null, h('div', { style: { fontWeight: 600 } }, r.name || r.type), r.description && r.description !== r.name ? h('div', { class: 'hint' }, r.description) : null),
          h('td', { class: 'mono', style: { fontSize: '11.5px' } }, r.type || ''),
          h('td', null, h('span', { class: 'chip ' + (r.kind === 'custom' ? 'st-new' : 'st-known') }, r.kind || 'rule')),
          h('td', null, U.scoreChip(r.score)),
          h('td', null, r.mitre && r.mitre.id ? h('span', { title: `${r.mitre.tactic} — ${r.mitre.technique}` }, HG.mitreUrl(r.mitre.id) ? h('a', { href: HG.mitreUrl(r.mitre.id), target: '_blank', rel: 'noopener noreferrer', class: 'mono' }, r.mitre.id) : h('span', { class: 'mono' }, r.mitre.id), h('div', { class: 'hint' }, r.mitre.tactic || '')) : h('span', { class: 'dim' }, '—')),
          h('td', { class: 'mono hint', style: { maxWidth: '420px', overflowWrap: 'anywhere' } }, summary(r)),
          h('td', null, r.enabled === false ? h('span', { class: 'warn-t' }, 'off') : h('span', { class: 'ok-t' }, 'on'))))
          : h('tr', null, h('td', { colspan: '7' }, U.empty('filter', rules.length ? 'No rules match' : 'No rules loaded'))));
      }
      async function loadRules() {
        U.replace(rulesBody, h('tr', null, h('td', { colspan: '7' }, U.skeleton(6))));
        try { rules = HG.api.listOf(await HG.api.get('/api/rules'), 'rules'); } catch (e) { rules = []; }
        renderRules();
      }
      async function reloadRules() {
        try {
          const r = await HG.api.post('/api/rules/reload', {});
          const errs = (r && r.errors) || [];
          HG.ui.toast({ kind: errs.length ? 'err' : 'ok', title: errs.length ? `Rules reloaded with ${errs.length} error(s)` : 'Rules reloaded', text: errs.length ? String(errs[0]).slice(0, 160) : `${r && r.count !== undefined ? r.count : '?'} custom rules active` });
          loadRules();
        } catch (e) { HG.ui.toast({ kind: 'err', title: 'Reload failed', text: e.message }); }
      }
      async function loadCoverage() {
        let tactics = [];
        try { tactics = HG.api.listOf(await HG.api.get('/api/mitre'), 'tactics'); } catch (_) { tactics = []; }
        if (!tactics.length) { U.replace(coverage, U.empty('layers', 'Coverage unavailable')); covMeta.textContent = ''; return; }
        const techs = tactics.reduce((a, t) => a + (t.techniques || []).length, 0);
        const hit = tactics.reduce((a, t) => a + (t.techniques || []).filter((x) => +x.hits > 0).length, 0);
        covMeta.textContent = `${tactics.length} tactics · ${techs} techniques detected by HomeGuard · ${hit} observed so far`;
        U.replace(coverage, tactics.map((t) => h('div', { class: 'cov-col' }, h('h5', null, t.tactic),
          (t.techniques || []).map((x) => h('div', { class: 'cov-t' + (+x.hits > 0 ? ' hit' : ''), title: (x.threat_types || []).join(', ') },
            h('span', null, h('span', { class: 'mono', style: { fontSize: '10.5px', color: 'var(--muted)' } }, x.id + ' '), x.name), h('span', { class: 'c' }, String(x.hits || 0)))))));
      }
      renderStatus(); renderNotif(); loadRules(); loadCoverage();
      ctx.on(['stats', 'conn'], U.throttle(renderStatus, 1000));
      ctx.on(['settings'], renderNotif);
      ctx.on(['alerts'], U.throttle(loadCoverage, 10000));
    },
  };
})();
