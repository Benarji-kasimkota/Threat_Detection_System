/* Live Traffic — streaming packet table, rate chart, protocol donut, top talkers. */
(function () {
  'use strict';
  const HG = window.HG, U = HG.util, { h, icon } = U, store = HG.store, S = store.state;
  const PROTO_COL = { TCP: '#22d3ee', UDP: '#a78bfa', ICMP: '#fbbf24', ARP: '#34d399', OTHER: '#94a3b8' };
  const MAX_ROWS = 250;

  HG.views.traffic = {
    title: 'Live Traffic', sub: 'Every packet the sensor sees, scored by the detection engine', icon: 'traffic', key: 't',
    mount(root, ctx) {
      let paused = false, filter = '', threatsOnly = false, buffer = [];
      const rateC = h('canvas', { role: 'img', 'aria-label': 'Packet rate over time' });
      const donutC = h('canvas', { role: 'img', 'aria-label': 'Protocol breakdown' });
      const legend = h('div', { class: 'legend', style: { justifyContent: 'center', marginTop: '10px' } });
      const talkers = h('div', { class: 'bars' });
      const tbody = h('tbody');
      const count = h('span', { class: 'hint' });
      const pauseBtn = h('button', { class: 'btn sm', 'aria-pressed': 'false', onclick: () => { paused = !paused; renderPause(); if (!paused) flush(); } });
      const search = h('input', { class: 'input mono', type: 'search', placeholder: 'Filter: IP, port, protocol, threat type, DNS name…', 'data-search': '', 'aria-label': 'Filter packets',
        oninput: U.debounce((e) => { filter = e.target.value.trim().toLowerCase(); rebuildRows(); }, 150) });
      const thrSw = h('label', { class: 'switch' }, h('input', { type: 'checkbox', onchange: (e) => { threatsOnly = e.target.checked; rebuildRows(); } }), 'Threats only');
      const statLine = h('div', { class: 'row wrap hint', style: { gap: '18px' } });

      U.append(root, h('div', { class: 'grid g-12' },
        h('div', { class: 'card span-8' },
          h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('traffic'), 'Packet rate'), h('span', { class: 'spacer' }), statLine),
          h('div', { class: 'chart sm' }, rateC)),
        h('div', { class: 'card span-4' },
          h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('layers'), 'Protocols'), h('span', { class: 'sub' }, 'last 5 min')),
          h('div', { class: 'chart donut' }, donutC), legend),
        h('div', { class: 'card span-8 flush' },
          h('div', { style: { padding: '14px 16px 0' } }, h('div', { class: 'toolbar' }, h('div', { class: 'search' }, icon('search', 'sm'), search), thrSw, pauseBtn, count)),
          h('div', { class: 'table-wrap', style: { maxHeight: '620px' } }, h('table', { class: 't compact' },
            h('thead', null, h('tr', null, ['Time', 'Source', '', 'Destination', 'Proto', 'Size', 'Dir', 'Verdict'].map((x, i) => h('th', { class: i === 5 ? 'num' : '' }, x)))), tbody))),
        h('div', { class: 'card span-4' },
          h('div', { class: 'card-h' }, h('div', { class: 'card-t' }, icon('globe'), 'Top talkers'), h('span', { class: 'sub' }, 'by bytes, last 5 min')), talkers)));

      const area = ctx.track(new HG.charts.Area(rateC, { series: [{ key: 'pps', label: 'packets/s', color: '#22d3ee' }], bars: { key: 'threats', label: 'threats', color: '#f43f7a' } }));
      const donut = ctx.track(new HG.charts.Donut(donutC, { center: 'packets' }));
      let seed = [];
      HG.loadTrafficSeed().then((s) => { seed = s; area.setData(HG.trafficPoints(seed, 240)); });
      ctx.on(['series'], () => area.setData(HG.trafficPoints(seed, 240)));

      function renderPause() {
        U.replace(pauseBtn, icon(paused ? 'play' : 'pause', 'sm'), paused ? `Resume${buffer.length ? ' (' + buffer.length + ')' : ''}` : 'Pause');
        pauseBtn.setAttribute('aria-pressed', String(paused));
        pauseBtn.classList.toggle('primary', paused);
      }
      const matches = (p) => {
        if (threatsOnly && !store.isThreat(p)) return false;
        if (!filter) return true;
        const hay = `${p.src_ip} ${p.dst_ip} ${p.src_port} ${p.dst_port} ${p.protocol} ${p.threat_type} ${p.dns_query || ''} ${p.app || ''} ${p.direction} ${p.action}`.toLowerCase();
        return filter.split(/\s+/).every((t) => hay.includes(t));
      };
      function row(p, fresh) {
        const thr = store.isThreat(p);
        const verdict = thr ? h('span', { class: 'row', style: { gap: '6px' } }, U.scoreChip(p.threat_score), h('span', { class: 'chip sev-' + U.sevFromScore(p.threat_score) }, String(p.threat_type || 'threat').replace(/_/g, ' ')))
          : p.action === 'blocked' ? h('span', { class: 'chip st-blocked' }, 'blocked') : h('span', { class: 'chip sev-low' }, 'clean');
        const ep = (ip, port) => h('span', { class: 'nowrap' }, U.ipLink(ip), port ? h('span', { class: 'mono dim' }, ':' + port) : null);
        return h('tr', { class: (thr ? 'threat' : '') + (fresh ? ' fresh' : '') },
          h('td', { class: 'mono dim nowrap' }, U.time(p.timestamp)),
          h('td', null, ep(p.src_ip, p.src_port)), h('td', { class: 'arrow-r' }, '→'), h('td', null, ep(p.dst_ip, p.dst_port),
            p.dns_query ? h('div', { class: 'mono hint ellipsis', style: { maxWidth: '280px' }, title: p.dns_query }, 'DNS ' + p.dns_query) : null),
          h('td', null, h('span', { class: 'mono' }, p.protocol || ''), p.app ? h('span', { class: 'hint' }, ' ' + p.app) : null, p.tcp_flags ? h('span', { class: 'mono dim' }, ' [' + p.tcp_flags + ']') : null),
          h('td', { class: 'num mono' }, U.bytes(p.pkt_size)),
          h('td', null, p.direction ? h('span', { class: 'chip dir dir-' + p.direction }, p.direction) : ''),
          h('td', null, verdict));
      }
      function rebuildRows() {
        const list = S.packets.filter(matches).slice(-MAX_ROWS).reverse();
        U.replace(tbody, list.length ? list.map((p) => row(p, false)) : h('tr', null, h('td', { colspan: '8' }, S.loaded ? U.empty('traffic', filter || threatsOnly ? 'No packets match the filter' : 'Waiting for packets…') : U.skeleton(8))));
        count.textContent = `${list.length} rows`;
      }
      function flush() {
        const add = buffer.filter(matches);
        buffer = [];
        if (!add.length) return;
        if (tbody.firstChild && tbody.firstChild.querySelector && tbody.firstChild.querySelector('.empty, .skel')) U.clear(tbody);
        const frag = document.createDocumentFragment();
        add.slice(-MAX_ROWS).reverse().forEach((p) => frag.appendChild(row(p, true)));
        tbody.insertBefore(frag, tbody.firstChild);
        while (tbody.children.length > MAX_ROWS) tbody.lastChild.remove();
        count.textContent = `${tbody.children.length} rows`;
      }
      ctx.onEvent('packets', (batch) => { buffer.push(...batch); if (buffer.length > 2000) buffer.splice(0, buffer.length - 2000); if (!paused) flush(); else renderPause(); });
      ctx.onEvent('reset', () => { buffer = []; rebuildRows(); });

      async function loadAgg() {
        const [pr, tk] = await Promise.all([HG.api.get('/api/traffic/protocols', { seconds: 300 }).catch(() => null), HG.api.get('/api/traffic/talkers', { seconds: 300, limit: 10 }).catch(() => null)]);
        let protos = HG.api.listOf(pr, 'protocols');
        let talk = HG.api.listOf(tk, 'talkers');
        if (!protos.length || !talk.length) { // fall back to the sampled packets held in the store
          const pa = {}, ta = {};
          for (const p of S.packets) {
            const k = p.protocol || 'OTHER'; pa[k] = pa[k] || { protocol: k, packets: 0, bytes: 0 }; pa[k].packets++; pa[k].bytes += p.pkt_size || 0;
            for (const ip of [p.src_ip, p.dst_ip]) { if (!ip) continue; ta[ip] = ta[ip] || { ip, packets: 0, bytes: 0 }; ta[ip].packets++; ta[ip].bytes += p.pkt_size || 0; }
          }
          if (!protos.length) protos = Object.values(pa);
          if (!talk.length) talk = Object.values(ta).sort((a, b) => b.bytes - a.bytes).slice(0, 10);
        }
        protos.sort((a, b) => b.packets - a.packets);
        donut.setData(protos.map((p) => ({ label: p.protocol, value: p.packets, color: PROTO_COL[String(p.protocol).toUpperCase()] || '#94a3b8' })));
        const tot = protos.reduce((a, p) => a + p.packets, 0) || 1;
        U.replace(legend, protos.map((p) => h('span', null, h('i', { style: { background: PROTO_COL[String(p.protocol).toUpperCase()] || '#94a3b8' } }), `${p.protocol} ${Math.round((p.packets / tot) * 100)}%`)));
        const max = Math.max(1, ...talk.map((t) => +t.bytes || 0));
        U.replace(talkers, talk.length ? talk.map((t) => {
          const a = S.ipMap.get(t.ip);
          return h('div', { class: 'bar-row', onclick: () => HG.ui.openIp(t.ip), title: 'Open ' + t.ip },
            h('div', null, h('div', { class: 'bar-l' }, h('span', { class: 'ellipsis' }, h('span', { class: 'mono' }, t.ip), a && a.hostname ? h('span', { class: 'hint' }, ' ' + a.hostname) : null,
              a && store.isUnexpected(a) ? h('span', { class: 'chip unexpected', style: { marginLeft: '6px' } }, 'unexpected') : null)),
              h('div', { class: 'track' }, h('i', { style: { width: Math.max(2, (100 * (+t.bytes || 0)) / max) + '%' } }))),
            h('div', { class: 'v' }, U.bytes(t.bytes), h('div', { class: 'dim' }, U.num(t.packets) + ' pkts')));
        }) : U.empty('globe', 'No traffic yet'));
      }
      function renderStats() {
        const st = S.stats || {};
        U.replace(statLine, h('span', null, h('b', { class: 'mono' }, U.num(+st.pps || 0, 1)), ' pkt/s'), h('span', null, h('b', { class: 'mono' }, U.bits(st.bps))),
          h('span', null, h('b', { class: 'mono' }, U.num(st.packets_last_minute || 0)), ' last min'), h('span', null, h('b', { class: 'mono' }, U.num(st.total_packets || 0)), ' total'));
      }
      renderPause(); rebuildRows(); renderStats(); loadAgg();
      ctx.on(['stats'], U.throttle(renderStats, 1000));
      ctx.on(['loaded'], rebuildRows);
      ctx.interval(loadAgg, 8000);
    },
  };
})();
