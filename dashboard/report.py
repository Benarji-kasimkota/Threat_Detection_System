"""
Security report — a self-contained, print-friendly HTML (or JSON) summary
generated from live engine data (``GET /api/report?format=html|json``).

Sections: executive summary + risk level, KPIs, open incidents with kill-chain
tactics, top alerts with recommendations, unexpected / rogue IPs, blocked IPs,
router activity, MITRE ATT&CK techniques seen, recommended next steps.

Every value is passed through ``html.escape``; the page loads no external
assets (inline CSS only, no scripts).
"""

from __future__ import annotations

import html
import time
from collections import Counter
from datetime import datetime
from typing import Any, Optional

_SEV_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
_LEVEL_TEXT = {
    "low": "Your network looks normal. No open incidents and no unexpected devices.",
    "guarded": "Minor findings. Nothing urgent, but review the items below.",
    "elevated": "There is suspicious activity on your network that deserves attention today.",
    "high": "Active threats were detected. Act on the recommended steps now.",
    "severe": "Your network is likely under active attack or compromised. Contain the listed hosts immediately.",
}
_TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
            "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Command and Control", "Exfiltration", "Impact"]
_UNEXPECTED_STATUS = {"new", "unknown", "suspicious", "malicious"}
_ROGUE_FLAGS = {"rogue", "mac_changed", "unexpected_subnet", "blocklisted", "compromised", "spoofing", "cloned_mac"}


def e(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _fmt_ts(ts: Optional[float]) -> str:
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return "—"


def _fmt_dur(s: float) -> str:
    s = int(s or 0)
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min"
    return f"{s // 3600} h {(s % 3600) // 60} min"


def _bytes(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _safe(fn, default):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - a report must render even if one source fails
        return default


def build_report(engine, sim=None, config: Optional[dict] = None, capture_status: Optional[dict] = None) -> dict:
    """Collect everything the report needs into one JSON-serialisable dict."""
    now = time.time()
    stats = _safe(engine.get_live_stats, {})
    risk = _safe(engine.get_risk_summary, {"score": 0, "level": "low", "drivers": []})
    incidents = _safe(lambda: engine.get_incidents(limit=200), [])
    open_inc = [i for i in incidents if i.get("status") != "resolved" and not i.get("merged_into")]
    open_inc.sort(key=lambda i: (-_SEV_RANK.get(i.get("severity"), 0), -(i.get("updated_at") or 0)))
    alerts = _safe(lambda: engine.get_recent_alerts(500), [])

    sev_counts = Counter(a.get("severity") for a in alerts)
    type_counts = Counter(a.get("threat_type") for a in alerts)
    # Top alerts: the strongest alert per (type, source), worst first.
    best: dict[tuple, dict] = {}
    for a in alerts:
        k = (a.get("threat_type"), a.get("src_ip"))
        cur = best.get(k)
        if cur is None or (a.get("score") or 0) > (cur.get("score") or 0):
            best[k] = dict(a, occurrences=type_counts.get(a.get("threat_type"), 1))
    top_alerts = sorted(best.values(), key=lambda a: (-_SEV_RANK.get(a.get("severity"), 0), -(a.get("score") or 0),
                                                       -(a.get("timestamp") or 0)))[:15]

    ips = _safe(engine.get_ip_table, [])
    unexpected = [a for a in ips if (a.get("zone") in ("lan", "foreign_private") and not a.get("expected"))
                  or a.get("status") in _UNEXPECTED_STATUS - {"unknown"}
                  or (set(a.get("flags") or []) & _ROGUE_FLAGS)]
    unexpected = [a for a in unexpected if a.get("status") != "blocked"]
    unexpected.sort(key=lambda a: -(a.get("risk") or 0))
    blocked = [a for a in ips if a.get("status") == "blocked" or a.get("blocked")]

    day_ago = now - 86400
    router_events: list[dict] = []
    for src in ("router", "syslog"):
        res = _safe(lambda s=src: engine.search_events(source=s, from_ts=day_ago, limit=1000), {"events": []})
        router_events.extend(res.get("events") or [])
    router_events.sort(key=lambda ev: -(ev.get("ts") or 0))
    by_cat = Counter(f"{ev.get('category')}/{ev.get('action')}" for ev in router_events)
    leases = _safe(engine.get_router_leases, [])

    mitre_hits = []
    for tac in _safe(engine.get_mitre_coverage, []):
        for tech in tac.get("techniques", []):
            if tech.get("hits"):
                mitre_hits.append({"tactic": tac.get("tactic"), "id": tech.get("id"), "name": tech.get("name"),
                                   "hits": tech.get("hits"),
                                   "threat_types": [t for t, n in (tech.get("hits_by_type") or {}).items() if n]})
    mitre_hits.sort(key=lambda m: (_TACTICS.index(m["tactic"]) if m["tactic"] in _TACTICS else 99, -m["hits"]))

    steps: list[str] = []
    for i in open_inc[:3]:
        steps.append(f"Investigate incident #{i.get('id')} “{i.get('title')}” ({i.get('severity')}) and contain "
                     f"{i.get('primary_ip') or 'the affected host'} if you do not recognise the activity.")
    seen_rec: set[str] = set()
    for a in top_alerts:
        rec = (a.get("recommendation") or "").strip()
        if rec and rec not in seen_rec:
            seen_rec.add(rec)
            steps.append(rec)
        if len(seen_rec) >= 5:
            break
    if unexpected:
        steps.append(f"Identify the {len(unexpected)} unexpected device(s) listed below. Mark the ones you own as "
                     f"trusted; block and remove the rest (change your Wi-Fi password if one is unknown).")
    types = set(type_counts)
    if types & {"ROUTER_BRUTE_FORCE", "UPNP_PORT_OPENED"}:
        steps.append("Change the router admin password, disable remote administration and turn off UPnP.")
    if blocked:
        steps.append("HomeGuard containment is in-app only: also add blocked addresses to your router's firewall.")
    if not steps:
        steps.append("No action needed. Keep the router firmware updated and review this report weekly.")

    period_from = min([a.get("timestamp") or now for a in alerts] + [now - float(stats.get("uptime_s") or 0)])
    return {
        "generated_at": now,
        "period": {"from": period_from, "to": now},
        "product": "HomeGuard SOC",
        "version": stats.get("version"),
        "mode": stats.get("mode"),
        "risk": risk,
        "summary": _LEVEL_TEXT.get(risk.get("level"), ""),
        "kpis": {
            "packets_analysed": stats.get("total_packets", 0),
            "alerts_total": stats.get("alerts_total", 0),
            "threats_today": stats.get("threats_today", 0),
            "open_incidents": len(open_inc),
            "assets_total": stats.get("assets_total", 0),
            "assets_unexpected": len(unexpected),
            "blocked_ips": len(blocked),
            "uptime_s": stats.get("uptime_s", 0),
        },
        "alert_severity": {k: sev_counts.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM")},
        "threat_types": [{"threat_type": t, "count": n} for t, n in type_counts.most_common(12)],
        "incidents": [{k: i.get(k) for k in ("id", "title", "status", "severity", "created_at", "updated_at",
                                             "primary_ip", "ips", "alert_count", "threat_types", "tactics",
                                             "summary")} for i in open_inc[:20]],
        "top_alerts": [{k: a.get(k) for k in ("id", "timestamp", "threat_type", "title", "severity", "score",
                                              "src_ip", "dst_ip", "dst_port", "description", "recommendation",
                                              "mitre", "incident_id", "occurrences")} for a in top_alerts],
        "unexpected_ips": [{k: a.get(k) for k in ("ip", "mac", "hostname", "vendor", "device_type", "zone",
                                                  "status", "risk", "flags", "first_seen", "last_seen", "alerts")}
                           for a in unexpected[:30]],
        "blocked_ips": [{k: a.get(k) for k in ("ip", "hostname", "zone", "notes", "alerts", "last_seen")}
                        for a in blocked],
        "router": {"events_24h": len(router_events), "leases": len(leases),
                   "by_type": [{"type": k, "count": n} for k, n in by_cat.most_common(12)],
                   "recent": [{k: ev.get(k) for k in ("ts", "category", "action", "severity", "message")}
                              for ev in router_events[:12]]},
        "mitre": mitre_hits,
        "next_steps": steps,
        "capture": capture_status,
        "simulation": _safe(sim.status, None) if sim is not None else None,
    }


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_CSS = """
:root{--ink:#1b2430;--mute:#5b6675;--line:#d9dee5;--bg:#f6f8fa;--crit:#b31d28;--high:#d9480f;--med:#b7791f;--ok:#2f855a}
*{box-sizing:border-box}body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:var(--ink);
margin:0;background:#fff}main{max-width:1000px;margin:0 auto;padding:32px 28px}
h1{font-size:26px;margin:0}h2{font-size:17px;margin:28px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--line)}
.sub{color:var(--mute);margin:4px 0 0}header{display:flex;justify-content:space-between;align-items:flex-start;gap:24px}
.risk{text-align:center;min-width:150px;border-radius:10px;padding:12px 16px;color:#fff}
.risk b{display:block;font-size:34px;line-height:1.1}.risk span{text-transform:uppercase;letter-spacing:.08em;font-size:12px}
.lv-low{background:var(--ok)}.lv-guarded{background:#2b6cb0}.lv-elevated{background:var(--med)}.lv-high{background:var(--high)}
.lv-severe{background:var(--crit)}.summary{background:var(--bg);border-left:4px solid var(--ink);padding:12px 16px;margin:18px 0}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.kpi{border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.kpi b{display:block;font-size:20px}.kpi span{color:var(--mute);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);
vertical-align:top}th{background:var(--bg);font-weight:600}td.num{text-align:right;white-space:nowrap}
.sev{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;font-weight:700;color:#fff}
.sev-CRITICAL{background:var(--crit)}.sev-HIGH{background:var(--high)}.sev-MEDIUM{background:var(--med)}.sev-LOW,.sev-INFO{background:#718096}
.chain{display:flex;flex-wrap:wrap;gap:4px;margin-top:4px}.chain i{font-style:normal;font-size:11px;padding:1px 6px;border-radius:4px;
background:#e2e8f0;color:#4a5568}.chain i.on{background:var(--ink);color:#fff}
.muted{color:var(--mute)}.rec{color:#2d3748;font-size:12px;margin-top:3px}ol li{margin:4px 0}
.flags span{display:inline-block;font-size:11px;background:#fed7d7;color:#742a2a;border-radius:4px;padding:0 5px;margin:1px}
footer{margin-top:36px;color:var(--mute);font-size:12px;border-top:1px solid var(--line);padding-top:10px}
.empty{color:var(--mute);font-style:italic}
@media print{main{padding:0}h2{break-after:avoid}tr,.kpi{break-inside:avoid}.risk{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
@media(max-width:700px){.kpis{grid-template-columns:repeat(2,1fr)}header{flex-direction:column}}
"""


def _sev(s) -> str:
    s = str(s or "INFO").upper()
    s = s if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") else "INFO"
    return f'<span class="sev sev-{s}">{e(s)}</span>'


def _table(headers: list[str], rows: list[list[str]], empty: str) -> str:
    if not rows:
        return f'<p class="empty">{e(empty)}</p>'
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(rows_i) + "</tr>" for rows_i in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_html(r: dict) -> str:
    risk = r.get("risk") or {}
    level = str(risk.get("level") or "low")
    level_cls = level if level in _LEVEL_TEXT else "low"
    k = r.get("kpis") or {}
    kpis = [("Packets analysed", f"{int(k.get('packets_analysed') or 0):,}"),
            ("Alerts (total)", f"{int(k.get('alerts_total') or 0):,}"),
            ("Threats today", f"{int(k.get('threats_today') or 0):,}"),
            ("Open incidents", k.get("open_incidents", 0)),
            ("Devices / IPs seen", k.get("assets_total", 0)),
            ("Unexpected devices", k.get("assets_unexpected", 0)),
            ("Blocked addresses", k.get("blocked_ips", 0)),
            ("Monitoring for", _fmt_dur(k.get("uptime_s") or 0))]
    kpi_html = "".join(f'<div class="kpi"><b>{e(v)}</b><span>{e(lbl)}</span></div>' for lbl, v in kpis)
    drivers = "".join(f"<li>{e(d)}</li>" for d in risk.get("drivers") or [])
    sevc = r.get("alert_severity") or {}

    inc_rows = []
    for i in r.get("incidents") or []:
        tactics = set(i.get("tactics") or [])
        chain = "".join(f'<i class="{"on" if t in tactics else ""}">{e(t)}</i>' for t in _TACTICS
                        if t in tactics or t in ("Reconnaissance", "Initial Access", "Command and Control",
                                                 "Exfiltration", "Impact"))
        inc_rows.append([
            f'<td class="num">#{e(i.get("id"))}</td>',
            f'<td><b>{e(i.get("title"))}</b><div class="rec">{e(i.get("summary"))}</div><div class="chain">{chain}</div></td>',
            f"<td>{_sev(i.get('severity'))}<div class='muted'>{e(i.get('status'))}</div></td>",
            f"<td>{e(', '.join((i.get('ips') or [])[:6]))}</td>",
            f'<td class="num">{e(i.get("alert_count"))}</td>',
            f"<td>{e(_fmt_ts(i.get('updated_at')))}</td>"])

    alert_rows = []
    for a in r.get("top_alerts") or []:
        m = a.get("mitre") or {}
        mtxt = f"{m.get('id', '')} {m.get('technique', '')}".strip() if isinstance(m, dict) else ""
        alert_rows.append([
            f"<td>{_sev(a.get('severity'))}<div class='muted'>{e(round(float(a.get('score') or 0)))}</div></td>",
            f"<td><b>{e(a.get('title') or a.get('threat_type'))}</b> <span class='muted'>×{e(a.get('occurrences'))}</span>"
            f"<div>{e(a.get('description'))}</div><div class='rec'><b>Do:</b> {e(a.get('recommendation'))}</div></td>",
            f"<td>{e(a.get('src_ip'))} → {e(a.get('dst_ip'))}{(':' + e(a.get('dst_port'))) if a.get('dst_port') else ''}</td>",
            f"<td>{e(mtxt)}</td>",
            f"<td>{e(_fmt_ts(a.get('timestamp')))}</td>"])

    unexp_rows = [[f"<td><b>{e(a.get('ip'))}</b><div class='muted'>{e(a.get('hostname'))}</div></td>",
                   f"<td>{e(a.get('mac'))}<div class='muted'>{e(a.get('vendor'))}</div></td>",
                   f"<td>{e(a.get('zone'))} / {e(a.get('device_type'))}</td>",
                   f"<td>{e(a.get('status'))}</td>",
                   f'<td class="num">{e(round(float(a.get("risk") or 0)))}</td>',
                   "<td class='flags'>" + "".join(f"<span>{e(f)}</span>" for f in a.get("flags") or []) + "</td>",
                   f"<td>{e(_fmt_ts(a.get('first_seen')))}</td>"] for a in r.get("unexpected_ips") or []]
    blocked_rows = [[f"<td><b>{e(a.get('ip'))}</b></td>", f"<td>{e(a.get('hostname'))}</td>",
                     f"<td>{e(a.get('zone'))}</td>", f"<td>{e(a.get('notes'))}</td>",
                     f'<td class="num">{e(a.get("alerts"))}</td>'] for a in r.get("blocked_ips") or []]
    rt = r.get("router") or {}
    rt_types = ", ".join(f"{t['type']} ×{t['count']}" for t in rt.get("by_type") or [])
    rt_rows = [[f"<td>{e(_fmt_ts(ev.get('ts')))}</td>", f"<td>{_sev(ev.get('severity'))}</td>",
                f"<td>{e(ev.get('category'))}/{e(ev.get('action'))}</td>", f"<td>{e(ev.get('message'))}</td>"]
               for ev in rt.get("recent") or []]
    mitre_rows = [[f"<td>{e(m.get('tactic'))}</td>", f"<td><b>{e(m.get('id'))}</b> {e(m.get('name'))}</td>",
                   f"<td>{e(', '.join(m.get('threat_types') or []))}</td>", f'<td class="num">{e(m.get("hits"))}</td>']
                  for m in r.get("mitre") or []]
    steps = "".join(f"<li>{e(s)}</li>" for s in r.get("next_steps") or [])
    period = r.get("period") or {}

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HomeGuard security report — {e(_fmt_ts(r.get('generated_at')))}</title><style>{_CSS}</style></head>
<body><main>
<header><div><h1>HomeGuard security report</h1>
<p class="sub">Generated {e(_fmt_ts(r.get('generated_at')))} · period {e(_fmt_ts(period.get('from')))} – {e(_fmt_ts(period.get('to')))}
· {e(r.get('mode'))} mode · engine {e(r.get('version'))}</p></div>
<div class="risk lv-{e(level_cls)}"><b>{e(round(float(risk.get('score') or 0)))}</b><span>{e(level)} risk</span></div></header>
<div class="summary"><b>Executive summary.</b> {e(r.get('summary'))}
<ul>{drivers}</ul>
Alerts by severity: {e(sevc.get('CRITICAL', 0))} critical, {e(sevc.get('HIGH', 0))} high, {e(sevc.get('MEDIUM', 0))} medium.</div>
<div class="kpis">{kpi_html}</div>
<h2>Recommended next steps</h2><ol>{steps}</ol>
<h2>Open incidents</h2>{_table(['#', 'Incident & kill chain', 'Severity', 'Hosts', 'Alerts', 'Updated'], inc_rows, 'No open incidents.')}
<h2>Top alerts</h2>{_table(['Severity', 'What happened / what to do', 'Flow', 'MITRE', 'Time'], alert_rows, 'No alerts recorded.')}
<h2>Unexpected or rogue addresses</h2>{_table(['IP', 'MAC / vendor', 'Zone / type', 'Status', 'Risk', 'Flags', 'First seen'], unexp_rows, 'Every device seen is expected.')}
<h2>Blocked addresses</h2>{_table(['IP', 'Name', 'Zone', 'Note', 'Alerts'], blocked_rows, 'Nothing is blocked.')}
<h2>Router activity (last 24 h)</h2>
<p>{e(rt.get('events_24h', 0))} router events · {e(rt.get('leases', 0))} active DHCP leases{(' · ' + e(rt_types)) if rt_types else ''}</p>
{_table(['Time', 'Severity', 'Type', 'Message'], rt_rows, 'No router events received.')}
<h2>MITRE ATT&amp;CK techniques observed</h2>{_table(['Tactic', 'Technique', 'Detections', 'Hits'], mitre_rows, 'No ATT&CK techniques observed.')}
<footer>HomeGuard SOC · this report was generated locally from your own network data and contains no external resources.
In simulation mode all traffic is synthetic.</footer>
</main></body></html>"""
