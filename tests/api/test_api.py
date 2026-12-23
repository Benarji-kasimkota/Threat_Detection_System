"""HTTP API (contract §8) through FastAPI's TestClient with the real app factory."""
import csv
import io
import json
import time

import pytest


@pytest.fixture
def seeded(client):
    rt = client.app.state.rt
    rt.sim.run_baseline_burst(300, rate=8.0, end_ts=time.time() - 200)
    rt.sim.run_scenario_fast("port_scan")
    rt.sim.run_scenario_fast("ssh_brute_force")
    rt.engine.flush()
    return client


def ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text[:300])
    return r.json() if "json" in r.headers.get("content-type", "") else r


def err(r, code):
    assert r.status_code == code, (r.status_code, r.text[:300])
    body = r.json()
    assert set(body) >= {"error"} and isinstance(body["error"], str)
    return body


# ------------------------------------------------------------------ read endpoints
def test_health_stats_risk(seeded):
    h = ok(seeded.get("/api/health"))
    assert h["status"] == "ok" and h["version"] and h["mode"] in ("simulation", "live")
    s = ok(seeded.get("/api/stats"))
    assert s["total_packets"] > 0 and s["alerts_total"] > 0
    r = ok(seeded.get("/api/risk"))
    assert set(r) >= {"score", "level", "drivers"}
    assert ok(seeded.get("/api/auth/status")) == {"auth_enabled": False, "authenticated": True}


def test_traffic_endpoints(seeded):
    s = ok(seeded.get("/api/traffic/series?seconds=600&bucket=5"))
    assert s["series"] and set(s["series"][0]) >= {"ts", "packets", "bytes", "threats"}
    p = ok(seeded.get("/api/traffic/packets?limit=5"))
    assert len(p["packets"]) == 5
    assert set(p["packets"][0]) >= {"timestamp", "src_ip", "dst_ip", "protocol", "threat_type", "direction", "action"}
    ts = [x["timestamp"] for x in p["packets"]]
    assert ts == sorted(ts, reverse=True), "newest first"
    t = ok(seeded.get("/api/traffic/packets?limit=50&threats_only=true"))
    assert all(x["threat_score"] >= 70 for x in t["packets"])
    assert ok(seeded.get("/api/traffic/protocols?seconds=600"))["protocols"]
    tk = ok(seeded.get("/api/traffic/talkers?seconds=600&limit=3"))
    assert 0 < len(tk["talkers"]) <= 3 and set(tk["talkers"][0]) >= {"ip", "packets", "bytes"}


@pytest.mark.parametrize("url", ["/api/traffic/series?seconds=0", "/api/traffic/series?bucket=abc",
                                 "/api/traffic/packets?limit=99999", "/api/traffic/talkers?limit=0",
                                 "/api/alerts?severity=PURPLE", "/api/alerts?limit=-1", "/api/incidents?status=weird",
                                 "/api/events?severity=zzz", "/api/events?limit=5000", "/api/events/export?format=xml",
                                 "/api/report?format=pdf"])
def test_validation_errors_are_400(client, url):
    err(client.get(url), 400)


def test_ip_table_and_detail(seeded):
    ips = ok(seeded.get("/api/ips"))["ips"]
    assert ips and any(a["zone"] == "lan" for a in ips) and any(a["zone"] == "wan" for a in ips)
    lan = next(a for a in ips if a["zone"] == "lan" and a["role"] == "device")
    d = ok(seeded.get(f"/api/ips/{lan['ip']}"))
    assert set(d) >= {"asset", "alerts", "events", "packets"} and d["asset"]["ip"] == lan["ip"]
    assert ok(seeded.get("/api/ips?zone=wan"))["ips"] and all(a["zone"] == "wan" for a in ok(seeded.get("/api/ips?zone=wan"))["ips"])


@pytest.mark.parametrize("bad", ["not-an-ip", "999.1.1.1", "1.2.3", "192.168.1.1;DROP"])
def test_bad_ip_400(client, bad):
    err(client.get(f"/api/ips/{bad}"), 400)
    err(client.post(f"/api/ips/{bad}/block", json={}), 400)


def test_unknown_ip_404(client):
    err(client.get("/api/ips/10.99.99.99"), 404)


def test_ipv6_path(client):
    r = client.get("/api/ips/2001:db8::1")
    assert r.status_code == 404


def test_block_unblock_status_round_trip(seeded):
    ip = "198.51.100.200"
    a = ok(seeded.post(f"/api/ips/{ip}/block", json={"reason": "test"}))
    assert a["ok"] and a["asset"]["status"] == "blocked"
    assert any(x["ip"] == ip and x["status"] == "blocked" for x in ok(seeded.get("/api/ips"))["ips"])
    assert ok(seeded.get("/api/stats"))["blocked_ips"] >= 1
    a = ok(seeded.post(f"/api/ips/{ip}/unblock"))
    assert a["ok"] and a["asset"]["status"] != "blocked"
    a = ok(seeded.post("/api/ips/192.168.1.20/status", json={"status": "trusted", "note": "my NAS"}))
    assert a["asset"]["status"] == "trusted" and "my NAS" in a["asset"]["notes"]
    err(seeded.post("/api/ips/192.168.1.20/status", json={"status": "evil"}), 400)
    err(seeded.post("/api/ips/192.168.1.20/status", content=b"xx", headers={"content-type": "application/json"}), 400)
    err(seeded.post("/api/ips/192.168.1.20/status", json={"status": "known", "note": "x" * 600}), 400)
    ev = ok(seeded.get("/api/events?source=response&limit=50"))
    assert {"blocked", "unblocked", "status_changed"} <= {e["action"] for e in ev["events"]}


def test_router_leases(seeded):
    leases = ok(seeded.get("/api/router/leases"))["leases"]
    assert leases and set(leases[0]) >= {"ip", "mac", "hostname", "lease_start", "lease_expires"}


def test_alerts(seeded):
    al = ok(seeded.get("/api/alerts?limit=50"))["alerts"]
    assert al
    need = {"id", "timestamp", "threat_type", "severity", "score", "src_ip", "dst_ip", "src_port", "dst_port",
            "protocol", "direction", "title", "description", "recommendation", "mitre", "incident_id", "geo_country",
            "geo_city", "details", "notified", "signals"}
    assert need <= set(al[0]), need - set(al[0])
    one = ok(seeded.get(f"/api/alerts/{al[0]['id']}"))
    assert one["id"] == al[0]["id"]
    err(seeded.get("/api/alerts/999999"), 404)
    err(seeded.get("/api/alerts/abc"), 400)
    hi = ok(seeded.get("/api/alerts?severity=HIGH+"))["alerts"]
    assert all(a["severity"] in ("HIGH", "CRITICAL") for a in hi)
    med = ok(seeded.get("/api/alerts?severity=MEDIUM"))["alerts"]
    assert all(a["severity"] == "MEDIUM" for a in med)


def test_incidents(seeded):
    incs = ok(seeded.get("/api/incidents"))["incidents"]
    assert incs
    iid = incs[0]["id"]
    one = ok(seeded.get(f"/api/incidents/{iid}"))
    assert set(one) >= {"id", "title", "status", "severity", "tactics", "timeline", "alert_ids", "summary"}
    r = ok(seeded.post(f"/api/incidents/{iid}", json={"status": "investigating", "note": "looking"}))
    assert r["incident"]["status"] == "investigating" and r["incident"]["notes"][-1]["text"] == "looking"
    assert any(i["id"] == iid for i in ok(seeded.get("/api/incidents?status=investigating"))["incidents"])
    err(seeded.post(f"/api/incidents/{iid}", json={"status": "meh"}), 400)
    err(seeded.post(f"/api/incidents/{iid}", json={}), 400)
    err(seeded.get("/api/incidents/9999"), 404)
    err(seeded.post("/api/incidents/9999", json={"status": "resolved"}), 404)


def test_events_search(seeded):
    ev = ok(seeded.get("/api/events?q=category:dhcp action:lease&limit=5"))
    assert ev["total"] > 0 and 0 < len(ev["events"]) <= 5
    assert all(e["category"] == "dhcp" for e in ev["events"])
    ev = ok(seeded.get("/api/events", params={"q": "severity>=high source:detection"}))
    assert ev["total"] > 0 and all(e["severity"] in ("high", "critical") for e in ev["events"])
    page2 = ok(seeded.get("/api/events?limit=5&offset=5"))
    page1 = ok(seeded.get("/api/events?limit=5&offset=0"))
    assert not ({e["id"] for e in page1["events"]} & {e["id"] for e in page2["events"]})
    assert ok(seeded.get("/api/events?severity=info,low"))["total"] >= 0
    err(seeded.get("/api/events", params={"q": "x" * 600}), 400)


def test_export_csv_and_json(seeded):
    r = seeded.get("/api/events/export?format=csv&limit=50")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"] and ".csv" in r.headers["content-disposition"]
    assert int(r.headers["x-total-count"]) > 0
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][:5] == ["id", "ts", "time", "source", "category"]
    assert 1 < len(rows) <= 51
    r = seeded.get("/api/events/export?format=json&limit=20&source=router")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    body = json.loads(r.content)
    assert set(body) >= {"generated_at", "total", "events"} and len(body["events"]) <= 20
    assert all(e["source"] == "router" for e in body["events"])


def test_export_csv_neutralises_formulas(client):
    rt = client.app.state.rt
    rt.engine.ingest_event({"ts": time.time(), "source": "router", "category": "system", "action": "log",
                            "message": "=HYPERLINK(\"http://evil.example\",\"x\")"})
    r = client.get("/api/events/export?format=csv&source=router")
    rows = list(csv.reader(io.StringIO(r.text)))
    msgs = [row[12] for row in rows[1:]]
    assert msgs and all(not m.startswith(("=", "+", "-", "@")) for m in msgs)


def test_mitre_rules_topology_sim(seeded):
    m = ok(seeded.get("/api/mitre"))["mitre"]
    assert m and set(m[0]) >= {"tactic", "techniques"}
    assert any(t["hits"] for tac in m for t in tac["techniques"])
    rules = ok(seeded.get("/api/rules"))
    assert rules["count"] == len(rules["rules"]) > 5
    rr = ok(seeded.post("/api/rules/reload"))
    custom = [r for r in rules["rules"] if r.get("kind") == "custom"]
    assert rr["count"] == len(custom) > 5 and rr["errors"] == []  # reload counts custom rules.yaml entries only
    t = ok(seeded.get("/api/topology"))
    assert t["router"]["ip"] == "192.168.1.1" and len(t["devices"]) >= 6 and "internet" in t
    st = ok(seeded.get("/api/sim/status"))
    assert set(st) >= {"baseline", "scenario", "last_run"}
    sc = ok(seeded.get("/api/sim/scenarios"))
    assert sc["count"] >= 10 and {"id", "name", "stages"} <= set(sc["scenarios"][0])


def test_sim_run_busy_unknown_stop(client):
    err(client.post("/api/sim/scenarios/nope/run", json={"speed": 1}), 404)
    r = ok(client.post("/api/sim/scenarios/c2_beacon/run", json={"speed": 1}))
    assert set(r) >= {"run_id", "scenario_id", "speed", "started_at", "stages_total", "duration_s",
                      "expected_detections"}
    try:
        err(client.post("/api/sim/scenarios/port_scan/run", json={"speed": 1}), 409)
        assert ok(client.get("/api/sim/status"))["scenario"]["id"] == "c2_beacon"
    finally:
        st = ok(client.post("/api/sim/stop"))
    assert st["scenario"] is None
    err(client.post("/api/sim/scenarios/port_scan/run", json={"speed": "fast"}), 400)


def test_sim_run_to_completion_over_api(client):
    ok(client.post("/api/sim/scenarios/port_scan/run", json={"speed": 50}))
    deadline = time.time() + 20
    while time.time() < deadline and ok(client.get("/api/sim/status"))["scenario"]:
        time.sleep(0.1)
    lr = ok(client.get("/api/sim/status"))["last_run"]
    assert lr and lr["result"] == "completed" and lr["missing"] == [], lr
    assert ok(client.get("/api/alerts"))["count"] > 0


def test_baseline_toggle(client):
    b = ok(client.post("/api/sim/baseline", json={"enabled": True, "rate": 50}))["baseline"]
    assert b["enabled"] and b["rate"] == 50
    time.sleep(0.5)
    b = ok(client.post("/api/sim/baseline", json={"enabled": False}))["baseline"]
    assert b["enabled"] is False
    err(client.post("/api/sim/baseline", json={"enabled": "yes"}), 400)
    b = client.post("/api/sim/baseline", json={"enabled": True, "rate": 100000})
    assert b.status_code == 400 or b.json()["baseline"]["rate"] <= 500  # out-of-range rate is clamped
    client.post("/api/sim/baseline", json={"enabled": False})


def test_reset_clears_data(seeded):
    assert ok(seeded.get("/api/alerts"))["count"] > 0
    r = ok(seeded.post("/api/system/reset"))
    assert r["ok"] and "epoch" in r
    seeded.app.state.rt.engine.flush()
    assert ok(seeded.get("/api/alerts"))["count"] == 0
    assert ok(seeded.get("/api/incidents"))["count"] == 0
    assert ok(seeded.get("/api/stats"))["alerts_total"] == 0


def test_report_json_and_html_escaping(client):
    rt = client.app.state.rt
    evil = '<script>alert(1)</script><img src=x onerror=alert(2)>'
    rt.engine.ingest_event({"ts": time.time(), "source": "router", "category": "dhcp", "action": "lease",
                            "message": "lease", "data": {"ip": "192.168.1.99", "mac": "02:00:00:00:00:99",
                                                         "hostname": evil}})
    rt.engine.process_packet({"timestamp": time.time(), "src_ip": "192.168.1.99", "dst_ip": "185.220.101.1",
                              "src_port": 50000, "dst_port": 443, "protocol": "TCP", "pkt_size": 60,
                              "tcp_flags": "S", "src_mac": "02:00:00:00:00:99"})
    rt.engine.flush()
    j = ok(client.get("/api/report?format=json"))
    assert set(j) >= {"generated_at", "risk", "summary", "kpis", "incidents", "top_alerts", "next_steps"}
    r = client.get("/api/report")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    html = r.text
    assert html.lstrip().lower().startswith("<!doctype html>")
    assert evil not in html
    assert "<script" not in html.lower() and "<img" not in html.lower()
    assert "&lt;script&gt;" in html and "&lt;img" in html
    assert "default-src 'none'" in r.headers.get("content-security-policy", "")
    d = client.get("/api/report?download=1")
    assert "attachment" in d.headers.get("content-disposition", "")


def test_config_has_no_secrets(client):
    c = ok(client.get("/api/config"))
    blob = json.dumps(c).lower()
    assert "your-app-password" not in blob and "password_hash" not in blob and "session_secret" not in blob
    assert "network" in c
    assert "email" in ok(client.get("/api/notifications"))


@pytest.mark.parametrize("path", ["/alerts", "/traffic", "/threats", "/devices", "/behavioral", "/history",
                                  "/breakdown"])
def test_legacy_endpoints(seeded, path):
    r = seeded.get(path)
    assert r.status_code == 200, r.text[:200]
    body = r.json()
    key = {"/alerts": "alerts", "/threats": "threats", "/devices": "devices", "/behavioral": "profiles",
           "/history": "alerts", "/breakdown": "breakdown"}.get(path)
    if key:
        assert key in body


def test_pages_and_static(client):
    r = client.get("/")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert client.get("/login", follow_redirects=False).status_code in (200, 302, 303)
    assert client.get("/static/js/api.js").status_code == 200
    assert client.get("/static/does-not-exist.js").status_code == 404
    assert client.get("/api/does-not-exist").status_code == 404


def test_security_headers(client):
    r = client.get("/api/stats")
    assert r.headers.get("x-frame-options") == "DENY"
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert "no-store" in r.headers.get("cache-control", "")
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}


def test_cross_origin_post_blocked(client):
    err(client.post("/api/system/reset", headers={"origin": "http://evil.example"}), 403)
    err(client.post("/api/ips/198.51.100.7/block", json={}, headers={"origin": "null"}), 403)
    assert client.post("/api/rules/reload", headers={"origin": "http://testserver"}).status_code == 200
    # a cross-origin GET with credentials gets no CORS grant
    r = client.get("/api/stats", headers={"origin": "http://evil.example"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}


def test_host_allow_list(client):
    err(client.get("/api/stats", headers={"host": "evil.example"}), 400)
    for h in ("127.0.0.1:8000", "localhost:8000", "[::1]:8000", "192.168.1.5"):
        assert client.get("/api/stats", headers={"host": h}).status_code == 200, h


def test_pcap_import_export_and_413(make_client):
    c = make_client(pcap={"max_upload_mb": 1})
    rt = c.app.state.rt
    rt.sim.run_baseline_burst(200, rate=8.0)
    rt.engine.flush()
    r = c.get("/pcap/export")
    assert r.status_code == 200 and r.content[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")
    n = int(r.headers["x-packet-count"])
    assert n > 0
    imp = ok(c.post("/pcap/import", files={"file": ("cap.pcap", r.content, "application/vnd.tcpdump.pcap")}))
    assert imp["packets_processed"] == n
    imp = ok(c.post("/api/pcap/import", content=r.content, headers={"content-type": "application/octet-stream"}))
    assert imp["packets_processed"] == n
    big = b"\xd4\xc3\xb2\xa1" + b"\0" * (2 * 1024 * 1024)
    err(c.post("/pcap/import", files={"file": ("big.pcap", big)}), 413)
    err(c.post("/api/pcap/import", content=big, headers={"content-type": "application/octet-stream"}), 413)
    err(c.post("/pcap/import", files={"file": ("x.pcap", b"hello world")}), 400)
    err(c.post("/api/pcap/import", content=b"", headers={"content-type": "application/octet-stream"}), 400)
    err(c.get("/pcap/export?from_ts=1&to_ts=2"), 404)


def test_live_mode_sim_endpoints_409(make_client):
    c = make_client(network={"simulate": False, "interface": "hgnonexist0"})
    h = ok(c.get("/api/health"))
    assert h["mode"] == "live"
    err(c.post("/api/sim/scenarios/port_scan/run", json={"speed": 1}), 409)
    st = ok(c.get("/api/sim/status"))
    assert st["scenario"] is None
    assert ok(c.get("/api/topology"))["source"] == "inventory"
    ev = ok(c.get("/api/events?q=action:capture_error"))
    assert ev["total"] >= 1


# BUG-5 regression (an id larger than SQLite INTEGER used to raise OverflowError → HTTP 500)
@pytest.mark.parametrize("path", ["/api/alerts/99999999999999999999999", "/api/incidents/99999999999999999999999",
                                  "/api/alerts/9223372036854775808", "/api/alerts/0", "/api/incidents/-1"])
def test_huge_ids_are_not_500(make_client, path):
    from fastapi.testclient import TestClient
    c = make_client()
    raw = TestClient(c.app, raise_server_exceptions=False)
    assert raw.get(path).status_code in (400, 404)
    if path.startswith("/api/incidents/"):
        assert raw.post(path, json={"note": "x"}).status_code in (400, 404)


def test_no_500_on_odd_queries(client):
    from fastapi.testclient import TestClient
    raw = TestClient(client.app, raise_server_exceptions=False)
    for u in ["/api/events?q=%00", "/api/events?q=severity>=bogus", "/api/events?q=port>abc",
              '/api/events?q="unterminated', "/api/events?q=-", "/api/events?q=ip:", "/api/events?q=:::",
              "/api/events?to_ts=1e400", "/api/alerts/0", "/api/alerts/-1", "/api/ips/::", "/api/ips/0.0.0.0",
              "/api/traffic/series?seconds=3600&bucket=1", "/history?from=abc", "/threats?limit=abc"]:
        r = raw.get(u)
        assert r.status_code < 500, (u, r.status_code, r.text[:200])
        assert "json" in r.headers.get("content-type", ""), u


def test_block_from_incident_adds_response_to_timeline(seeded):
    incs = ok(seeded.get("/api/incidents"))["incidents"]
    inc = next(i for i in incs if i["primary_ip"] and not i["primary_ip"].startswith("192.168."))
    ok(seeded.post(f"/api/ips/{inc['primary_ip']}/block", json={"reason": "from incident"}))
    after = ok(seeded.get(f"/api/incidents/{inc['id']}"))
    assert any(t["kind"] == "response" and "blocked" in t["text"] for t in after["timeline"])
    r = ok(seeded.post(f"/api/incidents/{inc['id']}", json={"status": "contained"}))
    assert r["incident"]["status"] == "contained"
    assert inc["id"] not in {i["id"] for i in ok(seeded.get("/api/incidents?status=open"))["incidents"]}
