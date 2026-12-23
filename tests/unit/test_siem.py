import time

import pytest

from engine.siem import parse_query


@pytest.fixture
def seeded(engine):
    now = time.time()
    evs = [
        dict(source="router", category="dhcp", action="lease", severity="info", src_ip="192.168.1.1",
             dst_ip="192.168.1.20", message="DHCPACK 192.168.1.20 aa:bb:cc:00:00:20 nas", tags=["dnsmasq"]),
        dict(source="syslog", category="auth", action="login_failed", severity="medium", src_ip="203.0.113.9",
             dst_ip="192.168.1.20", dst_port=22, protocol="TCP", message="Failed password for root from 203.0.113.9",
             tags=["sshd", "T1110"]),
        dict(source="router", category="firewall", action="deny", severity="low", src_ip="198.51.100.4",
             dst_ip="192.168.1.30", src_port=5353, dst_port=1900, protocol="UDP", message="iptables DROP UDP"),
        dict(source="detection", category="alert", action="detected", severity="high", src_ip="203.0.113.9",
             dst_ip="192.168.1.20", dst_port=22, message="SSH brute force BRUTE_FORCE detected", tags=["BRUTE_FORCE"]),
        dict(source="system", category="system", action="started", severity="critical", message="disk 100% full_now"),
    ]
    ids = {}
    for i, e in enumerate(evs):
        e["ts"] = now - 100 + i
        ids[e["action"]] = engine.ingest_event(e)["id"]
    return engine, ids


def _ids(engine, q, **kw):
    r = engine.search_events(q=q, limit=1000, **kw)
    assert set(r) >= {"events", "total"}
    return {e["id"] for e in r["events"]}, r["total"]


def test_ingest_event_returns_stored_event_with_id(engine):
    ev = engine.ingest_event({"ts": time.time(), "source": "router", "category": "wifi", "action": "assoc",
                              "message": "  station   joined  ", "severity": "warning", "src_port": "abc"})
    assert isinstance(ev["id"], int)
    assert ev["severity"] == "medium" and ev["message"] == "station joined" and ev["src_port"] is None
    assert set(ev) >= {"id", "ts", "source", "category", "severity", "action", "src_ip", "dst_ip", "src_port",
                       "dst_port", "protocol", "message", "tags", "data"}


@pytest.mark.parametrize("q,expect", [
    ("severity>=high", {"detected", "started"}),
    ("severity:medium", {"login_failed"}),
    ("src_ip:192.168.1.*", {"lease"}),
    ('"DHCPACK"', {"lease"}),
    ("-source:router", {"login_failed", "detected", "started"}),
    ("ip:192.168.1.20 port:22", {"login_failed", "detected"}),
    ("category:dhcp action:lease", {"lease"}),
    ("source:detection BRUTE_FORCE", {"detected"}),
    ("tag:T1110", {"login_failed"}),
    ("port>=1024 protocol:udp", {"deny"}),
    ("CATEGORY:DHCP", {"lease"}),
    ('"Failed password"', {"login_failed"}),
    ("dnsmasq", {"lease"}),                      # free text also matches tags
    ("100%", {"started"}),                       # LIKE wildcards are escaped
    ("full_now", {"started"}),
    ("nosuchfield:abc", set()),                 # unknown prefixes become free text
])
def test_query_language(seeded, q, expect):
    engine, ids = seeded
    got, total = _ids(engine, q)
    want = {ids[a] for a in expect}
    assert want <= got, f"{q!r}: missing {want - got}"
    # nothing else from the seeded set
    assert not ((set(ids.values()) - want) & got), f"{q!r}: unexpected {(set(ids.values()) - want) & got}"


@pytest.mark.xfail(strict=True, reason="BUG-2: negating an IP/port field drops events whose field is NULL "
                                       "(SQL NOT on NULL) — '-ip:X' hides system events that involve no IP")
def test_negated_ip_keeps_events_without_ips(seeded):
    engine, ids = seeded
    got, _ = _ids(engine, "-ip:192.168.1.20")
    assert ids["started"] in got


def test_injection_is_inert(seeded):
    engine, ids = seeded
    got, _ = _ids(engine, "' OR 1=1 --")
    assert not (set(ids.values()) & got)
    got, _ = _ids(engine, 'src_ip:"1\' OR \'1\'=\'1"')
    assert not got


def test_filters_time_and_paging(seeded):
    engine, ids = seeded
    got, _ = _ids(engine, "", source="router,syslog")
    assert {ids["lease"], ids["login_failed"], ids["deny"]} <= got and ids["detected"] not in got
    got, _ = _ids(engine, "", severity="high+")
    assert got >= {ids["detected"], ids["started"]} and ids["deny"] not in got
    now = time.time()
    got, _ = _ids(engine, "", from_ts=now - 98.5, to_ts=now - 97.5)
    assert got == {ids["deny"]}
    p1 = engine.search_events(q="", limit=2, offset=0)
    p2 = engine.search_events(q="", limit=2, offset=2)
    assert p1["total"] == p2["total"] >= 5
    assert not ({e["id"] for e in p1["events"]} & {e["id"] for e in p2["events"]})
    ts = [e["ts"] for e in p1["events"]]
    assert ts == sorted(ts, reverse=True)


def test_parse_query_shapes():
    assert parse_query("") == ([], [])
    clauses, params = parse_query("severity>=high -source:router")
    assert len(clauses) == 2 and clauses[1].startswith("NOT")
    clauses, params = parse_query("port:abc")
    assert clauses == ["(1=0 OR 1=0)"] or all("1=0" in c for c in clauses)


def test_derived_router_brute_force_from_events(engine):
    now = time.time()
    for i in range(6):
        engine.ingest_event({"ts": now + i, "source": "router", "category": "auth", "action": "login_failed",
                             "message": "bad admin password", "src_ip": "203.0.113.77", "dst_ip": "192.168.1.1",
                             "data": {"service": "web_admin", "user": "admin"}})
    engine.ingest_event({"ts": now + 7, "source": "router", "category": "auth", "action": "login_success",
                         "message": "admin logged in", "src_ip": "203.0.113.77", "dst_ip": "192.168.1.1",
                         "data": {"service": "web_admin"}})
    engine.flush()
    al = [a for a in engine.get_recent_alerts(50) if a["threat_type"] == "ROUTER_BRUTE_FORCE"]
    assert al and max(a["score"] for a in al) >= 95
    # each alert also writes a detection event
    got = engine.search_events(q="source:detection")
    assert got["total"] >= 1


def test_upnp_event_derives_alert(engine):
    engine.ingest_event({"ts": time.time(), "source": "router", "category": "nat", "action": "upnp_add",
                         "message": "UPnP mapping 2323 → 192.168.1.40:23",
                         "data": {"external_port": 2323, "internal_ip": "192.168.1.40", "internal_port": 23}})
    engine.flush()
    al = [a for a in engine.get_recent_alerts(10) if a["threat_type"] == "UPNP_PORT_OPENED"]
    assert al and al[0]["score"] >= 85
