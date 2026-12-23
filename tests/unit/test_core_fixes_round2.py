"""Regression tests for the core-detection fix round 2 (reviewer R-n / QA BUG-n).

All traffic is synthetic (RFC 5737 / RFC 1918 / documentation IPv6), every engine
uses a temp DB, blocklist feeds are off.
"""
import sqlite3
import time

import pytest

from engine.behavioral import BehavioralAnalyzer
from engine.blocklist import Blocklist, is_shared_hosting
from engine.blocklist_updater import BlocklistUpdater
from engine.dpi import DPIEngine
from engine.netutil import NetClassifier
from engine.storage import Storage
from tests.conftest import alerts_of, build_config, detected_types, pkt

LIVE = {"network": {"simulate": False, "home_networks": ["192.168.1.0/24"], "gateway": "192.168.1.1"},
        "device_tracking": {"enabled": False}}


def arp(src_ip, src_mac, dst_ip="192.168.1.255", ts=None):
    return {"timestamp": ts or time.time(), "src_ip": src_ip, "dst_ip": dst_ip, "src_port": 0, "dst_port": 0,
            "protocol": "ARP", "pkt_size": 42, "src_mac": src_mac, "dst_mac": "ff:ff:ff:ff:ff:ff",
            "arp_op": "is-at"}


def asset(engine, ip):
    return next((a for a in engine.get_ip_table() if a["ip"] == ip), None)


# ------------------------------------------------------------------ R-3
def test_r3_spoofed_foreign_subnet_flood_is_capped(make_engine):
    eng = make_engine(inventory={"max_foreign_assets": 100})
    eng.end_learning()
    t0 = time.time()
    for i in range(1500):        # 1,500 spoofed 10.x sources, ~1,500 different /24s, no MAC
        src = f"10.{i // 250}.{i % 250}.{1 + i % 200}"
        eng.process_packet(pkt(src, "192.168.1.20", dport=80, ts=t0 + i * 0.01))
    al = [a for a in alerts_of(eng) if a["threat_type"] == "UNEXPECTED_SUBNET"]
    assert 1 <= len(al) <= 6, len(al)                  # capped at 6 per minute
    st = eng.get_live_stats()
    assert st["assets_foreign_private"] <= 200          # hard ceiling 2× max_foreign_assets
    eng._inventory.evict()
    assert eng.get_live_stats()["assets_foreign_private"] <= 100
    subnet_incs = [i for i in eng.get_incidents(limit=1000) if "UNEXPECTED_SUBNET" in i["threat_types"]]
    assert 1 <= len(subnet_incs) <= 6
    fp = [a for a in eng.get_ip_table() if a["zone"] == "foreign_private"]
    assert fp and all("unexpected_subnet" in a["flags"] for a in fp)


def test_r3_unexpected_subnet_keyed_per_mac_and_per_24(make_engine):
    eng = make_engine()
    eng.end_learning()
    t0 = time.time()
    # one device (one MAC) hopping across many foreign addresses → one alert
    for i in range(50):
        eng.process_packet(pkt(f"10.9.{i}.5", "192.168.1.20", dport=445, ts=t0 + i, src_mac="b8:27:eb:00:00:99"))
    # many addresses in one /24 without MAC → one alert
    for i in range(50):
        eng.process_packet(pkt(f"172.16.5.{i + 1}", "192.168.1.20", dport=445, ts=t0 + 100 + i * 0.1))
    al = [a for a in alerts_of(eng) if a["threat_type"] == "UNEXPECTED_SUBNET"]
    assert len(al) == 2, [(a["src_ip"], a["description"]) for a in al]
    a = asset(eng, "10.9.0.5")
    assert a["zone"] == "foreign_private" and a["role"] == "device"


def test_r3_incident_index_and_eviction(engine):
    inc_mgr = engine._incidents
    t0 = time.time()
    for i in range(20):
        engine.process_packet(pkt(f"203.0.113.{10 + i}", "192.168.1.20", dport=3389, ts=t0 + i))
    engine.flush()
    incs = engine.get_incidents(limit=100)
    assert len(incs) == 20 and all(f"203.0.113.{10 + i}" in inc_mgr._by_key for i in range(20))
    for inc in incs:
        engine.update_incident(inc["id"], status="resolved")
    assert not inc_mgr._by_key                       # closed incidents leave the key index
    inc_mgr.max_closed = 5
    assert inc_mgr.evict() == 15
    assert len(engine.get_incidents(limit=100)) == 5
    assert engine.get_incident(incs[-1]["id"]) is not None   # still readable from the DB


# ------------------------------------------------------------------ R-4
def test_r4_ipv6_link_local_multicast_is_local():
    net = NetClassifier(["192.168.1.0/24"], "192.168.1.1")
    assert net.direction("fe80::1c2b:3aff:fe11:2233", "ff02::c") == "internal"
    assert net.direction("fd12:3456:789a::5", "192.168.1.20") == "internal"
    assert net.direction("10.1.2.3", "192.168.1.20") == "internal"
    assert net.direction("2001:db8::66", "192.168.1.20") == "inbound"
    assert net.direction("203.0.113.5", "192.168.1.20") == "inbound"
    assert net.is_special("fe80::1") and net.is_special("ff02::c") and net.is_special("fd00::1")
    assert net.is_special("169.254.10.10")
    assert net.zone("10.1.2.3") == "foreign_private" and not net.is_routable_wan("10.1.2.3")
    assert net.is_routable_wan("2001:db8::66")


def test_r4_ipv6_home_prefix_is_lan():
    net = NetClassifier(["192.168.1.0/24", "fd12:3456:789a::/64", "2001:db8:aa::/64"], "192.168.1.1")
    assert net.is_lan("fd12:3456:789a::5") and not net.is_special("fd12:3456:789a::5")
    assert net.is_lan("2001:db8:aa::10")
    assert net.direction("2001:db8:aa::10", "2001:db8:ffff::1") == "outbound"
    assert net.direction("2001:db8:ffff::1", "2001:db8:aa::10") == "inbound"


def test_r4_ssdp_over_ipv6_raises_nothing(engine):
    t0 = time.time()
    for i in range(10):
        for dev in ("fe80::1c2b:3aff:fe11:2233", "fe80::aa:bbff:fecc:ddee"):
            engine.process_packet(pkt(dev, "ff02::c", sport=50123, dport=1900, proto="UDP", size=200,
                                      ts=t0 + i * 65, src_mac="aa:bb:cc:00:00:01"))
    assert alerts_of(engine) == []


# ------------------------------------------------------------------ R-6
def _beacons(engine_or_ba, src, dst, dport, proto, n, interval, t0, sport=None, flags="S"):
    out = []
    for i in range(n):
        p = pkt(src, dst, sport=sport or 40000 + i, dport=dport, proto=proto, size=74, flags=flags,
                ts=t0 + i * interval)
        if isinstance(engine_or_ba, BehavioralAnalyzer):
            out += engine_or_ba.analyze(p, p["timestamp"], "outbound")
        else:
            engine_or_ba.process_packet(p)
    return out


@pytest.mark.parametrize("port", [51820, 1194, 500, 4500, 41641, 123])
def test_r6_vpn_keepalives_are_not_beacons(port):
    ba = BehavioralAnalyzer({}, NetClassifier())
    sigs = _beacons(ba, "192.168.1.20", "198.51.100.7", port, "UDP", 30, 25.0, 1000.0, sport=port)
    assert not [s for s in sigs if s.type == "C2_BEACONING"]


def test_r6_https_needs_more_intervals():
    ba = BehavioralAnalyzer({}, NetClassifier())
    sigs = _beacons(ba, "192.168.1.30", "203.0.113.80", 443, "TCP", 12, 30.0, 1000.0)   # 11 intervals
    assert not [s for s in sigs if s.type == "C2_BEACONING"]
    sigs = _beacons(ba, "192.168.1.30", "203.0.113.80", 443, "TCP", 2, 30.0, 1000.0 + 12 * 30.0)
    assert [s for s in sigs if s.type == "C2_BEACONING"]                                  # 13 intervals
    ba2 = BehavioralAnalyzer({}, NetClassifier())
    sigs = _beacons(ba2, "192.168.1.40", "198.51.100.66", 8443, "TCP", 8, 30.0, 1000.0)    # other port: 6 is enough
    assert [s for s in sigs if s.type == "C2_BEACONING"]


def test_r6_beacon_min_intervals_is_not_raised():
    ba = BehavioralAnalyzer({"behavioral": {"beacon_min_intervals": 5}}, NetClassifier())
    assert ba.beacon_min == 5
    assert BehavioralAnalyzer({"behavioral": {"beacon_min_intervals": 1}}, NetClassifier()).beacon_min == 3


def test_r6_repeated_beacon_alerts_back_off(engine):
    t0 = time.time() - 20000
    dst = "198.18.7.7"
    # one hour of check-ins every 30 s: first alert after 6 intervals, the next 15 min later,
    # then the back-off grows to 1 h (it used to be one alert every 60 s → ~60 alerts)
    _beacons(engine, "192.168.1.40", dst, 8443, "TCP", 120, 30.0, t0)
    when = sorted(a["timestamp"] - t0 for a in alerts_of(engine) if a["threat_type"] == "C2_BEACONING")
    assert len(when) == 2 and 880 <= when[1] - when[0] <= 960, when
    _beacons(engine, "192.168.1.40", dst, 8443, "TCP", 40, 30.0, t0 + 3600)
    when2 = sorted(a["timestamp"] - t0 for a in alerts_of(engine) if a["threat_type"] == "C2_BEACONING")
    assert len(when2) == 3 and when2[2] - when2[1] >= 3600, when2


# ------------------------------------------------------------------ R-12
def test_r12_wifi_extender_one_mac_many_ips_is_not_an_alert(engine):
    t0 = time.time()
    for i, ip in enumerate(("192.168.1.40", "192.168.1.41", "192.168.1.42", "192.168.1.43")):
        engine.process_packet(arp(ip, "50:c7:bf:aa:aa:aa", "192.168.1.1", ts=t0 + i))
    assert "ARP_SPOOFING" not in {a["threat_type"] for a in alerts_of(engine)}   # contributes only
    sigs = engine._inventory._arp(arp("192.168.1.44", "50:c7:bf:aa:aa:aa", ts=t0 + 5), t0 + 5)
    assert sigs and sigs[0].type == "ARP_SPOOFING" and sigs[0].score < 70


def test_r12_multi_claim_with_gateway_rebind_is_high(engine):
    t0 = time.time()
    engine.process_packet(arp("192.168.1.1", "f4:f2:6d:10:00:01", ts=t0))
    engine.process_packet(arp("192.168.1.1", "de:ad:be:ef:00:66", ts=t0 + 1))    # gateway rebind → 97
    for i, ip in enumerate(("192.168.1.40", "192.168.1.41", "192.168.1.42")):
        engine.process_packet(arp(ip, "de:ad:be:ef:00:66", ts=t0 + 70 + i))
    sp = [a for a in alerts_of(engine) if a["threat_type"] == "ARP_SPOOFING"]
    assert sp and max(a["score"] for a in sp) >= 95
    sigs = engine._inventory._arp(arp("192.168.1.43", "de:ad:be:ef:00:66", ts=t0 + 75), t0 + 75)
    assert sigs and sigs[0].score >= 85


def test_r12_bridge_flag_skips_rule(engine):
    t0 = time.time()
    engine.process_packet(arp("192.168.1.40", "50:c7:bf:aa:aa:bb", ts=t0))
    a = engine.set_asset_flag("192.168.1.40", "bridge", True)
    assert "bridge" in a["flags"]
    for i, ip in enumerate(("192.168.1.41", "192.168.1.42", "192.168.1.43")):
        assert engine._inventory._arp(arp(ip, "50:c7:bf:aa:aa:bb", ts=t0 + 1 + i), t0 + 1 + i) == []
    with pytest.raises(ValueError):
        engine.set_asset_flag("192.168.1.40", "trusted", True)
    assert "bridge" not in engine.set_asset_flag("192.168.1.40", "bridge", False)["flags"]


# ------------------------------------------------------------------ R-2 / R-16 / R-9
def test_r2_live_engine_on_simulation_db_starts_clean(tmp_path):
    from engine.threat_engine import ThreatEngine
    from simulation import SimulationController
    cfg = build_config(tmp_path)
    eng = ThreatEngine(cfg)
    sim = SimulationController(eng, cfg)
    sim.run_scenario_fast("port_scan")
    eng.flush()
    assert eng.get_router_leases() and eng._storage.get_state("data_mode") == "simulation"
    sim.shutdown()
    eng.shutdown()
    live = build_config(tmp_path, **LIVE)
    e2 = ThreatEngine(live)
    try:
        assert e2.data_mode_mismatch is True
        assert e2.get_ip_table() == [] and e2.get_router_leases() == []
        assert "192.168.1.1" not in e2._inventory.arp_bindings        # no simulated gateway MAC
        assert e2.get_live_stats()["data_mode_mismatch"] is True
        ev = e2.search_events(q="action:data_mode_mismatch")["events"]
        assert ev
        # a router ARP reply in live mode is learned, not "spoofing"
        e2.process_packet(arp("192.168.1.1", "f4:f2:6d:12:34:56", "192.168.1.50"))
        assert "ARP_SPOOFING" not in detected_types(alerts_of(e2))
    finally:
        e2.shutdown()
    e3 = ThreatEngine(live)
    try:
        assert e3.data_mode_mismatch is False
    finally:
        e3.shutdown()


def test_r2_simulator_sourced_rows_are_skipped_in_live_mode(tmp_path):
    from engine.threat_engine import ThreatEngine
    live = build_config(tmp_path, **LIVE)
    e = ThreatEngine(live)
    e.process_packet(pkt("192.168.1.20", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:20"))
    e.process_packet(pkt("192.168.1.21", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:21", sim=True))
    e.ingest_event({"source": "router", "category": "dhcp", "action": "lease", "tags": ["simulation"],
                    "data": {"ip": "192.168.1.22", "mac": "10:00:00:00:00:22", "hostname": "simbox"}})
    e.shutdown()
    e2 = ThreatEngine(live)
    try:
        ips = {a["ip"] for a in e2.get_ip_table()}
        assert "192.168.1.20" in ips and "192.168.1.21" not in ips and "192.168.1.22" not in ips
        assert e2.get_router_leases() == []
    finally:
        e2.shutdown()


def test_r16_learning_survives_restart_and_relearn(tmp_path):
    from engine.threat_engine import ThreatEngine
    cfg = build_config(tmp_path, inventory={"learning_period_seconds": 300}, **LIVE)
    e = ThreatEngine(cfg)
    assert e.get_live_stats()["learning"] is True
    e.process_packet(pkt("192.168.1.20", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:20"))
    e.end_learning()
    e.shutdown()
    e2 = ThreatEngine(cfg)
    try:
        assert e2.get_live_stats()["learning"] is False            # populated DB: no second learning period
        e2.process_packet(pkt("192.168.1.77", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:77"))
        assert "NEW_DEVICE" in detected_types(alerts_of(e2))
        r = e2.relearn()
        assert r["learning"] is True and r["learning_remaining_s"] > 290
        assert e2._storage.get_state("learning_done") is False
        e2.process_packet(pkt("192.168.1.78", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:78"))
        assert asset(e2, "192.168.1.78")["expected"] is True
    finally:
        e2.shutdown()


def test_r9_wan_persistence_and_eviction(tmp_path, make_engine):
    eng = make_engine(inventory={"max_wan_assets": 50})
    eng.end_learning()
    t0 = time.time()
    for i in range(200):
        eng.process_packet(pkt("192.168.1.20", f"198.18.{i // 250}.{i % 250 + 1}", dport=443, ts=t0 + i))
    eng.process_packet(pkt("203.0.113.200", "192.168.1.20", dport=3389, ts=t0 + 300))   # WAN asset with an alert
    inv = eng._inventory
    eng._storage.save_assets(inv.dirty_snapshot())
    rows = {r["ip"] for r in eng._storage.query("SELECT ip FROM assets")}
    assert "192.168.1.20" in rows and "203.0.113.200" in rows
    # boring WAN hosts are not persisted (198.18.0.1 took part in the NEW_DEVICE alert, so it may be)
    assert sum(ip.startswith("198.18.") for ip in rows) <= 1, rows
    assert inv.evict() >= 50          # at most 2× the cap were created between eviction passes
    assert eng.get_live_stats()["assets_wan"] <= 50
    assert asset(eng, "203.0.113.200") is not None                        # the interesting one stays
    gone = inv.take_evicted()
    assert gone and inv.take_evicted() == []
    eng._storage.save_assets({gone[0]: {"ip": gone[0]}})
    eng._storage.delete_assets(gone)
    assert not eng._storage.query("SELECT ip FROM assets WHERE ip=?", (gone[0],))


def test_r9_table_limit_and_profile_cap(make_engine):
    eng = make_engine(behavioral={"max_profiles": 100})
    eng.end_learning()
    t0 = time.time()
    for i in range(300):
        eng.process_packet(pkt("192.168.1.20", f"198.18.0.{i % 250 + 1}" if i < 250 else f"198.18.1.{i - 249}",
                               dport=443, size=100 + i, ts=t0 + i * 0.01))
        eng.process_packet(pkt(f"198.19.{i // 250}.{i % 250 + 1}", "192.168.1.30", dport=80, ts=t0 + i * 0.01))
    top = eng.get_ip_table(limit=10)
    zones = [a["zone"] for a in top]
    assert zones.count("wan") == 10 and "lan" in zones and zones[0] == "lan"
    assert len(eng.get_ip_table()) > len(top)
    ba = eng._behavioral_engine
    assert len(ba._profiles) <= 200
    ba.cleanup(t0 + 10)
    assert len(ba._profiles) <= 100


# ------------------------------------------------------------------ R-5
def test_r5_urlhaus_hostnames_never_become_domain_blocks(monkeypatch):
    bl = Blocklist()
    up = BlocklistUpdater({"blocklist": {"auto_update": False}}, bl)

    class Resp:
        text = "\n".join(["# urlhaus", "https://github.com/someone/repo/releases/download/x.exe",
                          "http://cdn.discordapp.com/attachments/1/2/a.zip", "http://evil-site.example/x.sh",
                          "http://198.51.100.99:8080/bins/mirai.arm", "http://[2001:db8::99]/x"])

        def raise_for_status(self):
            pass

    import requests
    monkeypatch.setattr(requests, "get", lambda url, timeout=None: Resp())
    n = up._fetch({"url": "x", "kind": "url", "comment": "#"})
    assert n == 2 and bl.match_ip("198.51.100.99") and bl.match_ip("2001:db8::99")
    assert not bl.domains


def test_r5_shared_hosting_allowlist():
    assert is_shared_hosting("raw.githubusercontent.com") and is_shared_hosting("drive.google.com")
    assert is_shared_hosting("x.s3.amazonaws.com") and is_shared_hosting("d1.cloudfront.net")
    assert not is_shared_hosting("evil-github.com") and not is_shared_hosting("evil.example")
    bl = Blocklist()
    assert not bl.add_domain("github.com") and not bl.add_domain("docs.google.com")
    assert bl.add_domain("evil.example")
    assert bl.add_domain("github.com", allow_shared=True)        # the user's own blocklist file may


# ------------------------------------------------------------------ R-11 / R-23 / BUG-3 / pcap
def test_r11_purge_uses_insertion_time_in_chunks(tmp_path):
    st = Storage(str(tmp_path / "p.db"))
    try:
        old = time.time() - 90 * 86400
        for i in range(12):               # old *packet* time (an imported PCAP), inserted now
            st.enqueue_packet({"timestamp": old + i, "src_ip": "192.168.1.20", "dst_ip": "198.51.100.1"})
        st.flush()
        assert st.purge(30)["packets"] == 0
        # rows inserted long ago (insertion time) are purged
        st.execute("UPDATE packets SET created_at=? WHERE id <= 7", (old,))
        st.CHUNK = 3
        assert st.purge(30)["packets"] == 7
        assert st.scalar("SELECT COUNT(*) FROM packets") == 5
        # legacy rows without created_at fall back to the packet timestamp
        st.execute("UPDATE packets SET created_at=NULL")
        assert st.purge(30)["packets"] == 5
    finally:
        st.close()


def test_r23_storage_cap(tmp_path):
    st = Storage(str(tmp_path / "c.db"))
    try:
        for i in range(100):
            st.enqueue_packet({"timestamp": time.time(), "src_ip": "192.168.1.20", "dst_ip": "198.51.100.1"})
        st.flush()
        st.CHUNK = 7
        assert st.enforce_caps({"packets": 40}) == {"packets": 60}
        assert st.scalar("SELECT COUNT(*) FROM packets") == 40
        assert st.scalar("SELECT MIN(id) FROM packets") == 61
        assert st.enforce_caps({"packets": 40, "events": 0}) == {}
    finally:
        st.close()


def test_pcap_packets_do_not_learn_devices_or_rebind_arp(engine):
    t0 = time.time()
    engine.process_packet(arp("192.168.1.1", "f4:f2:6d:10:00:01", ts=t0))
    engine.process_packet(dict(arp("192.168.1.1", "de:ad:be:ef:00:01", ts=t0 + 1), source="pcap"))
    engine.process_packet(dict(arp("192.168.1.1", "de:ad:be:ef:00:02", ts=t0 + 2), source="pcap"))
    assert engine._inventory.arp_bindings["192.168.1.1"][0] == "f4:f2:6d:10:00:01"
    engine.process_packet(dict(pkt("192.168.1.99", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:99"),
                               source="pcap"))
    al = alerts_of(engine)
    assert "NEW_DEVICE" not in detected_types(al)
    a = asset(engine, "192.168.1.99")
    assert a is not None and "unexpected" not in a["flags"] and "learned" not in a["flags"]


# ------------------------------------------------------------------ BUG-5 / BUG-6
def test_bug5_huge_ids_return_none(engine):
    for big in (10 ** 30, -(10 ** 30), 2 ** 63, -1):
        assert engine.get_alert(big) is None
        assert engine.get_incident(big) is None
    assert engine.update_incident(10 ** 30, status="resolved") is None


def test_bug6_exfil_size_threshold_and_port_whitelist():
    d = DPIEngine({"dpi": {"exfil_size_threshold": 5000, "exfil_port_whitelist": [443]}})
    big = pkt("192.168.1.20", "198.51.100.9", dport=9999, size=9000)
    sigs = d.inspect(big, big["timestamp"], "outbound")
    assert sigs and sigs[0].type == "DATA_EXFILTRATION" and sigs[0].score < 70
    web = pkt("192.168.1.20", "198.51.100.9", dport=443, size=9000)
    assert d.inspect(web, web["timestamp"], "outbound") == []
    small = pkt("192.168.1.20", "198.51.100.9", dport=9999, size=1400)
    assert d.inspect(small, small["timestamp"], "outbound") == []


def test_mark_notified_sets_flag(engine):
    """Manager integration: notifier on_delivered → engine.mark_notified."""
    from simulation.controller import SimulationController  # noqa: F401  (ensures package import works)
    alert_id = engine._storage.insert("alerts", {"timestamp": 1.0, "threat_type": "PORT_SCAN", "severity": "LOW",
                                                 "src_ip": "203.0.113.9", "dst_ip": "192.168.1.10",
                                                 "description": "t", "score": 10, "notified": 0})
    assert engine.mark_notified(alert_id) is True
    assert engine._storage.scalar("SELECT notified FROM alerts WHERE id=?", (alert_id,)) == 1
    assert engine.mark_notified(10**30) is False
    assert engine.mark_notified("x") is False
