import time

import pytest

from engine.inventory import Inventory
from engine.netutil import NetClassifier
from tests.conftest import alerts_of, detected_types, pkt

NET = NetClassifier(["192.168.1.0/24"], "192.168.1.1")
GW_MAC = "aa:00:00:00:00:01"


def arp(src_ip, src_mac, dst_ip="192.168.1.255", op="is-at", ts=None):
    return {"timestamp": ts or time.time(), "src_ip": src_ip, "dst_ip": dst_ip, "src_port": 0, "dst_port": 0,
            "protocol": "ARP", "pkt_size": 42, "src_mac": src_mac, "dst_mac": "ff:ff:ff:ff:ff:ff", "arp_op": op}


def asset(engine, ip):
    return next((a for a in engine.get_ip_table() if a["ip"] == ip), None)


def test_learning_period_learns_devices_then_new_device_alerts(make_engine):
    eng = make_engine(inventory={"learning_period_seconds": 300})
    assert eng.get_live_stats().get("learning") in (True, None)
    eng.process_packet(pkt("192.168.1.40", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:40"))
    a = asset(eng, "192.168.1.40")
    assert a["expected"] is True and "learned" in a["flags"]
    assert "NEW_DEVICE" not in detected_types(alerts_of(eng))
    eng.end_learning()
    eng.process_packet(pkt("192.168.1.77", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:77"))
    al = alerts_of(eng)
    assert "NEW_DEVICE" in detected_types(al)
    a = asset(eng, "192.168.1.77")
    assert a["expected"] is False and a["status"] in ("new", "suspicious") and "unexpected" in a["flags"]


def test_known_devices_from_config_are_expected(make_engine):
    eng = make_engine(known_devices=[{"ip": "192.168.1.88", "mac": "10:00:00:00:00:88", "name": "tv", "type": "tv"}])
    eng.end_learning()
    eng.process_packet(pkt("192.168.1.88", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:88"))
    assert "NEW_DEVICE" not in detected_types(alerts_of(eng))
    a = asset(eng, "192.168.1.88")
    assert a["expected"] and a["hostname"] == "tv"


def test_dhcp_lease_makes_device_expected(engine):
    engine.ingest_event({"ts": time.time(), "source": "router", "category": "dhcp", "action": "lease",
                         "message": "DHCPACK 192.168.1.60", "data": {"ip": "192.168.1.60", "mac": "10:00:00:00:00:60",
                                                                     "hostname": "phone"}})
    engine.process_packet(pkt("192.168.1.60", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:60"))
    assert "NEW_DEVICE" not in detected_types(alerts_of(engine))
    leases = engine.get_router_leases()
    assert any(l["ip"] == "192.168.1.60" and l["mac"] == "10:00:00:00:00:60" for l in leases)
    assert set(leases[0]) >= {"ip", "mac", "hostname", "lease_start", "lease_expires"}


def test_lease_mac_mismatch_is_rogue(engine):
    engine.ingest_event({"ts": time.time(), "source": "router", "category": "dhcp", "action": "lease",
                         "message": "lease", "data": {"ip": "192.168.1.61", "mac": "10:00:00:00:00:61"}})
    engine.process_packet(pkt("192.168.1.61", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:61"))
    engine.process_packet(pkt("192.168.1.61", "198.51.100.1", dport=443, src_mac="de:ad:be:ef:00:61"))
    assert "ROGUE_DEVICE" in detected_types(alerts_of(engine))
    assert "rogue" in asset(engine, "192.168.1.61")["flags"]


def test_gateway_arp_spoof(engine):
    engine.process_packet(arp("192.168.1.1", GW_MAC))
    engine.process_packet(arp("192.168.1.50", "10:00:00:00:00:50"))
    engine.process_packet(arp("192.168.1.1", "10:00:00:00:00:50", dst_ip="192.168.1.20"))
    al = [a for a in alerts_of(engine) if a["threat_type"] == "ARP_SPOOFING"]
    assert al, "gateway impersonation must raise ARP_SPOOFING"
    assert al[0]["severity"] == "CRITICAL" and al[0]["score"] >= 95
    # the spoofed reply must not overwrite the gateway's MAC
    assert asset(engine, "192.168.1.1")["mac"] == GW_MAC


def test_unexpected_subnet(engine):
    engine.process_packet(pkt("10.9.9.9", "192.168.1.20", dport=445))
    assert "UNEXPECTED_SUBNET" in detected_types(alerts_of(engine))
    assert "unexpected_subnet" in asset(engine, "10.9.9.9")["flags"]


def test_trusted_subnet_is_not_unexpected(make_engine):
    eng = make_engine(network={"trusted_subnets": ["10.8.0.0/24"]})
    eng.end_learning()
    eng.process_packet(pkt("10.8.0.5", "192.168.1.20", dport=443))
    assert "UNEXPECTED_SUBNET" not in detected_types(alerts_of(eng))


def test_block_ip_flags_traffic_and_unblock(engine):
    a = engine.block_ip("198.51.100.99", reason="test")
    assert a["status"] == "blocked" and a["blocked"]
    p = engine.process_packet(pkt("192.168.1.20", "198.51.100.99", dport=443))
    assert p["action"] == "blocked"
    assert "BLOCKED_IP_TRAFFIC" in detected_types(alerts_of(engine))
    assert engine.get_live_stats()["blocked_ips"] >= 1
    a = engine.unblock_ip("198.51.100.99")
    assert a["status"] != "blocked"
    p = engine.process_packet(pkt("192.168.1.20", "198.51.100.99", sport=40001, dport=443))
    assert p["action"] == "allow"


def test_block_persists_across_restart(make_engine, tmp_path):
    from tests.conftest import build_config
    cfg = build_config(tmp_path / "persist")
    (tmp_path / "persist").mkdir()
    e1 = make_engine(cfg=cfg)
    e1.block_ip("198.51.100.98")
    e1.shutdown()
    e2 = make_engine(cfg=cfg)
    p = e2.process_packet(pkt("192.168.1.20", "198.51.100.98", dport=443))
    assert p["action"] == "blocked"


def test_set_ip_status_validation(engine):
    with pytest.raises(ValueError):
        engine.set_ip_status("192.168.1.20", "evil")
    with pytest.raises(ValueError):
        engine.block_ip("not-an-ip")
    a = engine.set_ip_status("192.168.1.20", "trusted", "mine")
    assert a["status"] == "trusted" and "mine" in a["notes"]


def test_risk_is_bounded_and_decays():
    inv = Inventory({"inventory": {"risk_half_life_seconds": 600, "learning_period_seconds": 0}}, NET)
    now = 1_000_000.0
    for _ in range(50):
        inv.add_risk("198.51.100.5", 40, now=now)
    a = inv.assets["198.51.100.5"]
    assert inv.export(a, now)["risk"] == 100.0
    assert inv.export(a, now + 600)["risk"] == pytest.approx(50.0, abs=0.2)
    assert 0.0 <= inv.export(a, now + 60_000)["risk"] < 1.0
    assert inv.export(a, now - 100)["risk"] <= 100.0  # clock skew never pushes it above the cap


def test_ip_detail_and_unknown(engine):
    engine.process_packet(pkt("192.168.1.20", "198.51.100.1", dport=443))
    engine.flush()
    d = engine.get_ip_detail("192.168.1.20")
    assert set(d) >= {"asset", "alerts", "events", "packets"}
    assert engine.get_ip_detail("192.168.1.250") is None


def test_asset_fields_match_contract(engine):
    engine.process_packet(pkt("192.168.1.20", "198.51.100.1", dport=443, src_mac="10:00:00:00:00:20"))
    a = asset(engine, "192.168.1.20")
    required = {"ip", "mac", "hostname", "vendor", "device_type", "zone", "role", "status", "expected", "first_seen",
                "last_seen", "packets_in", "packets_out", "bytes_in", "bytes_out", "alerts", "risk", "top_ports",
                "geo", "notes", "flags"}
    assert required <= set(a)
    assert a["zone"] == "lan" and a["role"] == "device"
    w = asset(engine, "198.51.100.1")
    assert w["zone"] == "wan" and w["role"] == "external"
    assert asset(engine, "192.168.1.1") is None or asset(engine, "192.168.1.1")["role"] == "gateway"
