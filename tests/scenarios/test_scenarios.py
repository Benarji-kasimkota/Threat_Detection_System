"""Every simulator scenario must make the engine raise its expected detections (contract §7, §11)."""
import random
import time

import pytest

from engine import mitre
from simulation.scenarios import build_all
from tests.conftest import alerts_of, detected_types

SCENARIOS = build_all()
SCENARIO_IDS = sorted(SCENARIOS)
REQUIRED = {"port_scan", "ssh_brute_force", "c2_beacon", "dns_tunnel", "arp_spoof", "ddos_flood", "data_exfil",
            "rogue_device", "iot_botnet", "apt_kill_chain"}


def test_required_scenarios_exist(sim_engine):
    sim, _ = sim_engine
    listed = {s["id"]: s for s in sim.list_scenarios()}
    assert REQUIRED <= set(listed)
    for sid, s in listed.items():
        assert set(s) >= {"id", "name", "description", "severity", "duration_s", "mitre", "stages"}, sid
        assert s["stages"] and all(set(st) >= {"title", "detail"} for st in s["stages"]), sid
        assert s["expected_detections"], f"{sid} declares no expected detections"
        assert all(t in mitre.THREATS or t.isupper() for t in s["expected_detections"])
    assert 45 <= listed["apt_kill_chain"]["duration_s"] <= 90


@pytest.mark.parametrize("sid", SCENARIO_IDS)
def test_scenario_raises_expected_detections(make_sim, sid):
    sim, eng = make_sim()
    sim.run_baseline_burst(400, rate=8.0, end_ts=time.time() - SCENARIOS[sid].duration_s - 5)
    eng.flush()
    base = len(alerts_of(eng))
    assert base == 0, f"baseline before {sid} raised {base} alerts"
    run = sim.run_scenario_fast(sid)
    al = alerts_of(eng)
    seen = detected_types(al)
    expected = set(run["expected_detections"])
    assert expected and expected <= seen, f"{sid}: missing {sorted(expected - seen)}; saw {sorted(seen)}"
    assert run["missing"] == [] and set(run["detected"]) == expected
    assert run["result"] == "completed"
    # every alert carries the contract §3 fields and a human explanation
    for a in al:
        assert a["severity"] in ("MEDIUM", "HIGH", "CRITICAL")
        lo = {"MEDIUM": 70, "HIGH": 85, "CRITICAL": 95}[a["severity"]]
        assert a["score"] >= lo
        assert a["title"] and a["description"] and a["recommendation"], a["threat_type"]
        assert set(a["mitre"]) >= {"tactic", "technique", "id"}
        assert a["incident_id"], "every alert is attached to an incident"
        assert isinstance(a["signals"], list) and a["signals"]
    # narration is stored as SIEM events
    ev = eng.search_events(q=f"source:simulation category:scenario tag:{sid}", limit=100)
    acts = {e["action"] for e in ev["events"]}
    assert {"start", "stage", "done"} <= acts


def test_apt_kill_chain_single_primary_incident(make_sim):
    sim, eng = make_sim()
    sim.run_baseline_burst(400, rate=8.0, end_ts=time.time() - 120)
    run = sim.run_scenario_fast("apt_kill_chain")
    alerts_of(eng)
    incs = [i for i in eng.get_incidents(limit=100) if not i.get("merged_into")]
    multi = [i for i in incs if len(i["tactics"]) >= 3]
    assert len(multi) == 1, [(i["id"], i["title"], i["tactics"]) for i in incs]
    inc = multi[0]
    assert inc["severity"] == "CRITICAL"
    assert inc["tactics"] == mitre.order_tactics(inc["tactics"]), "tactics must be in kill-chain order"
    chain = ["Reconnaissance", "Credential Access", "Command and Control", "Exfiltration"]
    assert [t for t in inc["tactics"] if t in chain] == chain
    assert set(run["incident_ids"]) >= {inc["id"]}
    assert set(inc["alert_ids"]) >= set(run["alert_ids"]) - {a for i in incs if i is not inc for a in i["alert_ids"]}
    kinds = [t["kind"] for t in inc["timeline"]]
    assert kinds.count("alert") == inc["alert_count"] or kinds.count("alert") >= 5


def test_unknown_and_busy_scenario(sim_engine):
    sim, _ = sim_engine
    with pytest.raises(ValueError):
        sim.run_scenario("does_not_exist")
    with pytest.raises(ValueError):
        sim.run_scenario_fast("does_not_exist")
    sim.run_scenario("c2_beacon", speed=1.0)
    try:
        with pytest.raises(ValueError):
            sim.run_scenario("port_scan", speed=1.0)
        assert sim.status()["scenario"]["id"] == "c2_beacon"
    finally:
        st = sim.stop_scenario()
    assert st["scenario"] is None
    assert st["last_run"]["result"] == "stopped"


def test_narration_callback_and_status(make_sim):
    from engine.threat_engine import ThreatEngine
    from simulation import SimulationController
    sim0, eng = make_sim()
    got = []
    sim = SimulationController(eng, {"simulation": {"seed": 7}}, narrate_callback=got.append)
    try:
        sim.run_scenario_fast("port_scan")
    finally:
        sim.shutdown()
    kinds = [n["kind"] for n in got if "scenario_id" in n]
    assert kinds[0] == "start" and kinds[-1] == "done" and "stage" in kinds
    done = [n for n in got if n.get("kind") == "done"][0]
    for k in ("scenario_id", "run_id", "stage_index", "stages_total", "title", "detail", "ts", "expected_detections"):
        assert k in done
    assert done["result"]["missing"] == []
    st = sim.status()
    assert set(st) >= {"baseline", "scenario", "last_run"}
    assert set(st["baseline"]) >= {"enabled", "rate", "packets_sent"}


def test_topology_shape(sim_engine):
    sim, _ = sim_engine
    t = sim.topology()
    assert set(t) >= {"router", "devices", "internet"}
    assert set(t["router"]) >= {"ip", "mac", "name"}
    assert len(t["devices"]) >= 6 and all(set(d) >= {"ip", "mac", "name", "type"} for d in t["devices"])
    import ipaddress
    doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    for h in t["internet"]:
        assert set(h) >= {"ip", "name", "kind"}


def test_scenario_traffic_is_synthetic_and_documentation_ranges(make_sim):
    """All external addresses used by scenarios are RFC 5737 or from the labelled sample blocklist."""
    import ipaddress
    from engine.blocklist import Blocklist
    bl = Blocklist()
    bl.load_file("data/malicious_ips.txt")
    doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    sim, eng = make_sim()
    for sid in SCENARIO_IDS:
        sim.run_scenario_fast(sid)
    eng.flush()
    seen = set()
    for p in eng.get_recent_packets(2000):
        for ip in (p["src_ip"], p["dst_ip"]):
            if ip:
                seen.add(ip)
    bad = []
    for ip in seen:
        a = ipaddress.ip_address(ip)
        if a.is_private or a.is_multicast or a.is_loopback or a.is_unspecified or ip == "255.255.255.255":
            continue
        if any(a in n for n in doc) or bl.match_ip(ip):
            continue
        bad.append(ip)
    assert not bad, f"scenario traffic uses real-world addresses: {sorted(bad)[:20]}"
    assert all(p.get("sim") for p in eng.get_recent_packets(200))
