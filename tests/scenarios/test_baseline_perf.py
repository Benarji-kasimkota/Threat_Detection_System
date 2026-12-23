import random
import time

import pytest

from tests.conftest import alerts_of, pkt


@pytest.mark.slow
def test_baseline_is_quiet(make_sim):
    """Contract §11: ≤ 1 alert per 2,000 baseline packets. We require ≤ 2 over ≥ 5,000."""
    sim, eng = make_sim()
    r1 = sim.run_baseline_burst(3000, rate=8.0, end_ts=time.time() - 400)
    r2 = sim.run_baseline_burst(3000, rate=40.0)
    eng.flush()
    total = r1["packets"] + r2["packets"]
    al = alerts_of(eng)
    assert total >= 5000
    assert len(al) <= 2, [(a["threat_type"], a["src_ip"], a["dst_ip"], a["description"]) for a in al]
    st = eng.get_live_stats()
    assert st["total_packets"] >= total
    assert eng.get_risk_summary()["level"] in ("low", "guarded")


@pytest.mark.slow
def test_baseline_realtime_thread(make_sim):
    sim, eng = make_sim()
    sim.start_baseline(rate=200)
    try:
        time.sleep(1.5)
        st = sim.status()["baseline"]
        assert st["enabled"] and st["packets_sent"] > 50
    finally:
        sim.stop_baseline()
    assert sim.status()["baseline"]["enabled"] is False
    assert len(alerts_of(eng)) == 0


@pytest.fixture
def learning_engine(make_engine):
    """Engine still in its learning period: LAN hosts are learned, not reported as NEW_DEVICE."""
    return make_engine(inventory={"learning_period_seconds": 300})


def _varied_packets(n, seed=11):
    """Realistic home mix: LAN clients talking to a handful of internet services, DNS, replies."""
    rng = random.Random(seed)
    clients = [f"192.168.1.{i}" for i in range(20, 32)]
    servers = [f"192.0.2.{i}" for i in range(1, 40)]  # not in the sample blocklist
    now = time.time() - n / 2000.0
    out = []
    for i in range(n):
        c, s = rng.choice(clients), rng.choice(servers)
        r = rng.random()
        ts = now + i / 2000.0
        if r < 0.15:
            out.append(pkt(c, "192.168.1.1", sport=rng.randint(49152, 65000), dport=53, proto="UDP", size=80,
                           dns_query=rng.choice(["www.example.com", "api.example.net", "cdn.example.org"]), ts=ts))
        elif r < 0.55:
            out.append(pkt(c, s, sport=rng.randint(49152, 65000), dport=443, flags="PA", size=rng.randint(60, 900), ts=ts))
        else:
            out.append(pkt(s, c, sport=443, dport=rng.randint(49152, 65000), flags="A", size=rng.randint(60, 1500), ts=ts))
    return out


@pytest.mark.slow
def test_process_packet_throughput(learning_engine):
    """Contract §11: process_packet ≥ 2,000 pkt/s."""
    engine = learning_engine
    packets = _varied_packets(20_000)
    for p in packets[:500]:  # warm-up
        engine.process_packet(p)
    t0 = time.perf_counter()
    for p in packets[500:]:
        engine.process_packet(p)
    dt = time.perf_counter() - t0
    rate = (len(packets) - 500) / dt
    engine.flush(10)
    print(f"\nprocess_packet throughput: {rate:,.0f} pkt/s over {len(packets) - 500} packets")
    assert rate >= 2000, f"{rate:.0f} pkt/s"
    assert engine.get_live_stats()["total_packets"] == len(packets)
    assert len(alerts_of(engine)) <= 2, "realistic mix must stay quiet"


def test_process_packet_is_thread_safe(learning_engine):
    engine = learning_engine
    import threading
    packets = _varied_packets(4000, seed=3)
    chunks = [packets[i::4] for i in range(4)]
    errs = []

    def work(ch):
        try:
            for p in ch:
                engine.process_packet(p)
        except Exception as e:  # pragma: no cover
            errs.append(e)

    ts = [threading.Thread(target=work, args=(c,)) for c in chunks]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs
    assert engine.get_live_stats()["total_packets"] == 4000


def test_malformed_packets_do_not_raise(engine):
    for p in [{}, {"src_ip": None}, {"protocol": "weird", "src_port": "x", "dst_port": None, "pkt_size": "big"},
              {"timestamp": "yesterday", "src_ip": "192.168.1.5", "dst_ip": "not-an-ip"},
              {"src_ip": "::1", "dst_ip": "ff02::1", "protocol": "UDP"}]:
        out = engine.process_packet(dict(p))
        assert out["threat_type"] and out["action"] in ("allow", "blocked")
    with pytest.raises(TypeError):
        engine.process_packet("not a dict")


def test_engine_adds_contract_fields(learning_engine):
    engine = learning_engine
    out = engine.process_packet(pkt("192.168.1.20", "192.0.2.1", dport=443))
    assert set(out) >= {"threat_score", "threat_type", "direction", "action", "alert_id"}
    assert out["direction"] == "outbound" and out["threat_type"] == "CLEAN" and out["action"] == "allow"
    assert engine.process_packet(pkt("192.0.2.1", "192.168.1.20", sport=443, dport=50000, flags="A"))["direction"] == "inbound"
    assert engine.process_packet(pkt("192.168.1.20", "192.168.1.30", dport=445))["direction"] == "internal"


def test_live_stats_and_risk_shapes(engine):
    engine.process_packet(pkt("192.168.1.20", "198.51.100.1", dport=443))
    st = engine.get_live_stats()
    need = {"total_packets", "threats_today", "alerts_total", "packets_last_minute", "pps", "bps", "avg_pkt_size",
            "open_incidents", "assets_total", "assets_unexpected", "blocked_ips", "scanning_active", "mode",
            "model_trained", "geoip_available", "blocklist_size", "blocklist_stats", "uptime_s"}
    assert need <= set(st), need - set(st)
    r = engine.get_risk_summary()
    assert set(r) >= {"score", "level", "drivers"} and 0 <= r["score"] <= 100
    assert r["level"] in ("low", "guarded", "elevated", "high", "severe")
    s = engine.get_traffic_series(60, 5)
    assert s and set(s[0]) >= {"ts", "packets", "bytes", "threats"}
    assert engine.get_protocol_breakdown(60)[0]["protocol"] == "TCP"
    assert set(engine.get_top_talkers(60, 5)[0]) >= {"ip", "packets", "bytes"}


def test_reset_wipes_state(sim_engine):
    sim, eng = sim_engine
    sim.run_scenario_fast("port_scan")
    alerts_of(eng)
    assert eng.get_recent_alerts(10) and eng.get_incidents()
    epoch = eng.epoch
    eng.reset()
    eng.flush()
    assert eng.get_recent_alerts(10) == [] and eng.get_incidents() == [] and eng.get_ip_table() == []
    assert eng.get_live_stats()["alerts_total"] == 0
    assert eng.epoch == epoch + 1
    # the simulator re-seeds the topology after a reset and still detects
    run = sim.run_scenario_fast("port_scan")
    assert run["missing"] == []


def test_shutdown_is_idempotent(make_engine):
    import threading
    before = {t.ident for t in threading.enumerate()}
    e = make_engine()
    e.shutdown()
    e.shutdown()
    time.sleep(0.2)
    left = [t for t in threading.enumerate() if t.ident not in before and t.is_alive() and not t.daemon]
    assert not left, left
