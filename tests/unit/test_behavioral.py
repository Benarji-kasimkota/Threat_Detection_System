import random

import pytest

from engine.behavioral import BehavioralAnalyzer
from engine.netutil import NetClassifier, is_reply_packet

NET = NetClassifier(["192.168.1.0/24"], "192.168.1.1")
ATT = "203.0.113.5"
NAS = "192.168.1.20"


@pytest.fixture
def ba():
    return BehavioralAnalyzer({}, NET)


def P(src, dst, sport, dport, flags="S", proto="TCP", size=60, **kw):
    d = {"src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport, "protocol": proto,
         "pkt_size": size, "tcp_flags": flags if proto == "TCP" else None}
    d.update(kw)
    return d


def run(ba, packets, t0=1000.0, step=0.05):
    sigs = []
    for i, p in enumerate(packets):
        d = NET.direction(p["src_ip"], p["dst_ip"])
        sigs += ba.analyze(p, t0 + i * step, d)
    return sigs


def types(sigs):
    return {s.type for s in sigs}


# ------------------------------------------------------------------ reply heuristic
@pytest.mark.parametrize("p,reply", [
    (P(ATT, NAS, 40000, 22, "S"), False),
    (P(NAS, ATT, 22, 40000, "SA"), True),
    (P(NAS, ATT, 22, 40000, "A"), True),
    (P("192.168.1.30", "192.168.1.1", 50000, 53, None, "UDP"), False),
    (P("192.168.1.1", "192.168.1.30", 53, 50000, None, "UDP"), True),
])
def test_is_reply_packet(p, reply):
    assert is_reply_packet(p) is reply


# ------------------------------------------------------------------ port scans
def test_vertical_port_scan(ba):
    sigs = run(ba, [P(ATT, NAS, 40000, port) for port in range(1000, 1020)])
    scans = [s for s in sigs if s.type == "PORT_SCAN"]
    assert scans and scans[0].data["kind"] == "vertical" and scans[0].score >= 80


def test_below_threshold_is_quiet(ba):
    assert "PORT_SCAN" not in types(run(ba, [P(ATT, NAS, 40000, p) for p in range(1000, 1010)]))


def test_horizontal_sweep_of_lan(ba):
    sigs = run(ba, [P("192.168.1.66", f"192.168.1.{h}", 40000, 445) for h in range(100, 120)])
    scans = [s for s in sigs if s.type == "PORT_SCAN"]
    assert scans and scans[-1].data["kind"] == "horizontal"


def test_browsing_many_hosts_on_443_is_not_a_sweep(ba):
    pk = [P("192.168.1.30", f"198.51.100.{h}", 40000 + h, 443) for h in range(1, 40)]
    assert "PORT_SCAN" not in types(run(ba, pk))


def test_scan_window_expires(ba):
    # 20 ports but spread over 200 s (window 30 s) → no scan
    assert "PORT_SCAN" not in types(run(ba, [P(ATT, NAS, 40000, p) for p in range(1000, 1020)], step=10.0))


# ------------------------------------------------------------------ false positives on replies
def test_no_false_positive_on_reply_packets(ba):
    """A busy server answering many clients / a download from many ephemeral ports must stay quiet."""
    pk = []
    for i in range(400):
        # the NAS's SSH server answering one client from port 22 to many ephemeral ports
        pk.append(P(NAS, "192.168.1.30", 22, 50000 + i, "PA", size=200))
        # a web server streaming a download back to a LAN client on many ephemeral ports
        pk.append(P("198.51.100.10", "192.168.1.30", 443, 49200 + i, "A", size=1400))
    sigs = run(ba, pk, step=0.01)
    assert not ({"PORT_SCAN", "BRUTE_FORCE", "DDOS_INDICATOR"} & types(sigs)), [(s.type, s.detail) for s in sigs]


def test_established_ssh_session_is_not_brute_force(ba):
    pk = [P("192.168.1.30", NAS, 51000, 22, "PA", size=120) for _ in range(500)]
    assert "BRUTE_FORCE" not in types(run(ba, pk, step=0.01))


# ------------------------------------------------------------------ brute force
def test_brute_force_by_syn_rate(ba):
    pk = [P(ATT, NAS, 40000 + i, 22, "S") for i in range(25)]
    sigs = [s for s in run(ba, pk, step=1.0) if s.type == "BRUTE_FORCE"]
    assert sigs and sigs[0].score >= 82


def test_brute_force_by_auth_failures_flagless(ba):
    pk = [P(ATT, NAS, 40000 + i, 22, None, auth_result="fail") for i in range(6)]
    assert "BRUTE_FORCE" in types(run(ba, pk, step=5.0))


@pytest.mark.xfail(strict=True, reason="BUG-1: auth_result on a PSH/ACK (data) packet is treated as a reply and "
                                       "never counted; the simulator's own login packets use PA")
def test_brute_force_by_auth_failures_on_data_packets(ba):
    pk = [P(ATT, NAS, 40000 + i, 22, "PA", size=150, auth_result="fail") for i in range(6)]
    assert "BRUTE_FORCE" in types(run(ba, pk, step=5.0))


def test_brute_force_success_after_failures(ba):
    pk = [P(ATT, NAS, 40000 + i, 22, None, auth_result="fail") for i in range(4)]
    pk.append(P(ATT, NAS, 40100, 22, None, auth_result="success"))
    sigs = run(ba, pk, step=2.0)
    succ = [s for s in sigs if s.type == "BRUTE_FORCE_SUCCESS"]
    assert succ and succ[0].oneshot and succ[0].score >= 95


# ------------------------------------------------------------------ DDoS
def test_single_source_syn_flood(ba):
    pk = [P(ATT, NAS, 1024 + i % 60000, 80, "S") for i in range(300)]
    sigs = [s for s in run(ba, pk, step=0.01) if s.type == "DDOS_INDICATOR"]
    assert sigs and sigs[0].data["kind"] == "SYN" and sigs[0].score >= 88


def test_distributed_udp_flood(ba):
    rng = random.Random(3)
    pk = [P(f"198.51.100.{rng.randint(1, 250)}", NAS, rng.randint(1024, 65000), 53 + (i % 3), None, "UDP", 512)
          for i in range(400)]
    sigs = [s for s in run(ba, pk, step=0.01) if s.type == "DDOS_INDICATOR"]
    assert sigs and sigs[0].data["sources"] >= 20


def test_heavy_legit_download_is_not_ddos(ba):
    # 300 ACK packets from one CDN to one client in 3 s: busy, not a flood
    pk = [P("198.51.100.10", "192.168.1.30", 443, 51000, "A", size=1400) for _ in range(300)]
    assert "DDOS_INDICATOR" not in types(run(ba, pk, step=0.01))


# ------------------------------------------------------------------ beaconing
def _beacon(ba, interval, jitter, n, seed=5, dst="198.51.100.66", dport=8443):
    rng = random.Random(seed)
    t = 1000.0
    sigs = []
    for i in range(n):
        p = P("192.168.1.40", dst, 50000 + i, dport, "S")
        sigs += ba.analyze(p, t, "outbound")
        t += interval * (1 + rng.uniform(-jitter, jitter))
    return [s for s in sigs if s.type == "C2_BEACONING"]


def test_beacon_regular_detected(ba):
    sigs = _beacon(ba, 30.0, 0.0, 10)
    assert sigs and 29 < sigs[0].data["interval"] < 31


def test_beacon_tolerates_small_jitter(ba):
    assert _beacon(ba, 30.0, 0.04, 14)


def test_beacon_large_jitter_not_flagged_with_few_samples(ba):
    assert not _beacon(ba, 30.0, 0.4, 9)


def test_beacon_periodic_services_ignored(ba):
    assert not _beacon(ba, 30.0, 0.0, 20, dport=123)


def test_beacon_too_few_checkins(ba):
    assert not _beacon(ba, 30.0, 0.0, 5)


# ------------------------------------------------------------------ IoT botnet
def test_iot_telnet_spread(ba):
    pk = [P("192.168.1.50", f"198.51.100.{h}", 40000, 23, "S") for h in range(1, 10)]
    assert "IOT_BOTNET" in types(run(ba, pk, step=1.0))


def test_profiles_api(ba):
    run(ba, [P(ATT, NAS, 40000, 80)])
    prof = ba.get_profiles()
    assert isinstance(prof, list) and any(p.get("ip") == ATT for p in prof)
