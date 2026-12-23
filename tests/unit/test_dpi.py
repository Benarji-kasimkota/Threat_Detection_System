import random
import string

from engine.dpi import DPIEngine, base_domain
from engine.netutil import NetClassifier

NET = NetClassifier(["192.168.1.0/24"], "192.168.1.1")


def _dpi(**cfg):
    return DPIEngine({"dpi": cfg}, NET)


def _q(name, ts=1000.0, src="192.168.1.30"):
    return {"src_ip": src, "dst_ip": "192.168.1.1", "src_port": 50000, "dst_port": 53,
            "protocol": "UDP", "pkt_size": 90, "dns_query": name}


def _rand_label(rng, n):
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def test_base_domain():
    assert base_domain("a.b.example.com") == "example.com"


def test_normal_queries_are_clean():
    d = _dpi()
    for name in ("www.google.com", "api.github.com", "s3.us-east-1.amazonaws.com", "time.apple.com"):
        assert d.inspect(_q(name), 1000.0, "internal") == []


def test_long_label_flags_tunneling():
    d = _dpi()
    sigs = d.inspect(_q("a" * 60 + ".tunnel.example"), 1000.0, "internal")
    assert [s.type for s in sigs] == ["DNS_TUNNELING"] and sigs[0].score >= 70


def test_high_entropy_label_is_supporting_signal_only():
    rng = random.Random(1)
    d = _dpi()
    sigs = d.inspect(_q(_rand_label(rng, 28) + ".tunnel.example"), 1000.0, "internal")
    assert sigs and all(s.type == "DNS_TUNNELING" for s in sigs)
    assert max(s.score for s in sigs) < 70  # one weird lookup alone never alerts


def test_tunneling_volume_raises_strong_signal():
    rng = random.Random(2)
    d = _dpi()
    best = 0
    for i in range(20):
        for s in d.inspect(_q(_rand_label(rng, 40) + ".tunnel.example"), 1000.0 + i, "internal"):
            best = max(best, s.score)
    assert best >= 86


def test_dns_responses_are_ignored():
    d = _dpi()
    p = _q("a" * 60 + ".tunnel.example")
    p["src_port"] = 53
    assert d.inspect(p, 1000.0, "internal") == []


def _out(size, src="192.168.1.20", dst="198.51.100.20"):
    return {"src_ip": src, "dst_ip": dst, "src_port": 50000, "dst_port": 443, "protocol": "TCP", "pkt_size": size}


def test_exfil_volume_threshold_and_ratio():
    d = _dpi(exfil_bytes_threshold=1_000_000, exfil_window=120, exfil_ratio=5.0)
    fired = []
    for i in range(12):  # 12 x 100 kB = 1.2 MB
        fired += d.inspect(_out(100_000), 1000.0 + i, "outbound")
    assert any(s.type == "DATA_EXFILTRATION" for s in fired)


def test_exfil_not_raised_when_inbound_is_comparable():
    d = _dpi(exfil_bytes_threshold=1_000_000, exfil_window=120, exfil_ratio=5.0)
    fired = []
    for i in range(12):
        reply = _out(100_000, src="198.51.100.20", dst="192.168.1.20")
        d.inspect(reply, 1000.0 + i, "inbound")
        fired += d.inspect(_out(100_000), 1000.0 + i, "outbound")
    assert not any(s.type == "DATA_EXFILTRATION" for s in fired)


def test_exfil_allowlist():
    d = _dpi(exfil_bytes_threshold=100_000, exfil_allowlist=["198.51.100.20"])
    fired = []
    for i in range(5):
        fired += d.inspect(_out(100_000), 1000.0 + i, "outbound")
    assert fired == []


def test_exfil_window_expires():
    d = _dpi(exfil_bytes_threshold=1_000_000, exfil_window=10)
    fired = []
    for i in range(12):  # 100 kB every 5 s → never > 300 kB in 10 s
        fired += d.inspect(_out(100_000), 1000.0 + 5 * i, "outbound")
    assert fired == []
