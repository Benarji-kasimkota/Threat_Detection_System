from engine.blocklist import Blocklist
from tests.conftest import pkt, alerts_of, detected_types


def test_exact_ip_and_cidr():
    bl = Blocklist()
    assert bl.add_ip("198.51.100.7")
    assert bl.add_network("203.0.113.0/24")
    assert bl.add_network("10.0.0.0/8")
    assert bl.match_ip("198.51.100.7") == "198.51.100.7"
    assert bl.match_ip("198.51.100.8") is None
    assert bl.match_ip("203.0.113.200") == "203.0.113.0/24"
    assert bl.match_ip("203.0.114.1") is None
    assert bl.match_ip("10.200.3.4") == "10.0.0.0/8"
    assert bl.match_ip("not-an-ip") is None
    assert bl.match_ip("") is None and bl.match_ip(None) is None
    # /32 network collapses to an exact IP
    assert bl.add_network("192.0.2.9/32")
    assert bl.match_ip("192.0.2.9") == "192.0.2.9"
    # duplicate add reports False
    assert not bl.add_ip("198.51.100.7")


def test_ipv6_exact_and_range():
    bl = Blocklist()
    assert bl.add_ip("2001:db8::1")
    assert bl.add_network("2001:db8:dead::/48")
    assert bl.match_ip("2001:db8::1") == "2001:db8::1"
    assert bl.match_ip("2001:db8:dead:beef::5") == "2001:db8:dead::/48"
    assert bl.match_ip("2001:db8:beef::5") is None


def test_domain_label_boundary():
    bl = Blocklist()
    assert bl.add_domain("evil.example")
    assert bl.match_domain("evil.example") == "evil.example"
    assert bl.match_domain("a.b.EVIL.example.") == "evil.example"
    assert bl.match_domain("notevil.example") is None
    assert bl.match_domain("evil.example.com") is None
    assert bl.match_domain("") is None


def test_add_entry_parses_lines(tmp_path):
    f = tmp_path / "bl.txt"
    f.write_text("# comment\n\n198.51.100.1  # trailing comment\n203.0.113.0/25 ; note\nbad.example\n"
                 "2001:db8::/32\nnot a valid line at all\n")
    bl = Blocklist()
    n = bl.load_file(str(f))
    assert n >= 4
    assert bl.match_ip("198.51.100.1")
    assert bl.match_ip("203.0.113.100") and not bl.match_ip("203.0.113.200")
    assert bl.match_domain("x.bad.example")
    assert bl.match_ip("2001:db8:1::1")
    assert bl.stats()  # stats never raises


def test_missing_file_is_tolerated(tmp_path):
    bl = Blocklist()
    assert bl.load_file(str(tmp_path / "nope.txt")) == 0
    assert bl.size == 0


def test_sample_blocklist_has_no_telegram_ranges():
    bl = Blocklist()
    bl.load_file("data/malicious_ips.txt")
    assert bl.size > 0
    for ip in ("91.108.4.1", "91.108.56.10"):
        assert bl.match_ip(ip) is None


def test_engine_raises_blocklist_ip_match(engine):
    engine.process_packet(pkt("192.168.1.20", "185.220.101.1", dport=443, flags="S"))
    types = detected_types(alerts_of(engine))
    assert "BLOCKLIST_IP_MATCH" in types


def test_engine_domain_match_and_boundary(engine):
    engine._blocklist.add_domain("evil.example")
    engine.process_packet(pkt("192.168.1.20", "192.168.1.1", dport=53, proto="UDP", dns_query="notevil.example"))
    assert "BLOCKLIST_DOMAIN_MATCH" not in detected_types(alerts_of(engine))
    engine.process_packet(pkt("192.168.1.20", "192.168.1.1", dport=53, proto="UDP", dns_query="cdn.evil.example"))
    assert "BLOCKLIST_DOMAIN_MATCH" in detected_types(alerts_of(engine))
