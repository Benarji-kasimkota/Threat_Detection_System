import pytest

scapy = pytest.importorskip("scapy.all")
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, IPv6, Raw  # noqa: E402

from agent.packet_capture import extract_packet_features  # noqa: E402
from agent.pcap_handler import build_pcap_bytes, import_pcap, sniff_format  # noqa: E402

FIELDS = {"timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "pkt_size", "dns_query",
          "tcp_flags", "src_mac", "dst_mac", "arp_op", "app"}

MAC_A, MAC_B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"


def test_tcp_syn_fields():
    p = Ether(src=MAC_A, dst=MAC_B) / IP(src="192.168.1.20", dst="203.0.113.5") / TCP(sport=51000, dport=22, flags="S")
    f = extract_packet_features(p)
    assert FIELDS <= set(f)
    assert f["protocol"] == "TCP" and f["tcp_flags"] == "S" and f["src_port"] == 51000 and f["dst_port"] == 22
    assert f["src_mac"] == MAC_A and f["dst_mac"] == MAC_B and f["app"] == "ssh" and f["pkt_size"] == len(p)


@pytest.mark.parametrize("flags,expect", [("SA", "SA"), ("A", "A"), ("PA", "PA"), ("FA", "FA"), ("R", "R")])
def test_tcp_flag_strings(flags, expect):
    p = IP(src="192.168.1.20", dst="203.0.113.5") / TCP(sport=443, dport=51000, flags=flags)
    assert extract_packet_features(p)["tcp_flags"] == expect


def test_udp_dns_query():
    p = Ether() / IP(src="192.168.1.30", dst="192.168.1.1") / UDP(sport=50000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    f = extract_packet_features(p)
    assert f["protocol"] == "UDP" and f["dns_query"] == "example.com" and f["tcp_flags"] is None


def test_arp_reply():
    p = Ether(src=MAC_A, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="192.168.1.1", hwsrc=MAC_A, pdst="192.168.1.20")
    f = extract_packet_features(p)
    assert f["protocol"] == "ARP" and f["arp_op"] == "is-at"
    assert f["src_ip"] == "192.168.1.1" and f["src_mac"] == MAC_A and f["dst_ip"] == "192.168.1.20"
    q = Ether(src=MAC_A) / ARP(op=1, psrc="192.168.1.20", pdst="192.168.1.1")
    assert extract_packet_features(q)["arp_op"] == "who-has"


def test_icmp_and_ipv6():
    f = extract_packet_features(IP(src="203.0.113.5", dst="192.168.1.20") / ICMP())
    assert f["protocol"] == "ICMP" and f["src_port"] == 0 and f["dst_port"] == 0
    f6 = extract_packet_features(IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=1, dport=80, flags="S"))
    assert f6 and f6["src_ip"] == "2001:db8::1" and f6["protocol"] == "TCP"


def test_non_ip_frames_do_not_raise():
    out = extract_packet_features(Ether() / Raw(b"\x00" * 20))
    assert out is None or isinstance(out, dict)


def test_pcap_roundtrip_through_engine(engine):
    rows = [
        {"timestamp": 1_700_000_000.0 + i, "src_ip": "192.168.1.20", "dst_ip": "203.0.113.5", "src_port": 51000,
         "dst_port": 22, "protocol": "TCP", "pkt_size": 60, "tcp_flags": "S", "src_mac": MAC_A, "dns_query": None}
        for i in range(5)
    ] + [{"timestamp": 1_700_000_010.0, "src_ip": "192.168.1.30", "dst_ip": "192.168.1.1", "src_port": 50000,
          "dst_port": 53, "protocol": "UDP", "pkt_size": 80, "dns_query": "example.com", "src_mac": MAC_B}]
    data, n = build_pcap_bytes(rows)
    assert n == 6 and sniff_format(data[:4]) == "pcap"
    res = import_pcap(data, engine)
    assert res["packets_processed"] == 6
    engine.flush()
    pk = engine.get_recent_packets(10)
    assert any(p.get("dns_query") == "example.com" for p in pk)
    assert any(p.get("tcp_flags") == "S" for p in pk)
