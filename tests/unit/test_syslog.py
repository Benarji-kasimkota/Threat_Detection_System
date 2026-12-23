import pytest

from agent.syslog_receiver import parse_syslog_line, split_syslog

R = "192.168.1.1"

CASES = [
    ("<30>Dec 23 10:00:01 OpenWrt dnsmasq-dhcp[1234]: DHCPACK(br-lan) 192.168.1.77 aa:bb:cc:dd:ee:77 laptop",
     dict(category="dhcp", action="lease", dst_ip="192.168.1.77"), {"mac": "aa:bb:cc:dd:ee:77", "hostname": "laptop"}),
    ("<30>Dec 23 10:00:02 OpenWrt dnsmasq-dhcp[1234]: DHCPRELEASE(br-lan) 192.168.1.77 aa:bb:cc:dd:ee:77",
     dict(category="dhcp", action="release", dst_ip="192.168.1.77"), {}),
    ("<4>Dec 23 10:00:03 OpenWrt kernel: [123.4] DROP IN=eth0 OUT= SRC=203.0.113.7 DST=192.168.1.20 LEN=60 "
     "PROTO=TCP SPT=51515 DPT=23", dict(category="firewall", action="deny", src_ip="203.0.113.7",
                                        dst_ip="192.168.1.20", dst_port=23, protocol="TCP"), {}),
    ("<38>Dec 23 10:00:04 OpenWrt dropbear[9]: Bad password attempt for 'root' from 203.0.113.99:40001",
     dict(category="auth", action="login_failed", src_ip="203.0.113.99", dst_ip=R), {"user": "root", "service": "ssh"}),
    ("<38>Dec 23 10:00:05 nas sshd[77]: Failed password for invalid user admin from 198.51.100.3 port 5555 ssh2",
     dict(category="auth", action="login_failed", src_ip="198.51.100.3"), {"service": "ssh"}),
    ("<38>Dec 23 10:00:06 nas sshd[77]: Accepted publickey for alice from 192.168.1.30 port 50000 ssh2",
     dict(category="auth", action="login_success", src_ip="192.168.1.30"), {"user": "alice"}),
    ("<29>Dec 23 10:00:07 OpenWrt hostapd: wlan0: STA 11:22:33:44:55:66 IEEE 802.11: associated",
     dict(category="wifi", action="assoc"), {"mac": "11:22:33:44:55:66"}),
    ("<29>Dec 23 10:00:08 OpenWrt miniupnpd[5]: AddPortMapping: ext port 2323 to 192.168.1.40:23 protocol TCP "
     "for: x leaseduration=0 rhost=", dict(category="nat", action="upnp_add", src_ip="192.168.1.40"),
     {"external_port": 2323, "internal_port": 23}),
    ("<14>1 2026-12-23T10:00:09Z OpenWrt dnsmasq 1 - - DHCPACK(br-lan) 192.168.1.78 aa:bb:cc:dd:ee:78 tv",
     dict(category="dhcp", action="lease", dst_ip="192.168.1.78"), {}),
    ("<13>Dec 23 10:00:10 OpenWrt procd: something unrelated happened", dict(category="system", action="log"), {}),
]


@pytest.mark.parametrize("line,expect,data", CASES)
def test_parse_lines(line, expect, data):
    ev = parse_syslog_line(line, src_ip=R)
    assert ev and ev["source"] == "syslog" and ev["message"]
    for k, v in expect.items():
        assert ev.get(k) == v, (k, ev)
    for k, v in data.items():
        assert ev["data"].get(k) == v, (k, ev["data"])
    assert "syslog" in ev["tags"]


@pytest.mark.parametrize("line", ["", "   ", None, b""])
def test_blank_input(line):
    assert parse_syslog_line(line, src_ip=R) is None


@pytest.mark.xfail(strict=True, reason="BUG-4: a datagram of only NUL bytes is not treated as blank; it becomes an "
                                       "empty 'router: ' system event")
def test_nul_only_datagram_is_blank():
    assert parse_syslog_line("\x00\x00", src_ip=R) is None


def test_bytes_and_garbage_never_raise():
    assert parse_syslog_line(b"<999>\xff\xfe garbage \x00 line", src_ip=R)
    assert parse_syslog_line("x" * 100_000, src_ip=R)


def test_split_priority():
    p = split_syslog("<38>Dec 23 10:00:04 host prog[9]: hello")
    assert p["severity"] == "info" and p["facility"] == 4 and p["program"] == "prog" and p["message"] == "hello"


def test_hostile_hostname_is_data_not_markup():
    ev = parse_syslog_line("<30>Dec 23 10:00:01 OpenWrt dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.168.1.79 "
                           "aa:bb:cc:dd:ee:79 <script>alert(1)</script>", src_ip=R)
    assert ev["category"] == "dhcp"  # stored verbatim; escaping is the renderer's job (tested in report/UI tests)


def test_syslog_into_engine_builds_router_detections(engine):
    lines = [f"<38>Dec 23 10:00:0{i} OpenWrt dropbear[9]: Bad password attempt for 'root' from 203.0.113.99:{40000 + i}"
             for i in range(6)]
    for l in lines:
        engine.ingest_event(parse_syslog_line(l, src_ip=R, gateway=R))
    engine.ingest_event(parse_syslog_line(CASES[0][0], src_ip=R, gateway=R))
    engine.flush()
    types = {a["threat_type"] for a in engine.get_recent_alerts(50)}
    assert "ROUTER_BRUTE_FORCE" in types
    assert any(l["ip"] == "192.168.1.77" for l in engine.get_router_leases())
