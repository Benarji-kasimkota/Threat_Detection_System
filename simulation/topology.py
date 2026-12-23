"""
Virtual home network used by the simulator — 100% synthetic.

All internet addresses come from the RFC 5737 documentation ranges
(192.0.2.0/24 benign services, 198.51.100.0/24 malicious infrastructure,
203.0.113.0/24 attackers). Nothing here is ever sent on a real network:
the helpers only build packet / event dicts that are fed to the engine.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Iterable, Optional


@dataclass(frozen=True)
class Device:
    ip: str
    mac: str
    name: str
    type: str
    wireless: bool = True
    services: tuple = field(default_factory=tuple)


ROUTER = Device("192.168.1.1", "f4:f2:6d:10:00:01", "home-router", "router", False, (53, 67, 80, 443, 1900))
LAPTOP = Device("192.168.1.10", "00:1b:21:3a:4c:10", "family-laptop", "laptop", True)
PHONE = Device("192.168.1.11", "da:a1:19:5e:22:11", "android-phone", "phone", True)
TV = Device("192.168.1.12", "00:16:32:aa:10:12", "living-room-tv", "tv", True, (8001, 9197))
NAS = Device("192.168.1.20", "00:11:32:4e:20:20", "home-nas", "nas", False, (22, 80, 139, 443, 445, 5000, 5001))
CAMERA = Device("192.168.1.30", "44:19:b6:30:30:30", "front-door-cam", "camera", True, (23, 80, 554))
THERMOSTAT = Device("192.168.1.31", "18:b4:30:31:31:31", "hallway-thermostat", "thermostat", True)
PRINTER = Device("192.168.1.40", "3c:d9:2b:40:40:40", "office-printer", "printer", True, (80, 631, 9100))

DEVICES = [LAPTOP, PHONE, TV, NAS, CAMERA, THERMOSTAT, PRINTER]
BY_IP = {d.ip: d for d in DEVICES + [ROUTER]}

# Attacker hardware used by LAN scenarios (not part of the baseline)
EVIL_PI = Device("192.168.1.66", "b8:27:eb:66:06:66", "unknown", "computer", False)
ROGUE_PI = Device("192.168.1.77", "dc:a6:32:77:07:77", "unknown", "computer", False)
FOREIGN_IP = "10.13.37.5"

# Internet (RFC 5737)
ISP_DNS = "192.0.2.53"
CDN = [f"192.0.2.{i}" for i in range(80, 90)]
STREAMING = [f"192.0.2.{i}" for i in range(100, 105)]
NTP = "192.0.2.123"
CAMERA_CLOUD = "192.0.2.150"
THERMO_CLOUD = "192.0.2.151"
APP_CLOUD = [f"192.0.2.{i}" for i in range(160, 166)]
UPDATES = "192.0.2.170"

SCANNER = "203.0.113.45"
SSH_BRUTER = "203.0.113.66"
MIRAI_BOT = "203.0.113.23"
APT_OPERATOR = "203.0.113.50"
ROUTER_ATTACKER = "203.0.113.88"
C2_COMMODITY = "198.51.100.66"     # on the sample blocklist
C2_APT = "198.51.100.77"           # fresh infrastructure (not listed)
PAYLOAD_HOST = "198.51.100.91"     # malware staging server (not listed)
EXFIL_DROP = "198.51.100.200"
MIRAI_LOADER = "198.51.100.13"     # on the sample blocklist
MIRAI_C2 = "198.51.100.50"         # inside listed 198.51.100.48/29

INTERNET = [
    {"ip": ISP_DNS, "name": "ISP DNS resolver", "kind": "service"},
    {"ip": CDN[0], "name": "Web CDN", "kind": "service"},
    {"ip": STREAMING[0], "name": "Video streaming", "kind": "service"},
    {"ip": NTP, "name": "Time server", "kind": "service"},
    {"ip": CAMERA_CLOUD, "name": "Camera cloud", "kind": "service"},
    {"ip": THERMO_CLOUD, "name": "Thermostat cloud", "kind": "service"},
    {"ip": APP_CLOUD[0], "name": "Phone app cloud", "kind": "service"},
    {"ip": UPDATES, "name": "Backup / updates", "kind": "service"},
    {"ip": SCANNER, "name": "Internet scanner", "kind": "attacker"},
    {"ip": SSH_BRUTER, "name": "SSH brute-forcer", "kind": "attacker"},
    {"ip": MIRAI_BOT, "name": "Mirai bot", "kind": "attacker"},
    {"ip": APT_OPERATOR, "name": "APT operator", "kind": "attacker"},
    {"ip": ROUTER_ATTACKER, "name": "Router attacker", "kind": "attacker"},
    {"ip": C2_COMMODITY, "name": "Malware C2 (blocklisted)", "kind": "c2"},
    {"ip": C2_APT, "name": "APT C2 server", "kind": "c2"},
    {"ip": EXFIL_DROP, "name": "Exfil drop server", "kind": "c2"},
    {"ip": MIRAI_LOADER, "name": "Mirai loader", "kind": "c2"},
    {"ip": MIRAI_C2, "name": "Mirai C2", "kind": "c2"},
]

DOMAINS = {
    LAPTOP.ip: ["www.news-site.example", "mail.webmail.example", "docs.office-suite.example",
                "cdn.static-assets.example", "api.weather.example", "search.engine.example",
                "video.clips.example", "shop.online-store.example"],
    PHONE.ip: ["push.phone-os.example", "api.social-app.example", "img.social-app.example",
               "maps.navigation.example", "music.stream.example"],
    TV.ip: ["api.smart-tv.example", "manifest.streaming.example", "edge1.streaming.example",
            "ads.smart-tv.example"],
    NAS.ip: ["update.nas-vendor.example", "backup.cloud-storage.example", "time.ntp.example"],
    CAMERA.ip: ["relay.camera-cloud.example", "time.ntp.example"],
    THERMOSTAT.ip: ["home.thermostat-cloud.example", "time.ntp.example"],
    PRINTER.ip: ["firmware.printer-vendor.example"],
}


def mac_of(ip: str) -> Optional[str]:
    d = BY_IP.get(ip)
    return d.mac if d else None


def is_lan(ip: str) -> bool:
    return ip.startswith("192.168.1.")


def ephemeral(rng: random.Random) -> int:
    return rng.randint(49152, 65535)


def pkt(src: str, dst: str, sport: int, dport: int, proto: str = "TCP", size: int = 60,
        flags: Optional[str] = None, *, src_mac: Optional[str] = None, dst_mac: Optional[str] = None,
        dns: Optional[str] = None, app: Optional[str] = None, auth: Optional[str] = None,
        arp_op: Optional[str] = None) -> dict:
    """Build one synthetic packet dict (contract §1). Timestamp is set on emission."""
    if src_mac is None:
        src_mac = mac_of(src) if is_lan(src) else ROUTER.mac
    if dst_mac is None:
        dst_mac = mac_of(dst) if is_lan(dst) else ROUTER.mac
    return {
        "timestamp": None, "src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport,
        "protocol": proto, "pkt_size": int(size), "dns_query": dns, "tcp_flags": flags if proto == "TCP" else None,
        "src_mac": src_mac, "dst_mac": dst_mac, "arp_op": arp_op, "app": app, "auth_result": auth, "sim": True,
    }


def arp(op: str, sender_ip: str, sender_mac: str, target_ip: str, target_mac: Optional[str] = None) -> dict:
    return pkt(sender_ip, target_ip, 0, 0, "ARP", 42, src_mac=sender_mac,
               dst_mac=target_mac or "ff:ff:ff:ff:ff:ff", arp_op=op)


def tcp_session(client: str, server: str, dport: int, rng: random.Random, up: Iterable[int] = (300,),
                down: Iterable[int] = (1200,), app: Optional[str] = None, close: bool = True,
                sport: Optional[int] = None, client_mac: Optional[str] = None) -> list[dict]:
    """Full TCP conversation: handshake, request/response segments, close."""
    sp = sport or ephemeral(rng)
    out = [pkt(client, server, sp, dport, "TCP", 74, "S", app=app, src_mac=client_mac),
           pkt(server, client, dport, sp, "TCP", 74, "SA", app=app, dst_mac=client_mac),
           pkt(client, server, sp, dport, "TCP", 66, "A", app=app, src_mac=client_mac)]
    ups, downs = list(up), list(down)
    for i in range(max(len(ups), len(downs))):
        if i < len(ups):
            out.append(pkt(client, server, sp, dport, "TCP", ups[i], "PA", app=app, src_mac=client_mac))
        if i < len(downs):
            out.append(pkt(server, client, dport, sp, "TCP", downs[i], "PA", app=app, dst_mac=client_mac))
    if close:
        out.append(pkt(client, server, sp, dport, "TCP", 66, "FA", app=app, src_mac=client_mac))
        out.append(pkt(server, client, dport, sp, "TCP", 66, "FA", app=app, dst_mac=client_mac))
    return out


def dns_lookup(client: str, name: str, rng: random.Random, qtype_size: int = 74, resp_size: int = 120) -> list[dict]:
    sp = ephemeral(rng)
    return [pkt(client, ROUTER.ip, sp, 53, "UDP", qtype_size + len(name), dns=name, app="dns"),
            pkt(ROUTER.ip, client, 53, sp, "UDP", resp_size + len(name), dns=name, app="dns")]


def router_event(category: str, action: str, message: str, severity: str = "info", **kw) -> dict:
    ev = {"source": "router", "category": category, "action": action, "message": message,
          "severity": severity, "tags": ["simulation"]}
    ev.update(kw)
    return ev


def lease_event(dev: Device, lease_seconds: int = 86400, renew: bool = False) -> dict:
    return router_event("dhcp", "lease",
                        f"DHCP{'REQUEST/ACK (renew)' if renew else 'ACK'} {dev.ip} → {dev.mac} ({dev.name})",
                        src_ip=ROUTER.ip, dst_ip=dev.ip, src_port=67, dst_port=68, protocol="UDP",
                        data={"ip": dev.ip, "mac": dev.mac, "hostname": dev.name, "lease_seconds": lease_seconds})


def topology_dict() -> dict:
    return {
        "router": {"ip": ROUTER.ip, "mac": ROUTER.mac, "name": ROUTER.name, "type": ROUTER.type},
        "devices": [{"ip": d.ip, "mac": d.mac, "name": d.name, "type": d.type, "wireless": d.wireless}
                    for d in DEVICES],
        "internet": [dict(h) for h in INTERNET],
    }
