"""
Attack scenario library (contract §7). Every scenario is synthetic: stage
generators yield packet dicts, router/syslog event dicts, or Wait(seconds)
(seconds at speed 1). The controller stamps timestamps and paces them.

Each scenario declares `expected` — the threat types it is built to make the
engine raise. The controller validates them after every run.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Callable, Iterator

from simulation import topology as T


class Wait:
    """Pause the scenario for `seconds` of scenario time. In real-time runs the pause is
    divided by the speed multiplier, but never shorter than `min_real` wall seconds —
    used for beacon check-ins, whose spacing must stay measurable at high speeds."""
    __slots__ = ("seconds", "min_real")

    def __init__(self, seconds: float, min_real: float = 0.0):
        self.seconds = float(seconds)
        self.min_real = float(min_real or 0.0)


@dataclass
class Stage:
    title: str
    detail: str
    duration: float
    run: Callable[[random.Random], Iterator]


@dataclass
class Scenario:
    id: str
    name: str
    description: str
    severity: str
    mitre: list
    expected: list
    stages: list = field(default_factory=list)

    @property
    def duration_s(self) -> float:
        return round(sum(s.duration for s in self.stages), 1)

    def meta(self) -> dict:
        return {"id": self.id, "name": self.name, "description": self.description, "severity": self.severity,
                "duration_s": self.duration_s, "mitre": list(self.mitre),
                "expected_detections": list(self.expected),
                "stages": [{"title": s.title, "detail": s.detail, "duration_s": s.duration} for s in self.stages]}


def _paced(items: list, seconds: float) -> Iterator:
    """Spread a list of packets/events evenly over `seconds`."""
    if not items:
        yield Wait(seconds)
        return
    step = seconds / len(items)
    for it in items:
        yield it
        yield Wait(step)


def _syslog(src: str, dst: str, action: str, message: str, user: str = "root", port: int = 22,
            severity: str = "low") -> dict:
    return {"source": "syslog", "category": "auth", "action": action, "message": message, "severity": severity,
            "src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": "TCP", "tags": ["simulation", "sshd"],
            "data": {"user": user, "service": "ssh" if port == 22 else "telnet", "host": T.BY_IP.get(dst, T.NAS).name}}


def _login_attempt(attacker: str, target: str, port: int, rng: random.Random, result: str,
                   app: str = "ssh") -> list:
    sp = T.ephemeral(rng)
    out = [T.pkt(attacker, target, sp, port, "TCP", 74, "S", app=app),
           T.pkt(target, attacker, port, sp, "TCP", 74, "SA", app=app),
           T.pkt(attacker, target, sp, port, "TCP", 66, "A", app=app),
           T.pkt(target, attacker, port, sp, "TCP", rng.randint(90, 120), "PA", app=app),
           T.pkt(attacker, target, sp, port, "TCP", rng.randint(110, 180), "PA", app=app, auth=result),
           T.pkt(target, attacker, port, sp, "TCP", rng.randint(60, 90), "PA", app=app)]
    if result == "fail":
        out.append(T.pkt(target, attacker, port, sp, "TCP", 66, "FA", app=app))
    return out


def _syn_scan(attacker: str, target: str, ports: list, open_ports: set, rng: random.Random,
              src_mac=None) -> list:
    out = []
    sp = T.ephemeral(rng)
    for p in ports:
        out.append(T.pkt(attacker, target, sp, p, "TCP", 60, "S", src_mac=src_mac))
        if p in open_ports:
            out.append(T.pkt(target, attacker, p, sp, "TCP", 60, "SA", dst_mac=src_mac))
            out.append(T.pkt(attacker, target, sp, p, "TCP", 54, "R", src_mac=src_mac))
        else:
            out.append(T.pkt(target, attacker, p, sp, "TCP", 54, "RA", dst_mac=src_mac))
    return out


TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
             8443, 8888, 5000, 5001, 554, 1433, 1521, 2049, 2121, 2323, 3000, 5432, 5555, 5800, 6000, 6379, 7547,
             8000, 8008, 8081, 8291, 9000, 9090, 9100, 9200, 10000, 27017, 32400, 49152, 50000, 81, 82, 88, 106,
             113, 119, 161, 179, 199, 389, 427, 465, 513, 514, 515, 543, 544, 548, 587, 631, 646, 873, 990,
             1025, 1026, 1027, 1110, 1900, 2000, 2001, 3128, 4899, 5009, 5051, 5060, 5101, 5190, 5357, 5631,
             5666, 6001, 6646, 7070, 8009, 8010, 8031]


# =============================================================================
# Scenarios
# =============================================================================

def port_scan() -> Scenario:
    nas_open = set(T.NAS.services)

    def s1(r):
        items = []
        for _ in range(3):
            items += [T.pkt(T.SCANNER, T.NAS.ip, 0, 0, "ICMP", 60), T.pkt(T.NAS.ip, T.SCANNER, 0, 0, "ICMP", 60)]
        items.append(T.router_event("nat", "port_forward_hit",
                                    f"Port-forward/DMZ: inbound {T.SCANNER} → {T.NAS.ip} (home-nas)",
                                    src_ip=T.SCANNER, dst_ip=T.NAS.ip, protocol="ICMP"))
        yield from _paced(items, 4)

    def s2(r):
        ports = TOP_PORTS[:]
        r.shuffle(ports)
        yield from _paced(_syn_scan(T.SCANNER, T.NAS.ip, ports, nas_open, r), 10)

    def s3(r):
        items = []
        for p in (22, 445, 5001):
            items += T.tcp_session(T.SCANNER, T.NAS.ip, p, r, up=[120], down=[240], app="banner")
        yield from _paced(items, 5)

    def s4(r):
        items = [T.router_event("firewall", "deny", f"Firewall: dropped inbound TCP {T.SCANNER} → WAN:{p}",
                                src_ip=T.SCANNER, dst_port=p, protocol="TCP") for p in (23, 3389, 8080, 7547)]
        yield from _paced(items, 3)

    return Scenario(
        "port_scan", "Internet port scan",
        "An internet scanner discovers that the NAS is exposed through a port forward (DMZ) and maps every "
        "open service on it.", "MEDIUM", ["T1595", "T1046", "T1133"], ["PORT_SCAN", "RISKY_SERVICE_PORT"],
        [Stage("Reconnaissance ping", f"{T.SCANNER} pings home-nas through the router's DMZ forward.", 4, s1),
         Stage("SYN scan of 100 ports", "Half-open SYN probes; closed ports answer RST, open ones SYN-ACK.", 10, s2),
         Stage("Service fingerprinting", "Banner grabs on SSH (22), SMB (445) and the NAS web UI (5001).", 5, s3),
         Stage("Scanner moves on", "The router firewall drops its probes on other WAN ports.", 3, s4)])


def ssh_brute_force() -> Scenario:
    users = ["root", "admin", "user", "ubuntu", "pi", "test", "nas", "backup"]

    def s1(r):
        yield from _paced(T.tcp_session(T.SSH_BRUTER, T.NAS.ip, 22, r, up=[40], down=[41], app="ssh"), 3)

    def s2(r):
        items = []
        for i in range(40):
            u = users[i % len(users)]
            items.append(_login_attempt(T.SSH_BRUTER, T.NAS.ip, 22, r, "fail"))
            items.append([_syslog(T.SSH_BRUTER, T.NAS.ip, "login_failed",
                                  f"sshd[{2000 + i}]: Failed password for {u} from {T.SSH_BRUTER} port "
                                  f"{T.ephemeral(r)} ssh2", user=u)])
        step = 16 / len(items)
        for group in items:
            for it in group:
                yield it
            yield Wait(step)

    def s3(r):
        items = [T.router_event("firewall", "allow", f"Port forward WAN:22 → {T.NAS.ip}:22 hit 40 times by "
                                f"{T.SSH_BRUTER} in 20s", severity="low", src_ip=T.SSH_BRUTER, dst_ip=T.NAS.ip,
                                dst_port=22, protocol="TCP")]
        yield from _paced(items, 3)

    def s4(r):
        yield from _paced([_syslog(T.SSH_BRUTER, T.NAS.ip, "disconnect",
                                   f"sshd[2100]: Disconnected from authenticating user root {T.SSH_BRUTER} "
                                   f"[preauth]", severity="info")], 3)

    return Scenario(
        "ssh_brute_force", "SSH password brute force",
        "A bot hammers the NAS's internet-exposed SSH service with password guesses; the NAS's own logs (syslog) "
        "corroborate the packets.", "HIGH", ["T1110"], ["BRUTE_FORCE"],
        [Stage("SSH service discovered", f"{T.SSH_BRUTER} opens a connection to home-nas:22 and reads the banner.", 3, s1),
         Stage("Password guessing", "40 login attempts with common usernames; sshd logs every failure.", 16, s2),
         Stage("Router sees the hammering", "The port-forward rule for SSH is hit repeatedly.", 3, s3),
         Stage("Attacker gives up", "No password worked — this time.", 3, s4)])


def c2_beacon() -> Scenario:
    def s1(r):
        items = T.dns_lookup(T.LAPTOP.ip, "invoice-update.evil-c2.example", r)
        items += T.tcp_session(T.LAPTOP.ip, T.PAYLOAD_HOST, 80, r, up=[420], down=[1460] * 6, app="http")
        yield from _paced(items, 4)

    def beacon(r):
        return T.tcp_session(T.LAPTOP.ip, T.C2_COMMODITY, 443, r, up=[r.randint(200, 240)],
                             down=[r.randint(160, 190)], app="tls")

    # HTTPS (443) beacons need 12 regular intervals before they count (cloud apps poll
    # on 443 too), so the implant checks in 14 times before the operator's task.
    def s2(r):
        for _ in range(14):
            for p in beacon(r):
                yield p
            yield Wait(2.5 * r.uniform(0.97, 1.03), min_real=0.6)

    def s3(r):
        items = T.tcp_session(T.LAPTOP.ip, T.C2_COMMODITY, 443, r, up=[1460] * 30, down=[1460] * 20, app="tls")
        yield from _paced(items, 2)
        yield Wait(max(0.1, 2.5 * r.uniform(0.97, 1.03) - 2), min_real=0.6)

    def s4(r):
        for _ in range(2):
            for p in beacon(r):
                yield p
            yield Wait(2.5 * r.uniform(0.97, 1.03), min_real=0.6)

    return Scenario(
        "c2_beacon", "Malware command-and-control",
        "The family laptop opens a malicious invoice. The implant resolves a known-bad domain, downloads its "
        "payload and starts checking in with its operator every few seconds.", "HIGH", ["T1071", "T1071.004"],
        ["BLOCKLIST_DOMAIN_MATCH", "BLOCKLIST_IP_MATCH", "C2_BEACONING"],
        [Stage("Malicious attachment opened", "DNS lookup of invoice-update.evil-c2.example, then the payload "
                                              f"download from staging server {T.PAYLOAD_HOST}.", 4, s1),
         Stage("Implant beacons home", "Small HTTPS check-ins every 2.5 s with ~3% jitter.", 35, s2),
         Stage("Operator sends a task", "A larger exchange: commands down, results up.", 2.5, s3),
         Stage("Beaconing continues", "The implant goes back to its heartbeat.", 5, s4)])


def dns_tunnel() -> Scenario:
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"

    def s1(r):
        items = []
        for n in ("api.social-app.example", "push.phone-os.example"):
            items += T.dns_lookup(T.PHONE.ip, n, r)
        yield from _paced(items, 3)

    def s2(r):
        items = []
        for i in range(50):
            chunk = "".join(r.choice(alphabet) for _ in range(r.randint(52, 60)))
            name = f"{chunk}.{i:04x}.t.exfil-dns.example"
            items.append(T.dns_lookup(T.PHONE.ip, name, r, resp_size=90))
            if i % 10 == 0:
                items.append([T.router_event("dns", "forward", f"dnsmasq: query[TXT] {name[:40]}… from {T.PHONE.ip}",
                                             src_ip=T.PHONE.ip, dst_ip=T.ROUTER.ip, dst_port=53, protocol="UDP",
                                             data={"query": name, "qtype": "TXT"})])
        step = 15 / len(items)
        for group in items:
            for it in group:
                yield it
            yield Wait(step)

    def s3(r):
        items = []
        for i in range(8):
            sp = T.ephemeral(r)
            name = f"cmd{i}.t.exfil-dns.example"
            items.append(T.pkt(T.ROUTER.ip, T.PHONE.ip, 53, sp, "UDP", 380, dns=name, app="dns"))
        yield from _paced(items, 5)

    return Scenario(
        "dns_tunnel", "DNS tunneling exfiltration",
        "A malicious app on the phone smuggles data out by encoding it into the names of DNS queries, a channel "
        "most firewalls let through.", "HIGH", ["T1048", "T1071.004"], ["DNS_TUNNELING"],
        [Stage("Normal lookups", "The phone behaves normally at first.", 3, s1),
         Stage("Encoded query burst", "50 queries with 52–60 character base32 labels under exfil-dns.example.", 15, s2),
         Stage("Commands ride back in TXT answers", "Large TXT responses return to the phone.", 5, s3)])


def arp_spoof() -> Scenario:
    evil = T.EVIL_PI

    def s0(r):
        items = [T.arp("who-has", T.LAPTOP.ip, T.LAPTOP.mac, T.ROUTER.ip),
                 T.arp("is-at", T.ROUTER.ip, T.ROUTER.mac, T.LAPTOP.ip, T.LAPTOP.mac),
                 T.arp("who-has", T.ROUTER.ip, T.ROUTER.mac, T.PHONE.ip),
                 T.arp("is-at", T.PHONE.ip, T.PHONE.mac, T.ROUTER.ip, T.ROUTER.mac)]
        yield from _paced(items, 3)

    def s1(r):
        items = [T.arp("who-has", evil.ip, evil.mac, T.ROUTER.ip),
                 T.arp("is-at", T.ROUTER.ip, T.ROUTER.mac, evil.ip, evil.mac),
                 T.arp("who-has", evil.ip, evil.mac, T.LAPTOP.ip),
                 T.arp("is-at", T.LAPTOP.ip, T.LAPTOP.mac, evil.ip, evil.mac)]
        yield from _paced(items, 4)

    def s2(r):
        items = []
        for _ in range(8):
            for victim in (T.LAPTOP, T.PHONE, T.TV):
                items.append(T.arp("is-at", T.ROUTER.ip, evil.mac, victim.ip, victim.mac))
        yield from _paced(items, 10)

    def s3(r):
        items = [T.arp("is-at", T.LAPTOP.ip, evil.mac, T.ROUTER.ip, T.ROUTER.mac) for _ in range(6)]
        yield from _paced(items, 6)

    def s4(r):
        items = []
        for _ in range(4):
            sess = T.tcp_session(T.LAPTOP.ip, T.CDN[2], 443, r, up=[600], down=[1460, 1460], app="tls")
            for p in sess:
                if p["src_ip"] == T.LAPTOP.ip:
                    p["dst_mac"] = evil.mac
            items += sess
        yield from _paced(items, 6)

    return Scenario(
        "arp_spoof", "ARP spoofing man-in-the-middle",
        "A Raspberry Pi plugged in behind the TV poisons ARP caches so that the laptop, phone and TV send their "
        "internet traffic through it instead of the router.", "CRITICAL", ["T1557.002", "T1200"], ["ARP_SPOOFING"],
        [Stage("Normal ARP", "Devices learn the router's real MAC address.", 3, s0),
         Stage("Unknown device appears", f"{evil.ip} ({evil.mac}, Raspberry Pi) starts asking who is who.", 4, s1),
         Stage("'I am the router'", "Forged ARP replies tell the laptop, phone and TV that 192.168.1.1 is at the "
                                     "attacker's MAC.", 10, s2),
         Stage("'I am the laptop'", "The router is told the laptop moved to the attacker's MAC.", 6, s3),
         Stage("Traffic flows through the attacker", "The laptop's HTTPS now goes to the impostor's MAC.", 6, s4)])


def ddos_flood() -> Scenario:
    def sources(r, n, prefix):
        # 198.51.100.0–99 hosts the simulated C2/loader infrastructure (some of it on the
        # sample blocklist) — keep flood sources outside it.
        lo = 100 if prefix == "198.51.100" else 100
        return [f"{prefix}.{r.randint(lo, 254)}" for _ in range(n)]

    def s1(r):
        srcs = sources(r, 10, "203.0.113")
        items = [T.pkt(r.choice(srcs), T.NAS.ip, T.ephemeral(r), 5001, "TCP", 60, "S") for _ in range(40)]
        yield from _paced(items, 4)

    def s2(r):
        srcs = sources(r, 200, "203.0.113") + sources(r, 60, "198.51.100")
        n = 3000
        step = 12 / n
        for _ in range(n):
            yield T.pkt(r.choice(srcs), T.NAS.ip, T.ephemeral(r), 5001, "TCP", 60, "S")
            yield Wait(step)

    def s3(r):
        refl = sources(r, 120, "198.51.100")
        n = 900
        step = 6 / n
        for _ in range(n):
            sp = r.choice([123, 1900, 53, 389, 11211])
            yield T.pkt(r.choice(refl), T.NAS.ip, sp, T.ephemeral(r), "UDP", r.randint(468, 1400))
            yield Wait(step)

    def s4(r):
        items = [T.router_event("firewall", "dos_protect", "Router DoS protection: SYN flood threshold exceeded on "
                                "WAN, dropping excess SYNs", severity="medium", dst_ip=T.NAS.ip, dst_port=5001,
                                protocol="TCP")]
        items += [T.pkt(f"203.0.113.{r.randint(100, 254)}", T.NAS.ip, T.ephemeral(r), 5001, "TCP", 60, "S")
                  for _ in range(20)]
        yield from _paced(items, 3)

    return Scenario(
        "ddos_flood", "Botnet DDoS flood",
        "A botnet floods the NAS's forwarded web port with spoofed SYN packets, then adds a UDP reflection "
        "wave (NTP/SSDP/DNS/LDAP/memcached).", "HIGH", ["T1498", "T1498.002"], ["DDOS_INDICATOR"],
        [Stage("Botnet warms up", "A handful of sources probe home-nas:5001.", 4, s1),
         Stage("SYN flood", "~250 packets/s from 260 spoofed sources.", 12, s2),
         Stage("UDP reflection wave", "Amplified UDP replies from 120 reflectors.", 6, s3),
         Stage("Flood subsides", "The router's DoS protection kicks in.", 3, s4)])


def data_exfil() -> Scenario:
    def s1(r):
        sp = T.ephemeral(r)
        items = T.tcp_session(T.LAPTOP.ip, T.NAS.ip, 445, r, up=[300], down=[1460], app="smb", close=False, sport=sp)
        for _ in range(60):
            items.append(T.pkt(T.NAS.ip, T.LAPTOP.ip, 445, sp, "TCP", 60000, "A", app="smb"))
            items.append(T.pkt(T.LAPTOP.ip, T.NAS.ip, sp, 445, "TCP", 66, "A", app="smb"))
        yield from _paced(items, 6)

    def s2(r):
        yield from _paced(T.dns_lookup(T.LAPTOP.ip, "upload.file-drop.example", r), 2)

    def s3(r):
        sp = T.ephemeral(r)
        items = T.tcp_session(T.LAPTOP.ip, T.EXFIL_DROP, 443, r, up=[517], down=[1460], app="tls", close=False, sport=sp)
        for i in range(620):
            items.append(T.pkt(T.LAPTOP.ip, T.EXFIL_DROP, sp, 443, "TCP", 60000, "PA", app="tls"))
            if i % 4 == 0:
                items.append(T.pkt(T.EXFIL_DROP, T.LAPTOP.ip, 443, sp, "TCP", 66, "A", app="tls"))
        yield from _paced(items, 18)

    def s4(r):
        yield from _paced([T.router_event("nat", "session_end", f"NAT: session {T.LAPTOP.ip} → {T.EXFIL_DROP}:443 "
                                          f"closed, 37.2 MB sent / 0.1 MB received", src_ip=T.LAPTOP.ip,
                                          dst_ip=T.EXFIL_DROP, dst_port=443, protocol="TCP", severity="low")], 3)

    return Scenario(
        "data_exfil", "Bulk data exfiltration",
        "Files are copied off the NAS onto the laptop, compressed, and uploaded to an unfamiliar server on "
        "the internet.", "HIGH", ["T1041", "T1567"], ["DATA_EXFILTRATION"],
        [Stage("Staging files from the NAS", "~3.6 MB pulled over SMB (internal, looks normal).", 6, s1),
         Stage("Resolving the drop server", "upload.file-drop.example", 2, s2),
         Stage("Upload to an unknown server", f"~37 MB pushed to {T.EXFIL_DROP}:443 with almost nothing coming back.", 18, s3),
         Stage("Upload complete", "The router's NAT log shows the lopsided session.", 3, s4)])


def rogue_device() -> Scenario:
    rogue = T.ROGUE_PI

    def s0(r):
        items = T.tcp_session(T.TV.ip, T.STREAMING[1], 443, r, up=[300], down=[1460, 1460], app="tls")
        yield from _paced(items, 2)

    def s1(r):
        items = [T.arp("who-has", rogue.ip, rogue.mac, T.ROUTER.ip),
                 T.arp("is-at", T.ROUTER.ip, T.ROUTER.mac, rogue.ip, rogue.mac),
                 T.pkt(rogue.ip, "224.0.0.251", 5353, 5353, "UDP", 120, src_mac=rogue.mac, app="mdns",
                       dst_mac="01:00:5e:00:00:fb")]
        items += T.dns_lookup(rogue.ip, "deb.debian.example", r)
        for p in items:
            if p["src_ip"] == rogue.ip:
                p["src_mac"] = rogue.mac
            if p["dst_ip"] == rogue.ip:
                p["dst_mac"] = rogue.mac
        yield from _paced(items, 5)

    def s2(r):
        items = T.tcp_session(T.TV.ip, T.STREAMING[1], 443, r, up=[300], down=[1460], app="tls")
        items += T.tcp_session(rogue.ip, T.CDN[5], 443, r, up=[400], down=[1460], app="tls", client_mac=T.TV.mac)
        yield from _paced(items, 6)

    def s3(r):
        items = []
        for _ in range(4):
            items.append(T.pkt(T.FOREIGN_IP, "192.168.1.255", 137, 137, "UDP", 92, src_mac=rogue.mac,
                               dst_mac="ff:ff:ff:ff:ff:ff", app="netbios"))
            items.append(T.pkt(T.FOREIGN_IP, T.NAS.ip, T.ephemeral(r), 445, "TCP", 60, "S", src_mac=rogue.mac))
        yield from _paced(items, 5)

    def s4(r):
        ports = [21, 22, 23, 80, 111, 139, 443, 445, 548, 873, 2049, 3306, 5000, 5001, 5432, 6379, 8080, 8443,
                 9000, 9090]
        yield from _paced(_syn_scan(rogue.ip, T.NAS.ip, ports, set(T.NAS.services), r, src_mac=T.TV.mac), 8)

    return Scenario(
        "rogue_device", "Rogue device on the LAN",
        "Someone plugs a Raspberry Pi into a spare network port. It never asks the router for an address, clones "
        "the smart TV's MAC address to blend in, uses a second address from a foreign subnet and starts probing "
        "the NAS.", "HIGH", ["T1200", "T1599", "T1046"], ["NEW_DEVICE", "ROGUE_DEVICE", "UNEXPECTED_SUBNET", "PORT_SCAN"],
        [Stage("Normal evening", "The TV is streaming.", 2, s0),
         Stage("Unknown device appears", f"{rogue.ip} ({rogue.mac}) shows up with no DHCP lease.", 5, s1),
         Stage("MAC address cloned", "It switches to the living-room TV's MAC while the TV is still online.", 6, s2),
         Stage("Foreign subnet", f"It also talks from {T.FOREIGN_IP}, an address that doesn't belong here.", 5, s3),
         Stage("Probing the NAS", "SYN probes against 20 NAS ports.", 8, s4)])


def iot_botnet() -> Scenario:
    creds = [("root", "xc3511"), ("root", "vizxv"), ("admin", "admin"), ("root", "888888"), ("root", "default"),
             ("support", "support"), ("root", "12345"), ("admin", "password"), ("root", "54321"), ("user", "user")]

    def s1(r):
        items = [T.router_event("nat", "upnp_add",
                                f"UPnP: {T.CAMERA.name} ({T.CAMERA.ip}) added port mapping WAN TCP 2323 → "
                                f"{T.CAMERA.ip}:23", severity="low", src_ip=T.CAMERA.ip, dst_ip=T.ROUTER.ip,
                                protocol="TCP", tags=["simulation", "upnp"],
                                data={"internal_ip": T.CAMERA.ip, "external_port": 2323, "internal_port": 23,
                                      "protocol": "TCP", "upnp": True})]
        sp = T.ephemeral(r)
        items += [T.pkt(T.MIRAI_BOT, T.CAMERA.ip, sp, 23, "TCP", 60, "S", app="telnet"),
                  T.pkt(T.CAMERA.ip, T.MIRAI_BOT, 23, sp, "TCP", 60, "SA", app="telnet"),
                  T.pkt(T.MIRAI_BOT, T.CAMERA.ip, sp, 23, "TCP", 54, "R", app="telnet")]
        yield from _paced(items, 5)

    def s2(r):
        groups = []
        for u, pw in creds:
            groups.append(_login_attempt(T.MIRAI_BOT, T.CAMERA.ip, 23, r, "fail", app="telnet")
                          + [_syslog(T.MIRAI_BOT, T.CAMERA.ip, "login_failed",
                                     f"telnetd: login failed for '{u}' from {T.MIRAI_BOT}", user=u, port=23)])
        groups.append(_login_attempt(T.MIRAI_BOT, T.CAMERA.ip, 23, r, "success", app="telnet")
                      + [_syslog(T.MIRAI_BOT, T.CAMERA.ip, "login_success",
                                 f"telnetd: root login from {T.MIRAI_BOT} (password xmhdipc)", port=23,
                                 severity="high")])
        step = 10 / len(groups)
        for g in groups:
            for it in g:
                yield it
            yield Wait(step)

    def s3(r):
        items = T.dns_lookup(T.CAMERA.ip, "bins.mirai-loader.example", r)
        items += T.tcp_session(T.CAMERA.ip, T.MIRAI_LOADER, 80, r, up=[160], down=[1460] * 12, app="http")
        yield from _paced(items, 5)

    def s4(r):
        targets = [d.ip for d in T.DEVICES if d.ip != T.CAMERA.ip]
        targets += [f"{r.choice(['198.51.100', '203.0.113'])}.{r.randint(2, 119)}" for _ in range(34)]
        r.shuffle(targets)
        items = []
        for t in targets:
            port = 23 if r.random() < 0.8 else 2323
            items.append(T.pkt(T.CAMERA.ip, t, T.ephemeral(r), port, "TCP", 60, "S", app="telnet"))
            if t.startswith("192.168.1."):
                items.append(T.pkt(t, T.CAMERA.ip, port, 0, "TCP", 54, "RA"))
        yield from _paced(items, 15)

    def s5(r):
        items = []
        for _ in range(4):
            items += T.tcp_session(T.CAMERA.ip, T.MIRAI_C2, 48101, r, up=[80], down=[60], app="mirai")
        yield from _paced(items, 8)

    return Scenario(
        "iot_botnet", "IoT camera joins a Mirai-style botnet",
        "The front-door camera opened a Telnet port to the internet via UPnP. A Mirai bot logs in with a "
        "factory password, installs malware, and the camera starts scanning for more victims.", "CRITICAL",
        ["T1562.004", "T1133", "T1110", "T1078", "T1210"],
        ["UPNP_PORT_OPENED", "RISKY_SERVICE_PORT", "BRUTE_FORCE", "IOT_BOTNET"],
        [Stage("Camera exposes Telnet via UPnP", "The router maps WAN 2323 → camera:23; a bot finds it within "
                                                 "seconds.", 5, s1),
         Stage("Factory-password guessing", "10 Mirai dictionary credentials fail, the 11th works.", 10, s2),
         Stage("Malware download", "The camera fetches its payload from a known loader.", 5, s3),
         Stage("Camera scans for victims", "Telnet SYNs to every LAN device and dozens of internet hosts.", 15, s4),
         Stage("Reporting to the botnet C2", "Check-ins on TCP 48101.", 8, s5)])


def apt_kill_chain() -> Scenario:
    def s1(r):
        ports = TOP_PORTS[:40]
        r.shuffle(ports)
        yield from _paced(_syn_scan(T.APT_OPERATOR, T.NAS.ip, ports, set(T.NAS.services), r), 10)

    def s2(r):
        groups = []
        for i in range(30):
            u = ["admin", "root", "nasadmin", "backup"][i % 4]
            groups.append(_login_attempt(T.APT_OPERATOR, T.NAS.ip, 22, r, "fail")
                          + [_syslog(T.APT_OPERATOR, T.NAS.ip, "login_failed",
                                     f"sshd[{3100 + i}]: Failed password for {u} from {T.APT_OPERATOR} ssh2", user=u)])
        step = 16 / len(groups)
        for g in groups:
            for it in g:
                yield it
            yield Wait(step)

    def s3(r):
        items = _login_attempt(T.APT_OPERATOR, T.NAS.ip, 22, r, "success")
        items.append(_syslog(T.APT_OPERATOR, T.NAS.ip, "login_success",
                             f"sshd[3200]: Accepted password for nasadmin from {T.APT_OPERATOR} ssh2",
                             user="nasadmin", severity="high"))
        sp = T.ephemeral(r)
        for _ in range(10):
            items.append(T.pkt(T.APT_OPERATOR, T.NAS.ip, sp, 22, "TCP", r.randint(90, 200), "PA", app="ssh"))
            items.append(T.pkt(T.NAS.ip, T.APT_OPERATOR, 22, sp, "TCP", r.randint(100, 900), "PA", app="ssh"))
        yield from _paced(items, 4)

    def s4(r):
        # 14 check-ins: HTTPS beacons need 12 regular intervals before they count
        for _ in range(14):
            for p in T.tcp_session(T.NAS.ip, T.C2_APT, 443, r, up=[r.randint(180, 220)], down=[r.randint(140, 170)],
                                   app="tls"):
                yield p
            yield Wait(1.5 * r.uniform(0.97, 1.03), min_real=0.6)

    def s5(r):
        sp = T.ephemeral(r)
        items = T.tcp_session(T.NAS.ip, T.C2_APT, 443, r, up=[517], down=[1460], app="tls", close=False, sport=sp)
        for i in range(680):
            items.append(T.pkt(T.NAS.ip, T.C2_APT, sp, 443, "TCP", 60000, "PA", app="tls"))
            if i % 5 == 0:
                items.append(T.pkt(T.C2_APT, T.NAS.ip, 443, sp, "TCP", 66, "A", app="tls"))
        yield from _paced(items, 15)

    return Scenario(
        "apt_kill_chain", "Targeted attack: full kill chain",
        "A human operator scans the home network's exposed NAS, brute-forces SSH, logs in, installs a beacon and "
        "steals ~40 MB of family photos and documents. HomeGuard correlates every step into one incident.",
        "CRITICAL", ["T1595", "T1110", "T1078", "T1071", "T1041"],
        ["PORT_SCAN", "BRUTE_FORCE", "BRUTE_FORCE_SUCCESS", "C2_BEACONING", "DATA_EXFILTRATION"],
        [Stage("Reconnaissance", f"{T.APT_OPERATOR} SYN-scans 40 ports on home-nas.", 10, s1),
         Stage("Credential access", "30 SSH password guesses against the NAS.", 16, s2),
         Stage("Initial access", "The 31st password works: an interactive SSH session starts.", 4, s3),
         Stage("Command & control", f"The NAS beacons to {T.C2_APT} every 1.5 s.", 21, s4),
         Stage("Exfiltration", f"~40 MB uploaded to {T.C2_APT} over HTTPS.", 15, s5)])


def router_takeover() -> Scenario:
    def s1(r):
        items = [T.router_event("auth", "login_failed",
                                f"httpd: admin login failed for 'admin' from {T.ROUTER_ATTACKER} (remote management)",
                                severity="low", src_ip=T.ROUTER_ATTACKER, dst_ip=T.ROUTER.ip, dst_port=8443,
                                protocol="TCP", data={"user": "admin", "service": "web_admin"}) for _ in range(12)]
        yield from _paced(items, 12)

    def s2(r):
        yield from _paced([T.router_event("auth", "login_success",
                                          f"httpd: admin login SUCCESS from {T.ROUTER_ATTACKER} (remote management)",
                                          severity="high", src_ip=T.ROUTER_ATTACKER, dst_ip=T.ROUTER.ip,
                                          dst_port=8443, protocol="TCP",
                                          data={"user": "admin", "service": "web_admin"})], 3)

    def s3(r):
        yield from _paced([T.router_event("nat", "upnp_add",
                                          f"UPnP/port-forward: WAN TCP 3389 → {T.LAPTOP.ip}:3389 added",
                                          severity="low", src_ip=T.LAPTOP.ip, dst_ip=T.ROUTER.ip, protocol="TCP",
                                          tags=["simulation", "upnp"],
                                          data={"internal_ip": T.LAPTOP.ip, "external_port": 3389,
                                                "internal_port": 3389, "upnp": True})], 5)

    def s4(r):
        yield from _paced([T.router_event("config", "dns_changed",
                                          "Config: WAN DNS servers changed to 203.0.113.99, 203.0.113.98",
                                          severity="high", src_ip=T.ROUTER_ATTACKER, dst_ip=T.ROUTER.ip,
                                          data={"dns": ["203.0.113.99", "203.0.113.98"]})], 4)

    return Scenario(
        "router_takeover", "Router admin takeover",
        "Remote management is left on. An attacker guesses the router's admin password, then opens a Remote "
        "Desktop port to the laptop and hijacks DNS.", "CRITICAL", ["T1110", "T1078", "T1562.004"],
        ["ROUTER_BRUTE_FORCE", "UPNP_PORT_OPENED"],
        [Stage("Admin page brute force", "12 failed admin logins from the internet.", 12, s1),
         Stage("Admin login succeeds", "The attacker is now the router's administrator.", 3, s2),
         Stage("Back door opened", "A port forward exposes the laptop's Remote Desktop.", 5, s3),
         Stage("DNS hijacked", "All lookups would now go to the attacker's resolver.", 4, s4)])


_FACTORIES = [port_scan, ssh_brute_force, c2_beacon, dns_tunnel, arp_spoof, ddos_flood, data_exfil, rogue_device,
              iot_botnet, apt_kill_chain, router_takeover]


def build_all() -> dict[str, Scenario]:
    return {s.id: s for s in (f() for f in _FACTORIES)}
