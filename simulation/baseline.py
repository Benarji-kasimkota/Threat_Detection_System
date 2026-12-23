"""
Benign baseline traffic for the virtual home network.

Weighted random activities fill the requested packet rate (browsing, phone
apps, TV streaming, camera upload, NAS file sharing, printing ...); periodic
background chatter (NTP, mDNS, SSDP, ARP, IoT cloud heartbeats with natural
jitter) and router log events (DHCP renewals, Wi-Fi roaming, NAT, firewall
drops of internet background noise, DNS forwarding) are scheduled on the
generator's clock, so they stay realistic whatever the packet rate.
"""

from __future__ import annotations

import random
from typing import Optional

from simulation import topology as T


class BaselineGenerator:
    def __init__(self, seed: Optional[int] = None):
        self.rng = random.Random(seed)
        self._pending: list = []          # packets of the flow in progress
        self._sched: dict[str, float] = {}
        self._persist = {}                # long-lived TCP connections (camera upload, phone push, SMB)
        self._activities = [
            (30, self._browse), (16, self._phone_app), (22, self._tv_stream), (10, self._camera_upload),
            (6, self._smb), (4, self._iot_dns), (3, self._nas_backup), (2, self._nas_web), (1, self._print_job),
            (1, self._ping_router), (3, self._phone_push),
        ]
        self._total_w = sum(w for w, _ in self._activities)

    # ------------------------------------------------------------------ public
    def due_periodic(self, now: float) -> list:
        """Packets and router events whose schedule is due at `now`."""
        out: list = []
        r = self.rng
        jobs = [
            ("thermo_poll", lambda: r.uniform(12, 48), self._thermostat_poll),
            ("cam_heartbeat", lambda: r.uniform(8, 32), self._camera_heartbeat),
            ("ntp", lambda: r.uniform(40, 120), self._ntp),
            ("mdns", lambda: r.uniform(6, 20), self._mdns),
            ("ssdp", lambda: r.uniform(20, 60), self._ssdp),
            ("arp", lambda: r.uniform(10, 30), self._arp_refresh),
            ("ev_dhcp", lambda: r.uniform(60, 150), self._ev_dhcp_renew),
            ("ev_wifi", lambda: r.uniform(70, 180), self._ev_wifi),
            ("ev_nat", lambda: r.uniform(15, 45), self._ev_nat),
            ("ev_fw", lambda: r.uniform(4, 12), self._ev_firewall_noise),
            ("ev_dns", lambda: r.uniform(5, 15), self._ev_dns_forward),
        ]
        for name, interval, fn in jobs:
            due = self._sched.get(name)
            if due is None:
                self._sched[name] = now + interval() * r.random()
                continue
            if now >= due:
                self._sched[name] = now + interval()
                out.extend(fn())
        return out

    def next_packet(self) -> dict:
        """Next packet of the weighted random benign activity mix."""
        while not self._pending:
            x = self.rng.uniform(0, self._total_w)
            for w, fn in self._activities:
                x -= w
                if x <= 0:
                    self._pending = fn()
                    break
        return self._pending.pop(0)

    # ------------------------------------------------------------------ activities
    def _browse(self) -> list:
        r = self.rng
        name = r.choice(T.DOMAINS[T.LAPTOP.ip])
        out = T.dns_lookup(T.LAPTOP.ip, name, r)
        cdn = r.choice(T.CDN)
        if r.random() < 0.35:   # QUIC
            sp = T.ephemeral(r)
            for _ in range(r.randint(2, 5)):
                out.append(T.pkt(T.LAPTOP.ip, cdn, sp, 443, "UDP", r.randint(80, 1350), app="quic"))
                out.append(T.pkt(cdn, T.LAPTOP.ip, 443, sp, "UDP", r.randint(600, 1350), app="quic"))
        else:
            out += T.tcp_session(T.LAPTOP.ip, cdn, 443, r, up=[r.randint(300, 900)],
                                 down=[r.randint(900, 1460) for _ in range(r.randint(1, 4))], app="tls")
        return out

    def _phone_app(self) -> list:
        r = self.rng
        name = r.choice(T.DOMAINS[T.PHONE.ip])
        out = T.dns_lookup(T.PHONE.ip, name, r)
        out += T.tcp_session(T.PHONE.ip, r.choice(T.APP_CLOUD), 443, r, up=[r.randint(200, 700)],
                             down=[r.randint(500, 1460) for _ in range(r.randint(1, 3))], app="tls")
        return out

    def _tv_stream(self) -> list:
        r = self.rng
        key = "tv"
        if key not in self._persist or r.random() < 0.05:
            self._persist[key] = (r.choice(T.STREAMING), T.ephemeral(r))
        srv, sp = self._persist[key]
        out = []
        for _ in range(r.randint(4, 10)):
            out.append(T.pkt(srv, T.TV.ip, 443, sp, "TCP", r.randint(1300, 1460), "A", app="tls"))
        out.append(T.pkt(T.TV.ip, srv, sp, 443, "TCP", 66, "A", app="tls"))
        return out

    def _camera_upload(self) -> list:
        r = self.rng
        key = "cam"
        if key not in self._persist or r.random() < 0.02:
            self._persist[key] = T.ephemeral(r)
        sp = self._persist[key]
        out = [T.pkt(T.CAMERA.ip, T.CAMERA_CLOUD, sp, 443, "TCP", r.randint(900, 1400), "PA", app="tls")
               for _ in range(r.randint(1, 3))]
        out.append(T.pkt(T.CAMERA_CLOUD, T.CAMERA.ip, 443, sp, "TCP", 66, "A", app="tls"))
        return out

    def _phone_push(self) -> list:
        r = self.rng
        key = "push"
        if key not in self._persist or r.random() < 0.03:
            self._persist[key] = (r.choice(T.APP_CLOUD), T.ephemeral(r))
        srv, sp = self._persist[key]
        return [T.pkt(T.PHONE.ip, srv, sp, 5228, "TCP", r.randint(80, 140), "PA", app="tls"),
                T.pkt(srv, T.PHONE.ip, 5228, sp, "TCP", r.randint(80, 300), "PA", app="tls")]

    def _smb(self) -> list:
        r = self.rng
        key = "smb"
        if key not in self._persist or r.random() < 0.05:
            self._persist[key] = T.ephemeral(r)
            return T.tcp_session(T.LAPTOP.ip, T.NAS.ip, 445, r, up=[200, 180], down=[1460, 1460, 900],
                                 app="smb", close=False, sport=self._persist[key])
        sp = self._persist[key]
        out = [T.pkt(T.LAPTOP.ip, T.NAS.ip, sp, 445, "TCP", r.randint(150, 400), "PA", app="smb")]
        out += [T.pkt(T.NAS.ip, T.LAPTOP.ip, 445, sp, "TCP", 1460, "A", app="smb") for _ in range(r.randint(2, 6))]
        return out

    def _iot_dns(self) -> list:
        r = self.rng
        dev = r.choice([T.CAMERA, T.THERMOSTAT, T.TV, T.PRINTER, T.NAS])
        return T.dns_lookup(dev.ip, r.choice(T.DOMAINS[dev.ip]), r)

    def _nas_backup(self) -> list:
        r = self.rng
        return T.tcp_session(T.NAS.ip, T.UPDATES, 443, r, up=[r.randint(800, 1460) for _ in range(r.randint(2, 4))],
                             down=[300], app="tls")

    def _nas_web(self) -> list:
        r = self.rng
        client = r.choice([T.LAPTOP, T.PHONE])
        return T.tcp_session(client.ip, T.NAS.ip, 5001, r, up=[450], down=[1460, 1200], app="https")

    def _print_job(self) -> list:
        r = self.rng
        return T.tcp_session(T.LAPTOP.ip, T.PRINTER.ip, 631, r, up=[1460, 1460, 800], down=[300], app="ipp")

    def _ping_router(self) -> list:
        return [T.pkt(T.LAPTOP.ip, T.ROUTER.ip, 0, 0, "ICMP", 98),
                T.pkt(T.ROUTER.ip, T.LAPTOP.ip, 0, 0, "ICMP", 98)]

    # ------------------------------------------------------------------ periodic
    def _thermostat_poll(self) -> list:
        r = self.rng
        return T.tcp_session(T.THERMOSTAT.ip, T.THERMO_CLOUD, 443, r, up=[r.randint(250, 420)],
                             down=[r.randint(200, 600)], app="tls")

    def _camera_heartbeat(self) -> list:
        r = self.rng
        return T.tcp_session(T.CAMERA.ip, T.CAMERA_CLOUD, 443, r, up=[r.randint(120, 260)], down=[180], app="tls")

    def _ntp(self) -> list:
        r = self.rng
        dev = r.choice(T.DEVICES)
        sp = T.ephemeral(r) if r.random() < 0.7 else 123
        return [T.pkt(dev.ip, T.NTP, sp, 123, "UDP", 90, app="ntp"), T.pkt(T.NTP, dev.ip, 123, sp, "UDP", 90, app="ntp")]

    def _mdns(self) -> list:
        r = self.rng
        dev = r.choice([T.PHONE, T.LAPTOP, T.TV, T.PRINTER])
        return [T.pkt(dev.ip, "224.0.0.251", 5353, 5353, "UDP", r.randint(80, 420), app="mdns",
                      dns=f"_services._dns-sd._udp.local", dst_mac="01:00:5e:00:00:fb")]

    def _ssdp(self) -> list:
        r = self.rng
        dev = r.choice([T.TV, T.ROUTER, T.LAPTOP])
        return [T.pkt(dev.ip, "239.255.255.250", T.ephemeral(r) if dev is T.LAPTOP else 1900, 1900, "UDP",
                      r.randint(200, 400), app="ssdp", dst_mac="01:00:5e:7f:ff:fa")]

    def _arp_refresh(self) -> list:
        r = self.rng
        dev = r.choice(T.DEVICES)
        if r.random() < 0.5:
            return [T.arp("who-has", T.ROUTER.ip, T.ROUTER.mac, dev.ip),
                    T.arp("is-at", dev.ip, dev.mac, T.ROUTER.ip, T.ROUTER.mac)]
        return [T.arp("who-has", dev.ip, dev.mac, T.ROUTER.ip),
                T.arp("is-at", T.ROUTER.ip, T.ROUTER.mac, dev.ip, dev.mac)]

    # ------------------------------------------------------------------ router events
    def _ev_dhcp_renew(self) -> list:
        return [T.lease_event(self.rng.choice(T.DEVICES), renew=True)]

    def _ev_wifi(self) -> list:
        r = self.rng
        dev = r.choice([d for d in T.DEVICES if d.wireless])
        band = r.choice(["2.4 GHz", "5 GHz"])
        rssi = r.randint(-72, -38)
        return [T.router_event("wifi", "assoc", f"Wi-Fi: {dev.name} ({dev.mac}) associated on {band}, RSSI {rssi} dBm",
                               dst_ip=dev.ip, data={"mac": dev.mac, "band": band, "rssi": rssi, "ssid": "HomeNet"})]

    def _ev_nat(self) -> list:
        r = self.rng
        dev = r.choice([T.LAPTOP, T.PHONE, T.TV])
        dst = r.choice(T.CDN + T.APP_CLOUD + T.STREAMING)
        sp = T.ephemeral(r)
        return [T.router_event("nat", "session", f"NAT: {dev.ip}:{sp} → {dst}:443 mapped to WAN port {r.randint(20000, 60000)}",
                               src_ip=dev.ip, dst_ip=dst, src_port=sp, dst_port=443, protocol="TCP")]

    def _ev_firewall_noise(self) -> list:
        r = self.rng
        src = f"{r.choice(['198.51.100', '203.0.113'])}.{r.randint(120, 199)}"
        port, svc = r.choice([(23, "telnet"), (445, "smb"), (3389, "rdp"), (22, "ssh"), (8080, "http-alt"),
                              (5555, "adb"), (37215, "huawei-hg532"), (2323, "telnet-alt")])
        return [T.router_event("firewall", "deny",
                               f"Firewall: dropped inbound TCP {src} → WAN:{port} ({svc}) — no port forward",
                               src_ip=src, dst_port=port, protocol="TCP", src_port=T.ephemeral(r),
                               data={"zone": "wan", "rule": "default-drop", "service": svc})]

    def _ev_dns_forward(self) -> list:
        r = self.rng
        dev = r.choice(T.DEVICES)
        name = r.choice(T.DOMAINS[dev.ip])
        return [T.router_event("dns", "forward", f"dnsmasq: query[A] {name} from {dev.ip} → forwarded to {T.ISP_DNS}",
                               src_ip=dev.ip, dst_ip=T.ROUTER.ip, dst_port=53, protocol="UDP",
                               data={"query": name, "upstream": T.ISP_DNS})]
