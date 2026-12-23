"""
Inventory — the IP table (contract §4) plus the LAN-integrity detectors:

* NEW_DEVICE        a LAN device first seen after the learning period with no
                    DHCP lease and not in config `known_devices`.
* ROGUE_DEVICE      traffic from a leased IP with a different MAC than the
                    lease, or a known device's MAC appearing on another IP
                    while the original is still active (MAC cloning).
* ARP_SPOOFING      ARP reply that rebinds an IP to a new MAC (gateway → CRITICAL),
                    or one MAC claiming many IPs.
* UNEXPECTED_SUBNET RFC1918 source outside `network.home_networks` seen on the LAN.
                    Keyed per source MAC when known, otherwise per /24, and capped at
                    `inventory.unexpected_subnet_max_per_minute` signals (default 6) so a
                    spoofed-source flood cannot become thousands of alerts.

Zones in asset records: "lan", "foreign_private" (RFC1918 outside the home networks)
and "wan". WAN and foreign-private assets are capped (`inventory.max_wan_assets`,
`inventory.max_foreign_assets`) and evicted least-recently-seen first; evicted IPs are
reported by `take_evicted()` so the engine can delete them from the DB. Only LAN assets
and non-LAN assets with alerts, flags, a manual status or a block are persisted.

Packets with `source == "pcap"` (imported captures) update traffic counters but never
learn devices, raise NEW_DEVICE or (re)bind ARP entries.

Assets, leases and registrations that come from the simulator carry
`source = "simulation"` so a live-mode engine can skip them when loading.

Per-asset risk (0–100) decays exponentially (half life
`inventory.risk_half_life_seconds`, default 30 min).
"""

from __future__ import annotations

import logging
import math
import threading
import time
from collections import Counter, deque
from typing import Any, Callable, Optional

from engine.device_tracker import normalize_mac
from engine.netutil import NetClassifier, cfg_get
from engine.signals import Signal

logger = logging.getLogger(__name__)

# Small OUI table: simulator vendors + a few common ones.
OUI_VENDORS = {
    "00:1b:21": "Intel", "00:1b:63": "Apple", "3c:07:54": "Apple", "f0:18:98": "Apple",
    "00:16:32": "Samsung", "8c:77:12": "Samsung", "00:11:32": "Synology",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "44:19:b6": "Hikvision", "c0:56:e3": "Hikvision", "18:b4:30": "Google Nest",
    "3c:d9:2b": "HP", "50:c7:bf": "TP-Link", "f4:f2:6d": "TP-Link", "00:14:6c": "Netgear",
    "24:0a:c4": "Espressif", "00:14:22": "Dell", "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "00:0c:29": "VMware", "b4:fb:e4": "Ubiquiti", "fc:ec:da": "Ubiquiti", "00:17:88": "Philips Hue",
    "68:37:e9": "Amazon", "44:65:0d": "Amazon",
}

_TYPE_BY_VENDOR = {
    "Raspberry Pi": "computer", "Espressif": "iot", "Hikvision": "camera", "Google Nest": "thermostat",
    "Synology": "nas", "HP": "printer", "Philips Hue": "iot", "TP-Link": "router", "Netgear": "router",
    "Ubiquiti": "router", "Amazon": "iot",
}
_TYPE_BY_PORT = {9100: "printer", 631: "printer", 554: "camera", 8554: "camera", 5000: "nas", 5001: "nas"}

VALID_STATUSES = ("trusted", "known", "new", "unknown", "suspicious", "malicious", "blocked")
VALID_FLAGS_SETTABLE = ("bridge",)   # inventory flags a user / API may set with set_flag()
LOCAL_ZONES = ("lan", "foreign_private")

EXPORT_FIELDS = ("ip", "mac", "hostname", "vendor", "device_type", "zone", "role", "status", "expected",
                 "first_seen", "last_seen", "packets_in", "packets_out", "bytes_in", "bytes_out", "alerts",
                 "risk", "top_ports", "geo", "notes", "flags")


def vendor_for(mac: Optional[str]) -> str:
    if not mac:
        return ""
    v = OUI_VENDORS.get(mac[:8])
    if v:
        return v
    try:
        if int(mac[1], 16) & 0x2:
            return "Private (randomized) MAC"
    except (ValueError, IndexError):
        pass
    return ""


class Inventory:
    def __init__(self, config: dict, net: NetClassifier, geo_lookup: Optional[Callable[[str], dict]] = None,
                 event_sink: Optional[Callable[[dict], Any]] = None):
        self._cfg = config
        self.net = net
        self._geo = geo_lookup or (lambda ip: {})
        self._event_sink = event_sink
        self._lock = threading.RLock()
        self._learning_period = float(cfg_get(config, "inventory.learning_period_seconds", 300))
        self._half_life = max(60.0, float(cfg_get(config, "inventory.risk_half_life_seconds", 1800)))
        self._max_wan = int(cfg_get(config, "inventory.max_wan_assets", 1000))
        self._max_foreign = int(cfg_get(config, "inventory.max_foreign_assets", 256))
        self._active_window = float(cfg_get(config, "inventory.active_window_seconds", 300))
        self._subnet_cap = int(cfg_get(config, "inventory.unexpected_subnet_max_per_minute", 6))
        trusted = cfg_get(config, "network.trusted_subnets", []) or []
        self._trusted_net = NetClassifier(trusted) if trusted else None
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self) -> None:
        with self._lock:
            self.assets: dict[str, dict] = {}
            self.leases: dict[str, dict] = {}            # ip -> lease
            self.mac_to_ip: dict[str, str] = {}          # expected (lease/known) mac -> ip
            self.arp_bindings: dict[str, tuple[str, float]] = {}  # ip -> (mac, ts)
            self.mac_claims: dict[str, dict[str, float]] = {}     # mac -> {ip: ts}
            self.known: dict[str, dict] = {}             # ip or mac -> known device cfg
            self.blocked: set[str] = set()
            self._dirty: set[str] = set()
            self._evicted: set[str] = set()
            self._zone_count: Counter = Counter()
            self._local: set[str] = set()                 # lan + foreign_private asset IPs
            self._gw_spoofers: set[str] = set()           # MACs that tried to rebind the gateway
            self._subnet_sent: dict[str, float] = {}      # UNEXPECTED_SUBNET key -> last signal ts
            self._subnet_times: deque = deque()           # signal times (rate cap, packet time)
            self._learning_until = time.time() + self._learning_period
            self._learning_announced = self._learning_period <= 0
            self._load_known_devices()

    def _load_known_devices(self) -> None:
        kd = cfg_get(self._cfg, "known_devices", []) or []
        items: list[dict] = []
        if isinstance(kd, dict):
            for k, v in kd.items():
                d = dict(v) if isinstance(v, dict) else {"name": str(v)}
                d.setdefault("mac" if ":" in str(k) and str(k).count(":") == 5 else "ip", k)
                items.append(d)
        elif isinstance(kd, list):
            items = [d for d in kd if isinstance(d, dict)]
        for d in items:
            self.register(ip=d.get("ip"), mac=d.get("mac"),
                          hostname=d.get("name") or d.get("hostname") or "",
                          device_type=d.get("type") or d.get("device_type") or "",
                          trusted=bool(d.get("trusted", False)), role=d.get("role"),
                          source="config", bridge=bool(d.get("bridge", False)))

    @property
    def learning(self) -> bool:
        return time.time() < self._learning_until

    def learning_remaining(self) -> float:
        return max(0.0, self._learning_until - time.time())

    def end_learning(self, announce: bool = True) -> None:
        with self._lock:
            self._learning_until = time.time() - 0.001
            if not announce:
                self._learning_announced = True

    def restart_learning(self, seconds: Optional[float] = None) -> float:
        """Start a new learning period (default: the configured length). Returns its length."""
        period = self._learning_period if seconds is None else max(0.0, float(seconds))
        with self._lock:
            self._learning_until = time.time() + period
            self._learning_announced = period <= 0
        return period

    @property
    def learning_period(self) -> float:
        return self._learning_period

    def poll_learning_end(self) -> Optional[int]:
        """Returns number of learned devices once, when the learning period has just ended."""
        if self._learning_announced or self.learning:
            return None
        self._learning_announced = True
        with self._lock:
            return sum(1 for ip in self._local if self.assets[ip]["zone"] == "lan" and self.assets[ip].get("expected"))

    # ------------------------------------------------------------------ assets
    def _new_asset(self, ip: str, ts: float, source: str = "") -> dict:
        zone = self.net.zone(ip)
        role = "gateway" if ip == self.net.gateway else ("device" if zone in LOCAL_ZONES else "external")
        a = {
            "ip": ip, "mac": "", "hostname": "", "vendor": "",
            "device_type": "router" if role == "gateway" else ("external" if role == "external" else ""),
            "zone": zone, "role": role,
            "status": "unknown", "expected": role == "gateway",
            "first_seen": ts, "last_seen": ts,
            "packets_in": 0, "packets_out": 0, "bytes_in": 0, "bytes_out": 0,
            "alerts": 0, "risk": 0.0, "top_ports": [], "geo": {}, "notes": "", "flags": [],
            "_ports": Counter(), "_risk_ts": ts, "_manual": None, "_active": False,
            "_trusted": False, "_seen_src": False, "_source": source,
        }
        old = self.assets.get(ip)
        if old is not None:
            self._uncount(old)
        self.assets[ip] = a
        self._zone_count[zone] += 1
        if zone in LOCAL_ZONES:
            self._local.add(ip)
        return a

    def _uncount(self, a: dict) -> None:
        z = a["zone"]
        self._zone_count[z] -= 1
        if self._zone_count[z] <= 0:
            del self._zone_count[z]
        self._local.discard(a["ip"])

    def _drop(self, ip: str) -> None:
        a = self.assets.pop(ip, None)
        if a is not None:
            self._uncount(a)
            self._dirty.discard(ip)
            self._evicted.add(ip)

    def _room_for(self, zone: str) -> bool:
        """Hard ceiling between eviction passes: 2× the configured cap for WAN / foreign assets."""
        if zone == "wan":
            return self._zone_count.get("wan", 0) < 2 * self._max_wan
        if zone == "foreign_private":
            return self._zone_count.get("foreign_private", 0) < 2 * self._max_foreign
        return True

    @staticmethod
    def _persistable(a: dict) -> bool:
        if a["zone"] == "lan":
            return True
        return bool(a["alerts"] or a["flags"] or a["_manual"] or a["expected"])

    def _get(self, ip: str, ts: float) -> dict:
        a = self.assets.get(ip)
        if a is None:
            a = self._new_asset(ip, ts)
        return a

    def register(self, ip: Optional[str] = None, mac: Optional[str] = None, hostname: str = "",
                 device_type: str = "", trusted: bool = False, role: Optional[str] = None,
                 source: str = "api", bridge: bool = False) -> Optional[dict]:
        mac = normalize_mac(mac)
        with self._lock:
            rec = {"ip": ip, "mac": mac, "hostname": hostname, "device_type": device_type,
                   "trusted": trusted, "role": role, "source": source, "bridge": bridge}
            if mac:
                self.known[mac] = rec
            if not ip:
                return None
            self.known[ip] = rec
            a = self.assets.get(ip)
            if a is None:
                a = self._new_asset(ip, time.time(), source="simulation" if source == "simulation" else "")
            a["expected"] = True
            if bridge:
                self._flag(a, "bridge")
            a["_trusted"] = a["_trusted"] or trusted
            if mac:
                a["mac"] = mac
                a["vendor"] = vendor_for(mac) or a["vendor"]
                self.mac_to_ip[mac] = ip
                self.arp_bindings[ip] = (mac, time.time())
            if hostname:
                a["hostname"] = hostname
            if device_type:
                a["device_type"] = device_type
            if role in ("gateway", "device", "external"):
                a["role"] = role
            self._dirty.add(ip)
            return a

    def handle_lease(self, ip: str, mac: Optional[str], hostname: str = "", ts: Optional[float] = None,
                     lease_seconds: float = 86400, source: str = "") -> tuple[dict, bool]:
        """Record a DHCP lease. Returns (lease, is_new_mac). source="simulation" tags
        leases that come from the simulator."""
        ts = ts or time.time()
        mac = normalize_mac(mac)
        with self._lock:
            new_mac = bool(mac) and mac not in self.mac_to_ip and mac not in self.known
            prev = self.leases.get(ip)
            lease = {"ip": ip, "mac": mac or (prev or {}).get("mac") or "",
                     "hostname": hostname or (prev or {}).get("hostname") or "",
                     "lease_start": ts if not prev or prev.get("mac") != mac else prev["lease_start"],
                     "lease_expires": ts + float(lease_seconds or 86400)}
            if source:
                lease["source"] = source
            self.leases[ip] = lease
            a = self.assets.get(ip)
            if a is None:
                a = self._new_asset(ip, ts, source=source)
            a["expected"] = True
            if lease["hostname"]:
                a["hostname"] = lease["hostname"]
            if mac:
                old_ip = self.mac_to_ip.get(mac)
                if old_ip and old_ip != ip and self.leases.get(old_ip, {}).get("mac") == mac:
                    self.leases.pop(old_ip, None)
                self.mac_to_ip[mac] = ip
                self.arp_bindings[ip] = (mac, ts)
                a["mac"] = mac
                a["vendor"] = vendor_for(mac) or a["vendor"]
                if "mac_changed" in a["flags"] and not a["_manual"]:
                    a["flags"].remove("mac_changed")
            if not a["device_type"]:
                a["device_type"] = _TYPE_BY_VENDOR.get(a["vendor"], "")
            if "unexpected" in a["flags"]:
                a["flags"].remove("unexpected")
            self._dirty.add(ip)
            return dict(lease), new_mac

    def release_lease(self, ip: str) -> None:
        with self._lock:
            self.leases.pop(ip, None)

    # ------------------------------------------------------------------ packets
    def observe_packet(self, pkt: dict, ts: float) -> list[Signal]:
        src = pkt.get("src_ip") or ""
        dst = pkt.get("dst_ip") or ""
        size = int(pkt.get("pkt_size") or 0)
        port = int(pkt.get("dst_port") or 0)
        sigs: list[Signal] = []
        net = self.net
        pcap = pkt.get("source") == "pcap"
        sim_src = "simulation" if pkt.get("sim") else ""
        with self._lock:
            if src and not net.is_special(src):
                a = self.assets.get(src)
                if a is None:
                    zone = net.zone(src)
                    a = self._new_asset(src, ts, sim_src) if self._room_for(zone) else None
                    if a is None and zone == "foreign_private":
                        sigs.extend(self._unexpected_subnet(src, pkt, ts, None))
                if a is not None:
                    a["last_seen"] = ts
                    a["packets_out"] += 1
                    a["bytes_out"] += size
                    if port and port < 49152:
                        pc = a["_ports"]
                        if port in pc or len(pc) < 64:
                            pc[port] += 1
                    zone = a["zone"]
                    if not a["_seen_src"]:
                        a["_seen_src"] = True
                        self._dirty.add(src)
                        if zone in LOCAL_ZONES and a["role"] != "gateway" and not pcap:
                            sigs.extend(self._first_seen(a, pkt, ts))
                    if zone in LOCAL_ZONES:
                        if pkt.get("protocol") == "ARP":
                            sigs.extend(self._arp(pkt, ts, learn=not pcap))
                        elif not pcap:
                            mac = pkt.get("src_mac")
                            if mac and mac != a["mac"]:
                                mac = normalize_mac(mac)
                                if mac and mac != a["mac"]:
                                    sigs.extend(self._mac_observed(a, mac, ts))
                        if zone == "foreign_private" and a["role"] != "gateway":
                            sigs.extend(self._unexpected_subnet(src, pkt, ts, a))
            if dst and not net.is_special(dst):
                b = self.assets.get(dst)
                if b is None and self._room_for(net.zone(dst)):
                    b = self._new_asset(dst, ts, sim_src)
                if b is not None:
                    b["last_seen"] = ts
                    b["packets_in"] += 1
                    b["bytes_in"] += size
                    if port and port < 49152:
                        pc = b["_ports"]
                        if port in pc or len(pc) < 64:
                            pc[port] += 1
        return sigs

    def _unexpected_subnet(self, src: str, pkt: dict, ts: float, a: Optional[dict]) -> list[Signal]:
        """UNEXPECTED_SUBNET, keyed per source MAC (when known) or per /24, rate-capped."""
        if self._trusted(src):
            return []
        if a is not None and "unexpected_subnet" not in a["flags"]:
            a["flags"].append("unexpected_subnet")
            self._dirty.add(src)
        mac = normalize_mac(pkt.get("src_mac"))
        gw_mac = self.arp_bindings.get(self.net.gateway, (None,))[0]
        if mac and mac != gw_mac:
            key = f"subnet:mac:{mac}"
        else:
            key = "subnet:" + (src.rsplit(".", 1)[0] + ".0/24" if "." in src else src)
        last = self._subnet_sent.get(key)
        if last is not None and abs(ts - last) < 60:
            return []
        q = self._subnet_times
        while q and q[0] < ts - 60:
            q.popleft()
        if len(q) >= self._subnet_cap:
            return []
        q.append(ts)
        self._subnet_sent[key] = ts
        if len(self._subnet_sent) > 4096:
            for k in [k for k, t in self._subnet_sent.items() if ts - t > 120]:
                del self._subnet_sent[k]
        nets = ", ".join(str(n) for n in self.net.home_networks)
        who = f" (MAC {mac})" if mac else ""
        return [Signal("UNEXPECTED_SUBNET", 78, key=key,
                       detail=f"{src}{who} is outside your home network(s) {nets}",
                       data={"group": key.split(":", 1)[1]})]

    def _trusted(self, ip: str) -> bool:
        return bool(self._trusted_net and self._trusted_net.is_lan(ip))

    def _first_seen(self, a: dict, pkt: dict, ts: float) -> list[Signal]:
        ip = a["ip"]
        mac = normalize_mac(pkt.get("src_mac"))
        if mac and not a["mac"]:
            a["mac"] = mac
            a["vendor"] = vendor_for(mac)
            if not a["device_type"]:
                a["device_type"] = _TYPE_BY_VENDOR.get(a["vendor"], "")
        if a["expected"] or ip in self.leases or ip in self.known or (mac and mac in self.known):
            a["expected"] = True
            return []
        if self.learning:
            a["expected"] = True
            if "learned" not in a["flags"]:
                a["flags"].append("learned")
            return []
        if self.net.is_foreign_private(ip):
            return []  # reported as UNEXPECTED_SUBNET instead
        if "unexpected" not in a["flags"]:
            a["flags"].append("unexpected")
        vendor = f", vendor {a['vendor']}" if a["vendor"] else ""
        macs = f"MAC {a['mac']}" if a["mac"] else "no MAC seen"
        return [Signal("NEW_DEVICE", 72, key=f"newdev:{ip}", detail=f"{macs}{vendor}", oneshot=True)]

    def _mac_observed(self, a: dict, mac: str, ts: float) -> list[Signal]:
        ip = a["ip"]
        sigs: list[Signal] = []
        old = a["mac"]
        if not old:
            a["mac"] = mac
            a["vendor"] = vendor_for(mac)
            if not a["device_type"]:
                a["device_type"] = _TYPE_BY_VENDOR.get(a["vendor"], "")
        lease = self.leases.get(ip)
        owner_ip = self.mac_to_ip.get(mac)
        if lease and lease.get("mac") and lease["mac"] != mac and a["role"] != "gateway":
            self._flag(a, "rogue")
            sigs.append(Signal("ROGUE_DEVICE", 86, key=f"rogue:{ip}:{mac}",
                               detail=f"traffic from {ip} uses MAC {mac}, but the router leased this "
                                      f"address to {lease['mac']}"))
        elif owner_ip and owner_ip != ip:
            owner = self.assets.get(owner_ip)
            active = owner is not None and (ts - owner["last_seen"]) <= self._active_window
            if active:
                self._flag(a, "rogue")
                name = (owner or {}).get("hostname") or owner_ip
                sigs.append(Signal("ROGUE_DEVICE", 88, key=f"rogue:{ip}:{mac}",
                                   detail=f"it is using MAC {mac}, which belongs to {name} ({owner_ip}) — "
                                          f"a cloned MAC address"))
        if old and old != mac:
            self._flag(a, "mac_changed")
            a["mac"] = mac
            a["vendor"] = vendor_for(mac)
        self._dirty.add(ip)
        return sigs

    def _is_bridge(self, mac: str, ips) -> bool:
        """A device the user marked as a bridge / Wi-Fi extender (MAC-NAT answers ARP for others)."""
        k = self.known.get(mac)
        if k and k.get("bridge"):
            return True
        for ip in ips:
            a = self.assets.get(ip)
            if a is not None and "bridge" in a["flags"] and a["mac"] == mac:
                return True
        owner = self.mac_to_ip.get(mac)
        a = self.assets.get(owner) if owner else None
        return bool(a is not None and "bridge" in a["flags"])

    def _arp(self, pkt: dict, ts: float, learn: bool = True) -> list[Signal]:
        psrc = pkt.get("src_ip")
        hw = normalize_mac(pkt.get("src_mac"))
        if not psrc or not hw or not self.net.is_lan(psrc):
            return []
        sigs: list[Signal] = []
        victim = pkt.get("dst_ip")
        binding = self.arp_bindings.get(psrc)
        impostor_ip = self.mac_to_ip.get(hw) or next(
            (ip for ip, b in self.arp_bindings.items() if b[0] == hw and ip != psrc), None)
        is_gw = psrc == self.net.gateway
        if binding and binding[0] != hw:
            lease = self.leases.get(psrc)
            if lease and lease.get("mac") == hw:
                if learn:
                    self.arp_bindings[psrc] = (hw, ts)
            else:
                who = f"{impostor_ip} ({hw})" if impostor_ip else hw
                what = "your router (the gateway)" if is_gw else psrc
                if is_gw:
                    self._gw_spoofers.add(hw)
                sigs.append(Signal(
                    "ARP_SPOOFING", 97 if is_gw else 90, key=f"arp:{hw}",
                    detail=f"{who} claimed to be {what}, whose real MAC is {binding[0]}",
                    src=impostor_ip or psrc, dst=victim if victim and victim != psrc else None,
                    data={"spoofed_ip": psrc, "real_mac": binding[0], "impostor_mac": hw}))
                a = self.assets.get(psrc)
                if a:
                    self._flag(a, "arp_spoofed")
                if impostor_ip and impostor_ip in self.assets:
                    self._flag(self.assets[impostor_ip], "arp_spoofer")
        elif not binding:
            if learn:
                self.arp_bindings[psrc] = (hw, ts)
                a = self.assets.get(psrc)
                if a is not None and not a["mac"]:
                    a["mac"] = hw
                    a["vendor"] = vendor_for(hw)
                    if not a["device_type"]:
                        a["device_type"] = _TYPE_BY_VENDOR.get(a["vendor"], "")
                    self._dirty.add(psrc)
        elif learn:
            self.arp_bindings[psrc] = (hw, ts)
        if not learn:
            return sigs
        claims = self.mac_claims.setdefault(hw, {})
        claims[psrc] = ts
        for ip in [ip for ip, t in claims.items() if ts - t > 120]:
            claims.pop(ip, None)
        if len(claims) >= 3 and not sigs and not self._is_bridge(hw, claims):
            # One MAC answering for several IPs is normal for Wi-Fi extenders / MAC-NAT
            # bridges, so on its own it only contributes (55). Paired with an attempt to
            # rebind the gateway it is a real man-in-the-middle (88).
            gw_pair = hw in self._gw_spoofers
            sigs.append(Signal("ARP_SPOOFING", 88 if gw_pair else 55, key=f"arp:{hw}",
                               detail=f"MAC {hw} answered ARP for {len(claims)} different addresses "
                                      f"({', '.join(sorted(claims)[:5])})"
                                      + ("" if gw_pair else " — normal for a Wi-Fi extender or bridge"),
                               src=impostor_ip or psrc, data={"claims": len(claims), "gateway_rebind": gw_pair}))
        return sigs

    def set_flag(self, ip: str, flag: str, value: bool = True) -> dict:
        """Set or clear a user-settable inventory flag (currently only "bridge")."""
        if flag not in VALID_FLAGS_SETTABLE:
            raise ValueError(f"invalid flag '{flag}' (settable: {', '.join(VALID_FLAGS_SETTABLE)})")
        with self._lock:
            a = self._get(ip, time.time())
            if value:
                self._flag(a, flag)
            elif flag in a["flags"]:
                a["flags"].remove(flag)
                self._dirty.add(ip)
            return self.export(a)

    def _flag(self, a: dict, flag: str) -> None:
        if flag not in a["flags"]:
            a["flags"].append(flag)
            self._dirty.add(a["ip"])

    def observe_arp_table(self, entries: list[tuple[str, str]]) -> None:
        """Live mode: OS neighbour table → MAC/vendor for LAN assets (no alerts)."""
        now = time.time()
        with self._lock:
            for ip, mac in entries:
                if not self.net.is_lan(ip):
                    continue
                a = self.assets.get(ip)
                if a is None:
                    continue
                if not a["mac"]:
                    a["mac"] = mac
                    a["vendor"] = vendor_for(mac)
                    if not a["device_type"]:
                        a["device_type"] = _TYPE_BY_VENDOR.get(a["vendor"], "")
                    self._dirty.add(ip)
                self.arp_bindings.setdefault(ip, (mac, now))

    # ------------------------------------------------------------------ alerts / risk
    def _decayed(self, a: dict, now: float) -> float:
        dt = max(0.0, now - a["_risk_ts"])
        return a["risk"] * math.pow(0.5, dt / self._half_life)

    def add_risk(self, ip: Optional[str], amount: float, now: Optional[float] = None,
                 flag: Optional[str] = None, count_alert: bool = True) -> None:
        if not ip or self.net.is_special(ip):
            return
        now = now or time.time()
        with self._lock:
            a = self._get(ip, now)
            a["risk"] = min(100.0, self._decayed(a, now) + amount)
            a["_risk_ts"] = now
            if count_alert:
                a["alerts"] += 1
            if flag:
                self._flag(a, flag)
            self._dirty.add(ip)

    def set_status(self, ip: str, status: str, note: str = "") -> dict:
        if status not in VALID_STATUSES:
            raise ValueError(f"invalid status '{status}' (valid: {', '.join(VALID_STATUSES)})")
        now = time.time()
        with self._lock:
            a = self._get(ip, now)
            a["_manual"] = status
            if status in ("trusted", "known"):
                a["expected"] = True
                for f in ("unexpected",):
                    if f in a["flags"]:
                        a["flags"].remove(f)
                if status == "trusted":
                    a["_trusted"] = True
            if note:
                stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(now))
                a["notes"] = (a["notes"] + "\n" if a["notes"] else "") + f"[{stamp}] {note}"
            self._dirty.add(ip)
            return self.export(a, now)

    def clear_manual(self, ip: str) -> None:
        with self._lock:
            a = self.assets.get(ip)
            if a:
                a["_manual"] = None
                self._dirty.add(ip)

    def set_blocked(self, ip: str, blocked: bool) -> None:
        with self._lock:
            if blocked:
                self.blocked.add(ip)
                a = self._get(ip, time.time())
                self._flag(a, "blocked")
            else:
                self.blocked.discard(ip)
                a = self.assets.get(ip)
                if a and "blocked" in a["flags"]:
                    a["flags"].remove("blocked")
                    if a["_manual"] == "blocked":
                        a["_manual"] = None
            self._dirty.add(ip)

    # ------------------------------------------------------------------ export
    def _status(self, a: dict, risk: float) -> str:
        if a["ip"] in self.blocked:
            return "blocked"
        if a["_manual"]:
            return a["_manual"]
        flags = a["flags"]
        if "blocklisted" in flags or (a["zone"] == "wan" and risk >= 80):
            return "malicious"
        if risk >= 40 or any(f in flags for f in ("rogue", "arp_spoofer", "unexpected_subnet", "compromised")):
            return "suspicious"
        if a["zone"] in LOCAL_ZONES:
            if a["_trusted"]:
                return "trusted"
            if a["expected"] or a["role"] == "gateway":
                return "known"
            return "new"
        return "unknown"

    def export(self, a: dict, now: Optional[float] = None) -> dict:
        now = now or time.time()
        risk = self._decayed(a, now)
        out = {k: a[k] for k in EXPORT_FIELDS}
        out["risk"] = round(risk, 1)
        out["status"] = self._status(a, risk)
        out["expected"] = bool(a["expected"])
        out["flags"] = list(a["flags"])
        out["top_ports"] = [p for p, _ in a["_ports"].most_common(5)]
        if not out["device_type"] and a["zone"] in LOCAL_ZONES:
            for p in out["top_ports"]:
                if p in _TYPE_BY_PORT:
                    out["device_type"] = _TYPE_BY_PORT[p]
                    break
            else:
                out["device_type"] = "unknown"
        if a["zone"] == "wan" and not a["geo"]:
            try:
                out["geo"] = self._geo(a["ip"]) or {}
            except Exception:  # noqa: BLE001
                out["geo"] = {}
        lease = self.leases.get(a["ip"])
        out["lease_expires"] = lease["lease_expires"] if lease else None
        out["blocked"] = a["ip"] in self.blocked
        return out

    def get(self, ip: str) -> Optional[dict]:
        with self._lock:
            a = self.assets.get(ip)
            return self.export(a) if a else None

    def label(self, ip: Optional[str]) -> str:
        """'front-door-cam (192.168.1.30)' for named LAN devices, otherwise the IP."""
        if not ip:
            return "unknown host"
        a = self.assets.get(ip)
        if a and a.get("hostname"):
            return f"{a['hostname']} ({ip})"
        if ip == self.net.gateway:
            return f"your router ({ip})"
        return ip

    @staticmethod
    def _sort_key(r: dict):
        z = r["zone"]
        if z in LOCAL_ZONES:
            try:
                ipkey = tuple(int(x) for x in r["ip"].split("."))
            except ValueError:
                ipkey = (999,)
            return (0 if z == "lan" else 1, 0, ipkey)
        return (2, -r["risk"], (-(r["packets_in"] + r["packets_out"]),))

    def table(self, limit: Optional[int] = None) -> list[dict]:
        """All assets: LAN first (by IP), then foreign-private, then WAN by risk and traffic.

        limit=N returns every LAN / foreign-private asset plus only the top N WAN assets
        (ranked by decayed risk, then bytes) — cheap enough for a live push."""
        now = time.time()
        with self._lock:
            if limit is None:
                rows = [self.export(a, now) for a in self.assets.values()]
            else:
                n = max(0, int(limit))
                rows = [self.export(self.assets[ip], now) for ip in self._local]
                if n:
                    wan = [a for a in self.assets.values() if a["zone"] == "wan"]
                    if len(wan) > n:
                        import heapq
                        wan = heapq.nlargest(n, wan, key=lambda a: (self._decayed(a, now) if a["risk"] else 0.0,
                                                                    a["bytes_in"] + a["bytes_out"]))
                    rows.extend(self.export(a, now) for a in wan)
        rows.sort(key=self._sort_key)
        return rows

    def counts(self) -> dict:
        """O(local assets) summary for live stats: totals per zone and unexpected LAN devices."""
        with self._lock:
            zc = self._zone_count
            return {"total": len(self.assets), "lan": zc.get("lan", 0), "wan": zc.get("wan", 0),
                    "foreign_private": zc.get("foreign_private", 0), "unexpected": self._unexpected_count()}

    def _is_unexpected(self, a: dict, now: float) -> bool:
        if a["role"] == "gateway":
            return False
        st = self._status(a, self._decayed(a, now) if a["risk"] else 0.0)
        return bool((not a["expected"] and a["_seen_src"] and st not in ("trusted", "known"))
                    or st in ("suspicious", "malicious"))

    def _unexpected_count(self) -> int:
        now = time.time()
        return sum(1 for ip in self._local if self._is_unexpected(self.assets[ip], now))

    def lease_list(self) -> list[dict]:
        with self._lock:
            return sorted((dict(l) for l in self.leases.values()), key=lambda l: l["ip"])

    def unexpected_assets(self) -> list[dict]:
        now = time.time()
        with self._lock:
            return [self.export(self.assets[ip], now) for ip in self._local
                    if self._is_unexpected(self.assets[ip], now)]

    def max_risk(self) -> tuple[float, Optional[str]]:
        now = time.time()
        best, ip = 0.0, None
        with self._lock:
            for a in self.assets.values():
                if a["risk"] <= 0:
                    continue
                r = self._decayed(a, now)
                if r > best:
                    best, ip = r, a["ip"]
        return best, ip

    # ------------------------------------------------------------------ persistence
    def dirty_snapshot(self) -> dict[str, dict]:
        """Changed assets worth persisting: every LAN asset, and WAN / foreign-private assets
        with alerts, flags, a manual status or a block. Boring internet hosts stay in memory."""
        with self._lock:
            out = {}
            for ip in self._dirty:
                a = self.assets.get(ip)
                if a and (self._persistable(a) or ip in self.blocked):
                    d = {k: v for k, v in a.items() if not k.startswith("_")}
                    d["_ports"] = dict(a["_ports"])
                    d["_risk_ts"] = a["_risk_ts"]
                    d["_manual"] = a["_manual"]
                    d["_trusted"] = a["_trusted"]
                    d["_seen_src"] = a["_seen_src"]
                    d["source"] = a["_source"]
                    out[ip] = d
            self._dirty.clear()
            return out

    def take_evicted(self) -> list[str]:
        """IPs dropped from memory since the last call (to delete from the DB)."""
        with self._lock:
            out = list(self._evicted)
            self._evicted.clear()
            return out

    def mark_all_dirty(self) -> None:
        with self._lock:
            self._dirty.update(self.assets.keys())

    def load(self, rows: list[dict], leases: Optional[list] = None, blocked: Optional[list] = None,
             skip_simulation: bool = False) -> dict:
        """Restore persisted assets / leases / blocks. skip_simulation=True ignores every row
        tagged source="simulation" (live mode). Returns {"assets", "leases", "skipped"}."""
        n_assets = n_leases = skipped = 0
        with self._lock:
            for d in rows:
                ip = d.get("ip")
                if not ip:
                    continue
                if skip_simulation and d.get("source") == "simulation":
                    skipped += 1
                    continue
                zone = self.net.zone(ip)
                if self.net.is_special(ip):
                    continue
                if zone != "lan" and not self._persistable_row(d):
                    continue
                a = self._new_asset(ip, float(d.get("first_seen") or time.time()), d.get("source") or "")
                for k in EXPORT_FIELDS:
                    if k in d and k not in ("status", "top_ports", "zone"):
                        a[k] = d[k]
                a["_ports"] = Counter({int(k): v for k, v in (d.get("_ports") or {}).items()})
                a["_risk_ts"] = float(d.get("_risk_ts") or a["last_seen"])
                a["_manual"] = d.get("_manual")
                a["_trusted"] = bool(d.get("_trusted"))
                a["_seen_src"] = bool(d.get("_seen_src", True))
                if a["mac"] and a["expected"]:
                    self.mac_to_ip.setdefault(a["mac"], ip)
                    self.arp_bindings.setdefault(ip, (a["mac"], a["last_seen"]))
                n_assets += 1
            for l in leases or []:
                if not l.get("ip"):
                    continue
                if skip_simulation and l.get("source") == "simulation":
                    skipped += 1
                    continue
                self.leases[l["ip"]] = l
                if l.get("mac"):
                    self.mac_to_ip[l["mac"]] = l["ip"]
                n_leases += 1
            for ip in blocked or []:
                self.blocked.add(ip)
            self._load_known_devices()
        return {"assets": n_assets, "leases": n_leases, "skipped": skipped}

    @staticmethod
    def _persistable_row(d: dict) -> bool:
        return bool(d.get("alerts") or d.get("flags") or d.get("_manual") or d.get("expected"))

    def evict(self) -> int:
        """Keep WAN assets ≤ inventory.max_wan_assets and foreign-private assets ≤
        inventory.max_foreign_assets. Uninteresting assets (no alerts, flags, manual status
        or block, negligible risk) go first, least recently seen first; if that is not
        enough, the least recently seen of the rest (never manual / blocked ones) follow.
        Evicted IPs are queued for DB deletion (take_evicted())."""
        n = 0
        with self._lock:
            now = time.time()
            for zone, cap in (("wan", self._max_wan), ("foreign_private", self._max_foreign)):
                excess = self._zone_count.get(zone, 0) - cap
                if excess <= 0:
                    continue
                pool = [a for a in self.assets.values() if a["zone"] == zone
                        and not a["_manual"] and a["ip"] not in self.blocked]
                boring = [a for a in pool if a["alerts"] == 0 and not a["flags"]
                          and (not a["risk"] or self._decayed(a, now) < 5)]
                boring.sort(key=lambda a: a["last_seen"])
                victims = boring[:excess]
                if len(victims) < excess:
                    chosen = {a["ip"] for a in victims}
                    rest = sorted((a for a in pool if a["ip"] not in chosen), key=lambda a: a["last_seen"])
                    victims += rest[: excess - len(victims)]
                for a in victims:
                    self._drop(a["ip"])
                    n += 1
            for k in [k for k, t in self._subnet_sent.items() if now - t > 3600 and t <= now]:
                del self._subnet_sent[k]
        return n
