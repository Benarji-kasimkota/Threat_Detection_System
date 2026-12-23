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

Per-asset risk (0–100) decays exponentially (half life
`inventory.risk_half_life_seconds`, default 30 min).
"""

from __future__ import annotations

import logging
import math
import threading
import time
from collections import Counter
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
        self._active_window = float(cfg_get(config, "inventory.active_window_seconds", 300))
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
                          source="config")

    @property
    def learning(self) -> bool:
        return time.time() < self._learning_until

    def learning_remaining(self) -> float:
        return max(0.0, self._learning_until - time.time())

    def end_learning(self) -> None:
        with self._lock:
            self._learning_until = time.time() - 0.001

    def poll_learning_end(self) -> Optional[int]:
        """Returns number of learned devices once, when the learning period has just ended."""
        if self._learning_announced or self.learning:
            return None
        self._learning_announced = True
        with self._lock:
            return sum(1 for a in self.assets.values() if a["zone"] == "lan" and a.get("expected"))

    # ------------------------------------------------------------------ assets
    def _new_asset(self, ip: str, ts: float) -> dict:
        zone = self.net.zone(ip)
        foreign = self.net.is_foreign_private(ip)
        role = "gateway" if ip == self.net.gateway else ("device" if zone == "lan" or foreign else "external")
        a = {
            "ip": ip, "mac": "", "hostname": "", "vendor": "",
            "device_type": "router" if role == "gateway" else ("external" if role == "external" else ""),
            "zone": "lan" if (zone == "lan" or foreign) else "wan", "role": role,
            "status": "unknown", "expected": role == "gateway",
            "first_seen": ts, "last_seen": ts,
            "packets_in": 0, "packets_out": 0, "bytes_in": 0, "bytes_out": 0,
            "alerts": 0, "risk": 0.0, "top_ports": [], "geo": {}, "notes": "", "flags": [],
            "_ports": Counter(), "_risk_ts": ts, "_manual": None, "_active": False,
            "_trusted": False, "_seen_src": False,
        }
        self.assets[ip] = a
        return a

    def _get(self, ip: str, ts: float) -> dict:
        a = self.assets.get(ip)
        if a is None:
            a = self._new_asset(ip, ts)
        return a

    def register(self, ip: Optional[str] = None, mac: Optional[str] = None, hostname: str = "",
                 device_type: str = "", trusted: bool = False, role: Optional[str] = None,
                 source: str = "api") -> Optional[dict]:
        mac = normalize_mac(mac)
        with self._lock:
            rec = {"ip": ip, "mac": mac, "hostname": hostname, "device_type": device_type,
                   "trusted": trusted, "role": role, "source": source}
            if mac:
                self.known[mac] = rec
            if not ip:
                return None
            self.known[ip] = rec
            a = self._get(ip, time.time())
            a["expected"] = True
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
                     lease_seconds: float = 86400) -> tuple[dict, bool]:
        """Record a DHCP lease. Returns (lease, is_new_mac)."""
        ts = ts or time.time()
        mac = normalize_mac(mac)
        with self._lock:
            new_mac = bool(mac) and mac not in self.mac_to_ip and mac not in self.known
            prev = self.leases.get(ip)
            lease = {"ip": ip, "mac": mac or (prev or {}).get("mac") or "",
                     "hostname": hostname or (prev or {}).get("hostname") or "",
                     "lease_start": ts if not prev or prev.get("mac") != mac else prev["lease_start"],
                     "lease_expires": ts + float(lease_seconds or 86400)}
            self.leases[ip] = lease
            a = self._get(ip, ts)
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
        with self._lock:
            if src and not net.is_special(src):
                a = self.assets.get(src)
                if a is None:
                    a = self._new_asset(src, ts)
                a["last_seen"] = ts
                a["packets_out"] += 1
                a["bytes_out"] += size
                if port and port < 49152:
                    pc = a["_ports"]
                    if port in pc or len(pc) < 64:
                        pc[port] += 1
                if not a["_seen_src"]:
                    a["_seen_src"] = True
                    self._dirty.add(src)
                    if a["zone"] == "lan" and a["role"] != "gateway":
                        sigs.extend(self._first_seen(a, pkt, ts))
                if a["zone"] == "lan":
                    if pkt.get("protocol") == "ARP":
                        sigs.extend(self._arp(pkt, ts))
                    else:
                        mac = pkt.get("src_mac")
                        if mac and mac != a["mac"]:
                            mac = normalize_mac(mac)
                            if mac and mac != a["mac"]:
                                sigs.extend(self._mac_observed(a, mac, ts))
                    if a["role"] != "gateway" and net.is_foreign_private(src) and not self._trusted(src):
                        if "unexpected_subnet" not in a["flags"]:
                            a["flags"].append("unexpected_subnet")
                        sigs.append(Signal("UNEXPECTED_SUBNET", 78, key=f"subnet:{src}",
                                           detail=f"{src} is outside your home network(s) "
                                                  f"{', '.join(str(n) for n in net.home_networks)}"))
            if dst and not net.is_special(dst):
                b = self.assets.get(dst)
                if b is None:
                    b = self._new_asset(dst, ts)
                b["last_seen"] = ts
                b["packets_in"] += 1
                b["bytes_in"] += size
                if port and port < 49152:
                    pc = b["_ports"]
                    if port in pc or len(pc) < 64:
                        pc[port] += 1
        return sigs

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

    def _arp(self, pkt: dict, ts: float) -> list[Signal]:
        psrc = pkt.get("src_ip")
        hw = normalize_mac(pkt.get("src_mac"))
        if not psrc or not hw or not self.net.is_lan(psrc):
            return []
        sigs: list[Signal] = []
        victim = pkt.get("dst_ip")
        binding = self.arp_bindings.get(psrc)
        impostor_ip = self.mac_to_ip.get(hw) or next(
            (ip for ip, b in self.arp_bindings.items() if b[0] == hw and ip != psrc), None)
        if binding and binding[0] != hw:
            lease = self.leases.get(psrc)
            if lease and lease.get("mac") == hw:
                self.arp_bindings[psrc] = (hw, ts)
            else:
                is_gw = psrc == self.net.gateway
                who = f"{impostor_ip} ({hw})" if impostor_ip else hw
                what = "your router (the gateway)" if is_gw else psrc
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
            self.arp_bindings[psrc] = (hw, ts)
            a = self.assets.get(psrc)
            if a is not None and not a["mac"]:
                a["mac"] = hw
                a["vendor"] = vendor_for(hw)
                if not a["device_type"]:
                    a["device_type"] = _TYPE_BY_VENDOR.get(a["vendor"], "")
                self._dirty.add(psrc)
        else:
            self.arp_bindings[psrc] = (hw, ts)
        claims = self.mac_claims.setdefault(hw, {})
        claims[psrc] = ts
        for ip in [ip for ip, t in claims.items() if ts - t > 120]:
            claims.pop(ip, None)
        if len(claims) >= 3 and not sigs:
            sigs.append(Signal("ARP_SPOOFING", 88, key=f"arp:{hw}",
                               detail=f"MAC {hw} answered ARP for {len(claims)} different addresses "
                                      f"({', '.join(sorted(claims)[:5])})",
                               src=impostor_ip or psrc))
        return sigs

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
        if a["zone"] == "lan":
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
        if not out["device_type"] and a["zone"] == "lan":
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

    def table(self) -> list[dict]:
        now = time.time()
        with self._lock:
            rows = [self.export(a, now) for a in self.assets.values()]

        def keyfn(r):
            try:
                ipkey = tuple(int(x) for x in r["ip"].split("."))
            except ValueError:
                ipkey = (999,)
            return (0 if r["zone"] == "lan" else 1, -r["risk"] if r["zone"] == "wan" else 0,
                    ipkey if r["zone"] == "lan" else (-(r["packets_in"] + r["packets_out"]),))
        rows.sort(key=keyfn)
        return rows

    def lease_list(self) -> list[dict]:
        with self._lock:
            return sorted((dict(l) for l in self.leases.values()), key=lambda l: l["ip"])

    def unexpected_assets(self) -> list[dict]:
        now = time.time()
        with self._lock:
            out = []
            for a in self.assets.values():
                if a["zone"] != "lan" or a["role"] == "gateway":
                    continue
                r = self._decayed(a, now)
                st = self._status(a, r)
                if (not a["expected"] and a["_seen_src"] and st not in ("trusted", "known")) \
                        or st in ("suspicious", "malicious") and a["zone"] == "lan":
                    out.append(self.export(a, now))
            return out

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
        with self._lock:
            out = {}
            for ip in self._dirty:
                a = self.assets.get(ip)
                if a:
                    d = {k: v for k, v in a.items() if not k.startswith("_")}
                    d["_ports"] = dict(a["_ports"])
                    d["_risk_ts"] = a["_risk_ts"]
                    d["_manual"] = a["_manual"]
                    d["_trusted"] = a["_trusted"]
                    d["_seen_src"] = a["_seen_src"]
                    out[ip] = d
            self._dirty.clear()
            return out

    def mark_all_dirty(self) -> None:
        with self._lock:
            self._dirty.update(self.assets.keys())

    def load(self, rows: list[dict], leases: Optional[list] = None, blocked: Optional[list] = None) -> None:
        with self._lock:
            for d in rows:
                ip = d.get("ip")
                if not ip:
                    continue
                a = self._new_asset(ip, float(d.get("first_seen") or time.time()))
                for k in EXPORT_FIELDS:
                    if k in d and k not in ("status", "top_ports"):
                        a[k] = d[k]
                a["_ports"] = Counter({int(k): v for k, v in (d.get("_ports") or {}).items()})
                a["_risk_ts"] = float(d.get("_risk_ts") or a["last_seen"])
                a["_manual"] = d.get("_manual")
                a["_trusted"] = bool(d.get("_trusted"))
                a["_seen_src"] = bool(d.get("_seen_src", True))
                if a["mac"] and a["expected"]:
                    self.mac_to_ip.setdefault(a["mac"], ip)
                    self.arp_bindings.setdefault(ip, (a["mac"], a["last_seen"]))
            for l in leases or []:
                if l.get("ip"):
                    self.leases[l["ip"]] = l
                    if l.get("mac"):
                        self.mac_to_ip[l["mac"]] = l["ip"]
            for ip in blocked or []:
                self.blocked.add(ip)
            self._load_known_devices()

    def evict(self) -> int:
        """Drop the least-recently-seen uninteresting WAN assets above max_wan_assets."""
        with self._lock:
            wan = [a for a in self.assets.values() if a["zone"] == "wan"]
            excess = len(wan) - self._max_wan
            if excess <= 0:
                return 0
            now = time.time()
            boring = [a for a in wan if a["alerts"] == 0 and not a["_manual"] and a["ip"] not in self.blocked
                      and self._decayed(a, now) < 5 and not a["flags"]]
            boring.sort(key=lambda a: a["last_seen"])
            n = 0
            for a in boring[:excess]:
                self.assets.pop(a["ip"], None)
                n += 1
            return n
