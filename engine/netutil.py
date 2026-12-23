"""
Network helpers shared by the detection engine: zone classification
(home LAN vs. WAN), private/multicast checks, path resolution and config
access with defaults.  Everything here is cheap and cached because it runs on
the per-packet hot path.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Any, Iterable, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent

_RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

# Ports that are "normal" for outbound client traffic.  Used to keep sweep /
# beacon / exfil heuristics from firing on ordinary browsing.
COMMON_CLIENT_PORTS = frozenset({53, 80, 123, 443, 853, 993, 995, 465, 587, 5223, 5228, 8080, 8443})

# Ports whose traffic is periodic by design (NTP, DNS, mDNS, SSDP, DHCP).
PERIODIC_SERVICE_PORTS = frozenset({53, 67, 68, 123, 137, 138, 1900, 5353, 5355})


def cfg_get(config: dict, dotted: str, default: Any = None) -> Any:
    """Read a dotted key from a nested config dict, returning default if absent."""
    node: Any = config or {}
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return default if node is None else node


def resolve_path(path: str) -> str:
    """Resolve a config path: absolute as-is; relative to cwd if it exists there,
    otherwise relative to the repository root."""
    if not path:
        return path
    p = Path(path)
    if p.is_absolute():
        return str(p)
    if p.exists():
        return str(p)
    return str(REPO_ROOT / p)


class NetClassifier:
    """Classifies IPs into zones using `network.home_networks`."""

    def __init__(self, home_networks: Optional[Iterable[str]] = None, gateway: Optional[str] = None):
        nets = []
        for cidr in (home_networks or ["192.168.1.0/24"]):
            try:
                nets.append(ipaddress.ip_network(str(cidr), strict=False))
            except ValueError:
                continue
        if not nets:
            nets = [ipaddress.ip_network("192.168.1.0/24")]
        self.home_networks = nets
        if gateway:
            self.gateway = str(gateway)
        else:
            first = nets[0]
            self.gateway = str(first.network_address + 1) if first.num_addresses > 2 else str(first.network_address)
        self._broadcasts = {str(n.broadcast_address) for n in nets if n.num_addresses > 2}
        self._cache: dict[str, tuple[str, bool, bool]] = {}

    def _classify(self, ip: str) -> tuple[str, bool, bool]:
        """Return (zone, is_rfc1918, is_special) — special = multicast/broadcast/unspecified/loopback."""
        hit = self._cache.get(ip)
        if hit is not None:
            return hit
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            res = ("wan", False, True)
        else:
            special = (
                addr.is_multicast or addr.is_unspecified or addr.is_loopback
                or ip == "255.255.255.255" or ip in self._broadcasts
                or (addr.version == 6 and addr.is_link_local)
            )
            lan = any(addr in n for n in self.home_networks)
            priv = addr.version == 4 and any(addr in n for n in _RFC1918)
            res = ("lan" if lan else "wan", priv, special)
        if len(self._cache) > 100_000:
            self._cache.clear()
        self._cache[ip] = res
        return res

    def zone(self, ip: Optional[str]) -> str:
        if not ip:
            return "wan"
        return self._classify(ip)[0]

    def is_lan(self, ip: Optional[str]) -> bool:
        return bool(ip) and self._classify(ip)[0] == "lan"

    def is_wan(self, ip: Optional[str]) -> bool:
        """True for routable/external addresses (not LAN, not special)."""
        if not ip:
            return False
        z, priv, special = self._classify(ip)
        return z == "wan" and not special

    def is_special(self, ip: Optional[str]) -> bool:
        return not ip or self._classify(ip)[2]

    def is_foreign_private(self, ip: Optional[str]) -> bool:
        """RFC1918 address that is not inside any home network."""
        if not ip:
            return False
        z, priv, special = self._classify(ip)
        return priv and z == "wan" and not special

    def direction(self, src: Optional[str], dst: Optional[str]) -> str:
        s_lan = self.is_lan(src)
        d_lan = self.is_lan(dst) or self.is_special(dst)
        if s_lan and d_lan:
            return "internal"
        if s_lan:
            return "outbound"
        if d_lan:
            return "inbound"
        return "external"


def is_reply_packet(pkt: dict) -> bool:
    """Heuristic: the packet is a server→client reply (not a new connection attempt)."""
    flags = pkt.get("tcp_flags")
    if flags:
        f = str(flags).upper()
        return not ("S" in f and "A" not in f)
    sport = int(pkt.get("src_port") or 0)
    dport = int(pkt.get("dst_port") or 0)
    if sport and dport:
        if sport < 1024 <= dport:
            return True
        if dport >= 49152 and sport < dport:
            return True
    return False


def is_syn(pkt: dict) -> bool:
    f = pkt.get("tcp_flags")
    if not f:
        return False
    f = str(f).upper()
    return "S" in f and "A" not in f


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").lower() in ("1", "true", "yes")
