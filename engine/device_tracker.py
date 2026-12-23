"""
OS neighbour-table readers (live mode only).

Parses the host's ARP/neighbour cache so the IP table can show MAC
addresses for real LAN devices:

* Linux `ip neigh`:   "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
* Linux fallback:     /proc/net/arp
* macOS / BSD:        `arp -an` → "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"

All readers return [(ip, mac)] with lower-case, zero-padded MACs and never raise.
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
import threading
from typing import Callable, Optional

logger = logging.getLogger(__name__)

_IP_NEIGH_RE = re.compile(
    r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+\S+\s+lladdr\s+(?P<mac>[0-9a-fA-F:]{11,17})(?:\s+\S+)*\s*$")
_ARP_AN_RE = re.compile(r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+(?P<mac>[0-9a-fA-F:]{11,17})")
_PROC_RE = re.compile(r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(?P<flags>0x[0-9a-fA-F]+)\s+(?P<mac>[0-9a-fA-F:]{17})")


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    parts = str(mac).strip().lower().replace("-", ":").split(":")
    if len(parts) != 6:
        return None
    try:
        parts = [f"{int(p, 16):02x}" for p in parts]
    except ValueError:
        return None
    norm = ":".join(parts)
    if norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    return norm


def parse_ip_neigh(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        m = _IP_NEIGH_RE.match(line.strip())
        if m:
            mac = normalize_mac(m.group("mac"))
            if mac:
                out.append((m.group("ip"), mac))
    return out


def parse_arp_an(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        m = _ARP_AN_RE.search(line)
        if m:
            mac = normalize_mac(m.group("mac"))
            if mac:
                out.append((m.group("ip"), mac))
    return out


def parse_proc_net_arp(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines()[1:]:
        m = _PROC_RE.match(line.strip())
        if m and int(m.group("flags"), 16) & 0x2:  # ATF_COM: completed entry
            mac = normalize_mac(m.group("mac"))
            if mac:
                out.append((m.group("ip"), mac))
    return out


def read_os_arp_table(timeout: float = 3.0) -> list[tuple[str, str]]:
    """Best-effort read of the OS neighbour table; [] on any failure."""
    try:
        if shutil.which("ip"):
            res = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=timeout)
            entries = parse_ip_neigh(res.stdout)
            if entries:
                return entries
        try:
            with open("/proc/net/arp", encoding="ascii", errors="replace") as fh:
                entries = parse_proc_net_arp(fh.read())
            if entries:
                return entries
        except OSError:
            pass
        if shutil.which("arp"):
            res = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=timeout)
            return parse_arp_an(res.stdout)
    except Exception as exc:  # noqa: BLE001 — never let the poller die
        logger.debug("ARP table read failed: %s", exc)
    return []


class ArpTablePoller:
    """Periodically feeds the OS neighbour table to a callback (live mode)."""

    def __init__(self, interval: float, callback: Callable[[list[tuple[str, str]]], None]):
        self._interval = max(5.0, float(interval))
        self._cb = callback
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True, name="HGArpPoller")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def join(self, timeout: float = 2.0) -> None:
        if self._thread:
            self._thread.join(timeout)

    def _loop(self) -> None:
        while not self._stop.is_set():
            entries = read_os_arp_table()
            if entries:
                try:
                    self._cb(entries)
                except Exception:  # noqa: BLE001
                    logger.debug("ARP callback failed", exc_info=True)
            self._stop.wait(self._interval)


class DeviceTracker:
    """Legacy shim: `engine._device_tracker.get_devices()` → IP table."""

    def __init__(self, get_devices: Callable[[], list]):
        self._get = get_devices

    def get_devices(self) -> list[dict]:
        return self._get()

    def start(self) -> None:  # pragma: no cover - legacy no-op
        pass

    def stop(self) -> None:  # pragma: no cover
        pass
