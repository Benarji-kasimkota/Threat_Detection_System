"""
Device Tracker — maps IP addresses to MAC addresses and hostnames
by periodically reading the system ARP table (ip neigh).
Tracks per-device traffic statistics for the dashboard.
"""

import re
import subprocess
import threading
import time
import logging
from typing import Optional

logger = logging.getLogger(__name__)

_ARP_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-fA-F:]{17})")


class DeviceTracker:
    def __init__(self, config: dict):
        cfg = config.get("device_tracking", {})
        self._enabled: bool = cfg.get("enabled", True)
        self._refresh_interval: int = cfg.get("refresh_interval", 30)
        self._devices: dict[str, dict] = {}
        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if not self._enabled:
            return
        self._running = True
        self._refresh_arp()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="DeviceTracker")
        self._thread.start()
        logger.info("DeviceTracker started")

    def stop(self) -> None:
        self._running = False

    def record_packet(self, pkt: dict) -> None:
        if not self._enabled:
            return
        src_ip = pkt.get("src_ip", "")
        if not src_ip:
            return
        now = float(pkt.get("timestamp", time.time()))
        with self._lock:
            if src_ip not in self._devices:
                self._devices[src_ip] = {
                    "ip": src_ip, "mac": "", "hostname": "",
                    "first_seen": now, "last_seen": now,
                    "packets": 0, "bytes": 0, "alerts": 0,
                }
            dev = self._devices[src_ip]
            dev["last_seen"] = now
            dev["packets"] += 1
            dev["bytes"] += pkt.get("pkt_size", 0)

    def record_alert(self, src_ip: str) -> None:
        with self._lock:
            if src_ip in self._devices:
                self._devices[src_ip]["alerts"] += 1

    def get_devices(self) -> list[dict]:
        with self._lock:
            return sorted(self._devices.values(), key=lambda d: d["packets"], reverse=True)

    # ------------------------------------------------------------------

    def _loop(self) -> None:
        while self._running:
            time.sleep(self._refresh_interval)
            self._refresh_arp()

    def _refresh_arp(self) -> None:
        try:
            result = subprocess.run(
                ["ip", "neigh"], capture_output=True, text=True, timeout=5
            )
            entries = _ARP_RE.findall(result.stdout)
            with self._lock:
                for ip, mac in entries:
                    if ip not in self._devices:
                        self._devices[ip] = {
                            "ip": ip, "mac": mac, "hostname": "",
                            "first_seen": time.time(), "last_seen": time.time(),
                            "packets": 0, "bytes": 0, "alerts": 0,
                        }
                    else:
                        self._devices[ip]["mac"] = mac
        except Exception as exc:
            logger.debug("ARP refresh failed: %s", exc)
