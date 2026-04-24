"""
Behavioral Analysis Engine — detects port scans, brute force, DDoS indicators,
and C2 beaconing by tracking per-IP connection patterns over sliding time windows.
"""

import time
import threading
import logging
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class IPProfile:
    src_ip: str
    port_history: deque = field(default_factory=lambda: deque(maxlen=500))
    connection_times: deque = field(default_factory=lambda: deque(maxlen=1000))
    dst_ports: dict = field(default_factory=dict)
    dst_ips: set = field(default_factory=set)
    packet_count: int = 0
    byte_count: int = 0
    last_seen: float = field(default_factory=time.time)


class BehavioralAnalyzer:
    def __init__(self, config: dict):
        cfg = config.get("behavioral", {})
        self._port_scan_threshold: int = cfg.get("port_scan_threshold", 15)
        self._port_scan_window: float = cfg.get("port_scan_window", 30)
        self._brute_threshold: int = cfg.get("brute_force_threshold", 20)
        self._brute_window: float = cfg.get("brute_force_window", 60)
        self._brute_ports: set = set(cfg.get("brute_force_ports", [22, 3389, 21, 23, 25, 110, 143]))
        self._ddos_threshold: int = cfg.get("ddos_threshold", 200)
        self._ddos_window: float = cfg.get("ddos_window", 10)
        self._beacon_min: int = cfg.get("beacon_min_intervals", 5)

        self._profiles: dict[str, IPProfile] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(self, pkt: dict) -> Optional[tuple[float, str]]:
        """Analyze a packet for behavioral anomalies. Returns (score, type) or None."""
        src_ip = pkt.get("src_ip", "")
        if not src_ip:
            return None

        now = float(pkt.get("timestamp", time.time()))

        with self._lock:
            prof = self._profiles.setdefault(src_ip, IPProfile(src_ip=src_ip))
            prof.packet_count += 1
            prof.byte_count += pkt.get("pkt_size", 0)
            prof.last_seen = now
            prof.connection_times.append(now)

            dst_port = pkt.get("dst_port", 0)
            if dst_port:
                prof.port_history.append((now, dst_port))
                prof.dst_ports[dst_port] = prof.dst_ports.get(dst_port, 0) + 1

            dst_ip = pkt.get("dst_ip", "")
            if dst_ip:
                prof.dst_ips.add(dst_ip)

            return self._detect(prof, now, dst_port)

    def get_profiles(self) -> list[dict]:
        with self._lock:
            return [
                {
                    "ip": ip,
                    "packet_count": p.packet_count,
                    "byte_count": p.byte_count,
                    "unique_ports": len(p.dst_ports),
                    "unique_dsts": len(p.dst_ips),
                    "last_seen": p.last_seen,
                }
                for ip, p in self._profiles.items()
            ]

    def cleanup(self, max_age: float = 3600) -> None:
        now = time.time()
        with self._lock:
            stale = [ip for ip, p in self._profiles.items() if now - p.last_seen > max_age]
            for ip in stale:
                del self._profiles[ip]

    # ------------------------------------------------------------------
    # Detection logic
    # ------------------------------------------------------------------

    def _detect(self, prof: IPProfile, now: float, dst_port: int) -> Optional[tuple[float, str]]:
        # Port scan: many unique ports touched in short window
        recent_ports = {p for ts, p in prof.port_history if now - ts <= self._port_scan_window}
        if len(recent_ports) >= self._port_scan_threshold:
            return (85.0, "PORT_SCAN")

        # Brute force: flood of connections to an auth service port
        if dst_port in self._brute_ports:
            brute_count = sum(1 for ts in prof.connection_times if now - ts <= self._brute_window)
            if brute_count >= self._brute_threshold:
                return (88.0, "BRUTE_FORCE")

        # DDoS indicator: very high packet rate from single source
        ddos_count = sum(1 for ts in prof.connection_times if now - ts <= self._ddos_window)
        if ddos_count >= self._ddos_threshold:
            return (90.0, "DDOS_INDICATOR")

        # C2 beaconing: highly regular connection intervals
        return self._detect_beaconing(prof, now)

    def _detect_beaconing(self, prof: IPProfile, now: float) -> Optional[tuple[float, str]]:
        times = sorted(ts for ts in prof.connection_times if now - ts <= 300)
        if len(times) < self._beacon_min + 1:
            return None

        intervals = [times[i + 1] - times[i] for i in range(len(times) - 1)]
        mean = sum(intervals) / len(intervals)
        if mean < 0.5:  # too fast to be intentional beaconing
            return None

        variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
        cv = (variance ** 0.5) / mean if mean > 0 else float("inf")

        if cv < 0.1 and len(intervals) >= self._beacon_min:
            return (75.0, "C2_BEACONING")

        return None
