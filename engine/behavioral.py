"""
Behavioral detectors — sliding-window state keyed by the *right* entity
(not just the source IP), all O(1) amortised per packet:

PORT_SCAN      vertical: distinct dst ports per (src,dst) among connection
               attempts (TCP SYN / UDP / flag-less first packets, replies excluded);
               horizontal: distinct dst hosts per (src,dst_port) (LAN targets, or
               non-web ports on the internet).
BRUTE_FORCE    connection attempts (SYN / new flow) or auth failures per
               (src,dst,auth port); BRUTE_FORCE_SUCCESS on a success after failures.
DDOS_INDICATOR packets toward one target in `ddos_window`, needing many sources
               + flood-type packets, or a single-source SYN/ICMP flood on few ports.
C2_BEACONING   per (LAN src, WAN dst) pair: connection-start times at regular
               intervals (coefficient of variation below `beacon_max_cv`). VPN /
               keepalive ports (WireGuard, OpenVPN, IKE/NAT-T, Tailscale, NTP) are
               ignored, and port 443 — where every app polls its cloud — needs
               `beacon_min_intervals_443` (default 12) intervals instead of
               `beacon_min_intervals` (config value, floor 3). Repeats for a pair back
               off exponentially in the engine's dedup.
IOT_BOTNET     a LAN host making Telnet (23/2323) attempts to many hosts.
"""

from __future__ import annotations

import math
import threading
import time
from collections import Counter, deque
from typing import Optional

from engine.netutil import COMMON_CLIENT_PORTS, KEEPALIVE_PORTS, PERIODIC_SERVICE_PORTS, NetClassifier, is_reply_packet
from engine.signals import Signal

TELNET_PORTS = frozenset({23, 2323})


class DistinctWindow:
    """Sliding window of (ts, item) with O(1) distinct-count."""

    __slots__ = ("window", "q", "counts", "last")

    def __init__(self, window: float):
        self.window = window
        self.q: deque = deque()
        self.counts: Counter = Counter()
        self.last = 0.0

    def add(self, ts: float, item) -> int:
        self.q.append((ts, item))
        self.counts[item] += 1
        self.last = ts
        self._expire(ts)
        return len(self.counts)

    def _expire(self, now: float) -> None:
        q, c, lim = self.q, self.counts, now - self.window
        while q and q[0][0] < lim:
            _, it = q.popleft()
            n = c[it] - 1
            if n <= 0:
                del c[it]
            else:
                c[it] = n

    @property
    def distinct(self) -> int:
        return len(self.counts)

    @property
    def total(self) -> int:
        return len(self.q)


class CountWindow:
    __slots__ = ("window", "q", "last")

    def __init__(self, window: float):
        self.window = window
        self.q: deque = deque()
        self.last = 0.0

    def add(self, ts: float) -> int:
        q = self.q
        q.append(ts)
        self.last = ts
        lim = ts - self.window
        while q and q[0] < lim:
            q.popleft()
        return len(q)

    def count(self, now: float) -> int:
        q, lim = self.q, now - self.window
        while q and q[0] < lim:
            q.popleft()
        return len(q)


class _TargetWindow:
    """Per-target flood accounting for DDoS: totals, distinct sources, kinds, ports."""

    __slots__ = ("window", "q", "srcs", "ports", "kinds", "last", "eval_ts", "eval_sig")

    def __init__(self, window: float):
        self.window = window
        self.q: deque = deque()
        self.srcs: Counter = Counter()
        self.ports: Counter = Counter()
        self.kinds = [0, 0, 0, 0]  # syn, icmp, udp, other
        self.last = 0.0
        self.eval_ts = -1e18       # last time the (O(sources)) flood verdict was computed
        self.eval_sig = None

    def add(self, ts: float, src: str, port: int, kind: int) -> None:
        self.q.append((ts, src, port, kind))
        self.srcs[src] += 1
        self.ports[port] += 1
        self.kinds[kind] += 1
        self.last = ts
        lim = ts - self.window
        q = self.q
        while q and q[0][0] < lim:
            _, s, p, k = q.popleft()
            n = self.srcs[s] - 1
            if n <= 0:
                del self.srcs[s]
            else:
                self.srcs[s] = n
            n = self.ports[p] - 1
            if n <= 0:
                del self.ports[p]
            else:
                self.ports[p] = n
            self.kinds[k] -= 1


class _PairBeacon:
    __slots__ = ("events", "last_pkt", "last")

    def __init__(self):
        self.events: deque = deque(maxlen=20)
        self.last_pkt = 0.0
        self.last = 0.0


class _Profile:
    __slots__ = ("ip", "packets", "bytes", "ports", "dsts", "first_seen", "last_seen", "rate", "_rate_ts")

    def __init__(self, ip: str, ts: float):
        self.ip = ip
        self.packets = 0
        self.bytes = 0
        self.ports: set = set()
        self.dsts: set = set()
        self.first_seen = ts
        self.last_seen = ts
        self.rate = 0.0       # EWMA packets/second
        self._rate_ts = ts

    def update(self, ts: float, size: int, port: int, dst: str, tau: float = 10.0) -> None:
        self.packets += 1
        self.bytes += size
        if port and len(self.ports) < 1024:
            self.ports.add(port)
        if dst and len(self.dsts) < 1024:
            self.dsts.add(dst)
        dt = max(0.0, ts - self._rate_ts)
        self.rate = self.rate * math.exp(-dt / tau) + 1.0 / tau
        self._rate_ts = ts
        self.last_seen = ts

    def current_rate(self, now: float, tau: float = 10.0) -> float:
        return self.rate * math.exp(-max(0.0, now - self._rate_ts) / tau)


class BehavioralAnalyzer:
    def __init__(self, config: dict, net: Optional[NetClassifier] = None):
        cfg = config.get("behavioral", {}) or {}
        self.net = net or NetClassifier()
        self.scan_threshold = int(cfg.get("port_scan_threshold", 15))
        self.scan_window = float(cfg.get("port_scan_window", 30))
        self.sweep_threshold = int(cfg.get("sweep_threshold", 12))
        self.brute_threshold = int(cfg.get("brute_force_threshold", 20))
        self.brute_fail_threshold = int(cfg.get("brute_force_fail_threshold", 5))
        self.brute_window = float(cfg.get("brute_force_window", 60))
        self.brute_ports = set(int(p) for p in cfg.get("brute_force_ports", [22, 3389, 21, 23, 25, 110, 143])) | {2323}
        self.ddos_threshold = int(cfg.get("ddos_threshold", 200))
        self.ddos_window = float(cfg.get("ddos_window", 10))
        self.ddos_min_sources = int(cfg.get("ddos_min_sources", 20))
        # configured value is used as is (floor 3: fewer intervals can't show regularity)
        self.beacon_min = max(3, int(cfg.get("beacon_min_intervals", 6)))
        self.beacon_min_443 = max(self.beacon_min, int(cfg.get("beacon_min_intervals_443", 12)))
        self.beacon_max_cv = float(cfg.get("beacon_max_cv", 0.10))
        self.beacon_strict_cv = float(cfg.get("beacon_strict_cv", 0.06))  # used while < 10 intervals
        self.beacon_max_spread = float(cfg.get("beacon_max_spread", 0.5))
        self.beacon_min_interval = float(cfg.get("beacon_min_interval", 0.3))
        self.beacon_burst_gap = float(cfg.get("beacon_burst_gap", 0.25))
        self.iot_threshold = int(cfg.get("iot_scan_threshold", 5))
        self.max_profiles = int(cfg.get("max_profiles", 5000))
        # per-detector state cap (a spoofed-source flood would otherwise create one window
        # per fake source); when full, expired windows are pruned and, failing that, new keys
        # are not tracked until room frees up
        self.max_keys = int(cfg.get("max_tracked_keys", 20000))
        self._pruned: dict[int, float] = {}
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self._vscan: dict[tuple, DistinctWindow] = {}
        self._hscan: dict[tuple, DistinctWindow] = {}
        self._telnet: dict[str, DistinctWindow] = {}
        self._brute: dict[tuple, CountWindow] = {}
        self._brute_fail: dict[tuple, CountWindow] = {}
        self._flows: dict[tuple, float] = {}
        self._ddos: dict[str, _TargetWindow] = {}
        self._beacon: dict[tuple, _PairBeacon] = {}
        self._profiles: dict[str, _Profile] = {}
        self._pruned = {}

    def _room(self, store: dict, ts: float, age: float) -> bool:
        if len(store) < self.max_keys:
            return True
        sid = id(store)
        if abs(ts - self._pruned.get(sid, -1e18)) >= 5.0:
            self._pruned[sid] = ts
            if store is self._flows:
                stale = [k for k, t in store.items() if ts - t > age]
            else:
                stale = [k for k, w in store.items() if ts - w.last > age]
            for k in stale:
                del store[k]
        return len(store) < self.max_keys

    # ------------------------------------------------------------------
    def analyze(self, pkt: dict, ts: float, direction: str) -> list[Signal]:
        src = pkt.get("src_ip") or ""
        dst = pkt.get("dst_ip") or ""
        if not src:
            return []
        proto = pkt.get("protocol") or "OTHER"
        dport = int(pkt.get("dst_port") or 0)
        sport = int(pkt.get("src_port") or 0)
        size = int(pkt.get("pkt_size") or 0)
        flags = (pkt.get("tcp_flags") or "").upper()
        sigs: list[Signal] = []
        net = self.net

        with self._lock:
            prof = self._profiles.get(src)
            if prof is None and len(self._profiles) < 2 * self.max_profiles:
                prof = self._profiles[src] = _Profile(src, ts)
            if prof is not None:
                prof.update(ts, size, dport, dst)

            if proto == "ARP":
                return sigs

            reply = is_reply_packet(pkt) if proto in ("TCP", "UDP") else False
            syn = proto == "TCP" and "S" in flags and "A" not in flags
            # "attempt" = a packet that opens / probes a service
            attempt = (syn or (proto == "UDP" and not reply)
                       or (proto == "TCP" and not flags and not reply))
            dst_special = net.is_special(dst)

            # ---------------- DDoS (per target) -----------------------
            if dst and not dst_special and src != dst:
                tw = self._ddos.get(dst)
                if tw is None and self._room(self._ddos, ts, self.ddos_window):
                    tw = self._ddos[dst] = _TargetWindow(self.ddos_window)
                total = 0
                if tw is not None:
                    kind = 0 if syn else (1 if proto == "ICMP" else (2 if proto == "UDP" else 3))
                    tw.add(ts, src, dport, kind)
                    total = len(tw.q)
                if total >= self.ddos_threshold:
                    # the verdict walks every source; re-evaluate at most every 0.5 s per target
                    if abs(ts - tw.eval_ts) >= 0.5:
                        tw.eval_ts = ts
                        tw.eval_sig = self._ddos_signal(tw, dst, total)
                    if tw.eval_sig is not None:
                        sigs.append(tw.eval_sig)

            # ---------------- scans -----------------------------------
            if attempt and dport and not dst_special:
                key = (src, dst)
                w = self._vscan.get(key)
                if w is None and self._room(self._vscan, ts, self.scan_window):
                    w = self._vscan[key] = DistinctWindow(self.scan_window)
                n = w.add(ts, dport) if w is not None else 0
                if n >= self.scan_threshold:
                    score = 82 + min(12.0, (n - self.scan_threshold) / 8.0)
                    sigs.append(Signal("PORT_SCAN", score, key=f"scan:{src}",
                                       detail=f"{n} ports in {self.scan_window:.0f}s",
                                       data={"ports": n, "kind": "vertical"}))
                if net.is_lan(dst) or (dport not in COMMON_CLIENT_PORTS and dport not in PERIODIC_SERVICE_PORTS):
                    hkey = (src, dport)
                    hw = self._hscan.get(hkey)
                    if hw is None and self._room(self._hscan, ts, self.scan_window):
                        hw = self._hscan[hkey] = DistinctWindow(self.scan_window)
                    hn = hw.add(ts, dst) if hw is not None else 0
                    if hn >= self.sweep_threshold:
                        sigs.append(Signal("PORT_SCAN", 80 + min(10.0, (hn - self.sweep_threshold) / 4.0),
                                           key=f"scan:{src}",
                                           detail=f"swept {hn} hosts on port {dport} in {self.scan_window:.0f}s",
                                           data={"hosts": hn, "kind": "horizontal", "port": dport}))
                if dport in TELNET_PORTS and net.is_lan(src):
                    tw2 = self._telnet.get(src)
                    if tw2 is None and self._room(self._telnet, ts, 60.0):
                        tw2 = self._telnet[src] = DistinctWindow(60.0)
                    tn = tw2.add(ts, dst) if tw2 is not None else 0
                    if tn >= self.iot_threshold:
                        sigs.append(Signal("IOT_BOTNET", 88 + min(8.0, (tn - self.iot_threshold) / 3.0),
                                           key=f"iot:{src}",
                                           detail=f"Telnet attempts to {tn} different hosts in 60s",
                                           data={"hosts": tn}))

            # ---------------- brute force -----------------------------
            # Client→server traffic to an auth port: new connection attempts (SYN / new
            # flagless flow) are counted only when they are not replies; login results
            # (auth_result) also count on data packets (PSH/ACK), as long as the packet
            # comes from a client port (not the auth service answering).
            to_server = proto == "TCP" and dport in self.brute_ports and (
                not reply or (sport >= 1024 and sport not in self.brute_ports))
            if to_server:
                bkey = (src, dst, dport)
                new_attempt = syn
                if not flags and not reply:
                    fkey = (src, dst, sport, dport)
                    lastf = self._flows.get(fkey)
                    new_attempt = lastf is None or ts - lastf > 30
                    if lastf is not None or self._room(self._flows, ts, 60.0):
                        self._flows[fkey] = ts
                auth = (pkt.get("auth_result") or "").lower()
                if new_attempt:
                    cw = self._brute.get(bkey)
                    if cw is None and self._room(self._brute, ts, self.brute_window):
                        cw = self._brute[bkey] = CountWindow(self.brute_window)
                    n = cw.add(ts) if cw is not None else 0
                    if n >= self.brute_threshold:
                        sigs.append(Signal("BRUTE_FORCE", 82 + min(10.0, (n - self.brute_threshold) / 3.0),
                                           key=f"bf:{src}:{dst}:{dport}",
                                           detail=f"{n} connection attempts in {self.brute_window:.0f}s"))
                if auth == "fail":
                    fw = self._brute_fail.get(bkey)
                    if fw is None and self._room(self._brute_fail, ts, self.brute_window * 5):
                        fw = self._brute_fail[bkey] = CountWindow(self.brute_window * 5)
                    nf = fw.add(ts) if fw is not None else 0
                    if nf >= self.brute_fail_threshold:
                        sigs.append(Signal("BRUTE_FORCE", 85 + min(10.0, (nf - self.brute_fail_threshold) / 3.0),
                                           key=f"bf:{src}:{dst}:{dport}",
                                           detail=f"{nf} failed logins"))
                elif auth == "success":
                    fw = self._brute_fail.get(bkey)
                    nf = fw.count(ts) if fw else 0
                    if nf >= 3:
                        sigs.append(Signal("BRUTE_FORCE_SUCCESS", 96, key=f"bfs:{src}:{dst}:{dport}",
                                           detail=f"login on port {dport} succeeded after {nf} failures",
                                           oneshot=True, data={"failures": nf}))

            # ---------------- beaconing -------------------------------
            if direction == "outbound" and dport not in PERIODIC_SERVICE_PORTS and not reply \
                    and dport not in KEEPALIVE_PORTS and sport not in KEEPALIVE_PORTS:
                pkey = (src, dst)
                pb = self._beacon.get(pkey)
                if pb is None and self._room(self._beacon, ts, 1800.0):
                    pb = self._beacon[pkey] = _PairBeacon()
            else:
                pb = None
            if pb is not None:
                is_event = syn if proto == "TCP" and flags else (ts - pb.last_pkt >= self.beacon_burst_gap)
                pb.last_pkt = ts
                pb.last = ts
                if is_event:
                    pb.events.append(ts)
                    s = self._beacon_signal(pb, src, dst, self.beacon_min_443 if dport == 443 else self.beacon_min)
                    if s:
                        sigs.append(s)
        return sigs

    def _ddos_signal(self, tw: _TargetWindow, dst: str, total: int) -> Optional[Signal]:
        n_src = len(tw.srcs)
        syn, icmp, udp, _ = tw.kinds
        flood = syn + icmp + udp
        n_ports = len(tw.ports)
        distributed = n_src >= self.ddos_min_sources and flood >= 0.5 * total
        single = (syn >= 0.8 * total or icmp >= 0.8 * total) and n_ports <= 5
        if not (distributed or single):
            return None
        pps = total / self.ddos_window
        kind = "SYN" if syn >= max(icmp, udp) else ("ICMP" if icmp >= udp else "UDP")
        top_src = tw.srcs.most_common(1)[0][0] if tw.srcs else None
        score = 88 + min(10.0, 2.0 * math.log2(max(1.0, total / self.ddos_threshold)))
        return Signal("DDOS_INDICATOR", score, key=f"ddos:{dst}",
                      detail=f"{pps:.0f} packets/s ({kind} flood) from {n_src} source"
                             f"{'s' if n_src != 1 else ''}",
                      src=top_src, dst=dst, data={"pps": round(pps, 1), "sources": n_src, "kind": kind})

    def _beacon_signal(self, pb: _PairBeacon, src: str, dst: str, need: Optional[int] = None) -> Optional[Signal]:
        need = self.beacon_min if need is None else need
        ev = pb.events
        if len(ev) < need + 1:
            return None
        times = list(ev)[-(min(len(ev), 16)):]
        iv = [b - a for a, b in zip(times, times[1:])]
        if len(iv) < need:
            return None
        mean = sum(iv) / len(iv)
        if mean < self.beacon_min_interval or mean > 3600:
            return None
        sd = math.sqrt(sum((x - mean) ** 2 for x in iv) / len(iv))
        cv = sd / mean
        limit = self.beacon_max_cv if len(iv) >= 10 else self.beacon_strict_cv
        if cv >= limit or (max(iv) - min(iv)) / mean > self.beacon_max_spread:
            return None
        score = 78 + (6 if cv < 0.05 else 0) + (4 if len(iv) >= 10 else 0)
        return Signal("C2_BEACONING", score, key=f"beacon:{src}:{dst}",
                      detail=f"{len(iv)} check-ins every {mean:.1f}s ±{cv * 100:.0f}%",
                      data={"interval": round(mean, 2), "cv": round(cv, 3), "count": len(iv) + 1})

    # ------------------------------------------------------------------
    def profile(self, ip: str) -> Optional[_Profile]:
        return self._profiles.get(ip)

    def unique_ports(self, ip: str) -> int:
        p = self._profiles.get(ip)
        return len(p.ports) if p else 0

    def get_profiles(self) -> list[dict]:
        now = time.time()
        with self._lock:
            profs = list(self._profiles.values())
        out = [{
            "ip": p.ip, "packet_count": p.packets, "byte_count": p.bytes,
            "unique_ports": len(p.ports), "unique_dsts": len(p.dsts),
            "first_seen": p.first_seen, "last_seen": p.last_seen,
            "pps": round(p.current_rate(now), 2),
        } for p in profs]
        out.sort(key=lambda d: d["packet_count"], reverse=True)
        return out[:500]

    def cleanup(self, now: Optional[float] = None, max_age: float = 3600) -> int:
        now = now or time.time()
        removed = 0
        with self._lock:
            for store, age in ((self._vscan, self.scan_window * 2), (self._hscan, self.scan_window * 2),
                               (self._telnet, 120), (self._brute, self.brute_window * 2),
                               (self._brute_fail, self.brute_window * 10), (self._ddos, self.ddos_window * 2),
                               (self._beacon, 1800)):
                stale = [k for k, w in store.items() if now - w.last > age]
                for k in stale:
                    del store[k]
                removed += len(stale)
            stale = [k for k, t in self._flows.items() if now - t > 120]
            for k in stale:
                del self._flows[k]
            stale = [k for k, p in self._profiles.items() if now - p.last_seen > max_age]
            for k in stale:
                del self._profiles[k]
            excess = len(self._profiles) - self.max_profiles
            if excess > 0:          # keep the busiest / most recent hosts
                victims = sorted(self._profiles.values(), key=lambda p: (p.last_seen, p.packets))[:excess]
                for p in victims:
                    del self._profiles[p.ip]
                removed += excess
        return removed
