"""
Deep Packet Inspection (metadata level):

DNS_TUNNELING      single query with a very long label (> dns_tunnel_query_length),
                   or many distinct long / high-entropy subdomains under one base
                   domain from one client in 60 s (volume rule, higher score).
DATA_EXFILTRATION  outbound bytes from a LAN host to one internet host over a
                   window (`exfil_bytes_threshold` in `exfil_window` seconds),
                   strongly asymmetric (sent ≥ 5× received).
                   Contributing signal (55, never alerts alone): one outbound packet
                   larger than `exfil_size_threshold` bytes (default 5000) to a port
                   that is not in `exfil_port_whitelist` (default 80, 443, 8080, 8443) —
                   bulk data on an odd port. Jumbo / offloaded frames on web ports are
                   normal and ignored.
"""

from __future__ import annotations

import math
import threading
from collections import deque
from typing import Optional

from engine.behavioral import DistinctWindow
from engine.signals import Signal


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


shannon_entropy = _shannon_entropy

_TWO_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu"}


def base_domain(q: str) -> str:
    labels = q.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _TWO_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class _ByteWindow:
    __slots__ = ("window", "q", "total", "last")

    def __init__(self, window: float):
        self.window = window
        self.q: deque = deque()
        self.total = 0
        self.last = 0.0

    def add(self, ts: float, n: int) -> int:
        self.q.append((ts, n))
        self.total += n
        self.last = ts
        lim = ts - self.window
        q = self.q
        while q and q[0][0] < lim:
            self.total -= q.popleft()[1]
        return self.total

    def value(self, now: float) -> int:
        lim = now - self.window
        q = self.q
        while q and q[0][0] < lim:
            self.total -= q.popleft()[1]
        return self.total


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


class DPIEngine:
    def __init__(self, config: dict, net=None):
        cfg = config.get("dpi", {}) or {}
        self.net = net
        self._enabled: bool = bool(cfg.get("enabled", True))
        self._dns_len_threshold: int = int(cfg.get("dns_tunnel_query_length", 50))
        self._dns_entropy_threshold: float = float(cfg.get("dns_entropy_threshold", 3.5))
        self._dns_volume: int = int(cfg.get("dns_tunnel_volume_threshold", 15))
        self._exfil_bytes: int = int(cfg.get("exfil_bytes_threshold", 25_000_000))
        self._exfil_window: float = float(cfg.get("exfil_window", 120))
        self._exfil_ratio: float = float(cfg.get("exfil_ratio", 5.0))
        self._exfil_allow = set(cfg.get("exfil_allowlist", []) or [])
        self._exfil_size: int = int(cfg.get("exfil_size_threshold", 5000) or 0)
        self._exfil_ports = {int(p) for p in (cfg.get("exfil_port_whitelist", [80, 443, 8080, 8443]) or [])}
        self._max_keys = int(cfg.get("max_tracked_keys", 20000))
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self._dns: dict[tuple, DistinctWindow] = {}
        self._out: dict[tuple, _ByteWindow] = {}
        self._in: dict[tuple, _ByteWindow] = {}

    def inspect(self, pkt: dict, ts: float, direction: str) -> list[Signal]:
        if not self._enabled:
            return []
        sigs: list[Signal] = []
        dns_q = pkt.get("dns_query")
        if dns_q and int(pkt.get("src_port") or 0) != 53:
            sigs.extend(self._check_dns(pkt.get("src_ip") or "", str(dns_q), ts))
        size = int(pkt.get("pkt_size") or 0)
        if direction == "outbound" and size:
            src, dst = pkt.get("src_ip"), pkt.get("dst_ip")
            if dst in self._exfil_allow:
                return sigs
            dport = int(pkt.get("dst_port") or 0)
            if self._exfil_size and size > self._exfil_size and dport and dport not in self._exfil_ports:
                sigs.append(Signal("DATA_EXFILTRATION", 55, key=f"exfil:{src}:{dst}",
                                   detail=f"{_fmt_bytes(size)} packet to port {dport} (not a web port)",
                                   data={"pkt_size": size, "dst_port": dport}))
            with self._lock:
                key = (src, dst)
                bw = self._out.get(key)
                if bw is None:
                    bw = self._out[key] = _ByteWindow(self._exfil_window)
                out = bw.add(ts, size)
                if out >= self._exfil_bytes:
                    rw = self._in.get(key)
                    inb = rw.value(ts) if rw else 0
                    if out >= self._exfil_ratio * max(1, inb):
                        score = 82 + min(12.0, 4.0 * math.log2(out / self._exfil_bytes))
                        sigs.append(Signal("DATA_EXFILTRATION", score, key=f"exfil:{src}:{dst}",
                                           detail=f"{_fmt_bytes(out)} sent in {self._exfil_window:.0f}s, "
                                                  f"{_fmt_bytes(inb)} received",
                                           data={"bytes_out": out, "bytes_in": inb}))
        elif direction == "inbound" and size:
            key = (pkt.get("dst_ip"), pkt.get("src_ip"))
            with self._lock:
                rw = self._in.get(key)
                if rw is None:
                    if len(self._in) >= self._max_keys:
                        return sigs
                    rw = self._in[key] = _ByteWindow(self._exfil_window)
                rw.add(ts, size)
        return sigs

    def _check_dns(self, src: str, query: str, ts: float) -> list[Signal]:
        clean = query.lower().rstrip(".")
        labels = clean.split(".")
        if len(labels) < 2:
            return []
        base = base_domain(clean)
        sub = clean[: -len(base)].rstrip(".") if len(clean) > len(base) else ""
        longest = max((len(lb) for lb in labels), default=0)
        sigs: list[Signal] = []
        sub_compact = sub.replace(".", "")
        ent = _shannon_entropy(sub_compact) if len(sub_compact) >= 16 else 0.0
        suspicious = longest > 30 or (len(sub_compact) >= 24 and ent > self._dns_entropy_threshold)
        if longest > self._dns_len_threshold:
            sigs.append(Signal("DNS_TUNNELING", 72, key=f"dns:{src}:{base}",
                               detail=f"{longest}-character label in a query for {base}"))
        elif ent > self._dns_entropy_threshold + 0.3 and len(sub_compact) >= 24:
            sigs.append(Signal("DNS_TUNNELING", 60, key=f"dns:{src}:{base}",
                               detail=f"high-entropy subdomain under {base}"))
        if suspicious:
            with self._lock:
                key = (src, base)
                w = self._dns.get(key)
                if w is None:
                    w = self._dns[key] = DistinctWindow(60.0)
                n = w.add(ts, sub)
            if n >= self._dns_volume:
                sigs.append(Signal("DNS_TUNNELING", 86 + min(8.0, (n - self._dns_volume) / 5.0),
                                   key=f"dns:{src}:{base}",
                                   detail=f"{n} encoded-looking subdomains of {base} in 60s",
                                   data={"base": base, "unique": n}))
        return sigs

    def cleanup(self, now: float) -> None:
        with self._lock:
            for store, age in ((self._dns, 120), (self._out, self._exfil_window * 2), (self._in, self._exfil_window * 2)):
                for k in [k for k, w in store.items() if now - w.last > age]:
                    del store[k]
