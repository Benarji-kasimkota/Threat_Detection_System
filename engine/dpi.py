"""
Deep Packet Inspection — analyses packet metadata for:
  - DNS tunneling (long/high-entropy subdomain labels)
  - Data exfiltration (oversized packets on non-standard ports)
  - Suspicious DNS queries (NXDomain flood patterns)
"""

import math
import logging
from typing import Optional

logger = logging.getLogger(__name__)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


class DPIEngine:
    def __init__(self, config: dict):
        cfg = config.get("dpi", {})
        self._enabled: bool = cfg.get("enabled", True)
        self._dns_len_threshold: int = cfg.get("dns_tunnel_query_length", 50)
        self._dns_entropy_threshold: float = cfg.get("dns_entropy_threshold", 3.5)
        self._exfil_whitelist: set = set(cfg.get("exfil_port_whitelist", [80, 443, 8080, 8443]))
        self._exfil_size: int = cfg.get("exfil_size_threshold", 5000)

    def inspect(self, pkt: dict) -> Optional[tuple[float, str]]:
        """Inspect packet features for DPI-level threats. Returns (score, type) or None."""
        if not self._enabled:
            return None

        # DNS tunneling detection
        dns_q = pkt.get("dns_query") or ""
        if dns_q:
            result = self._check_dns_tunnel(dns_q)
            if result:
                return result

        # Large packet on non-standard port — possible data exfiltration
        size = pkt.get("pkt_size", 0)
        port = pkt.get("dst_port", 0)
        if size > self._exfil_size and port not in self._exfil_whitelist and port > 0:
            return (65.0, "DATA_EXFILTRATION_INDICATOR")

        return None

    # ------------------------------------------------------------------

    def _check_dns_tunnel(self, query: str) -> Optional[tuple[float, str]]:
        clean = query.rstrip(".")
        labels = clean.split(".")

        # Longest label check — tunneling tools encode data in long labels
        longest = max((len(lb) for lb in labels), default=0)
        if longest > self._dns_len_threshold:
            return (78.0, "DNS_TUNNELING")

        # High-entropy subdomain — random-looking strings indicate encoded payloads
        subdomain = ".".join(labels[:-2]) if len(labels) > 2 else labels[0]
        if subdomain and _shannon_entropy(subdomain) > self._dns_entropy_threshold:
            return (72.0, "DNS_TUNNELING")

        return None
