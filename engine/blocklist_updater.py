"""
Blocklist Auto-Updater — fetches fresh threat intel from public feeds
and merges new entries into the live blocked_ips / blocked_domains sets.

Feeds used (all free, no API key required):
  - Feodo Tracker      : botnet C2 IPs
  - Spamhaus DROP      : known bad IP ranges
  - URLhaus online     : active malware-hosting URLs
"""

import ipaddress
import logging
import threading
import time
from typing import Optional
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)

_FEEDS = {
    "feodo_tracker": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "kind": "ip",
        "comment": "#",
    },
    "spamhaus_drop": {
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "kind": "cidr",
        "comment": ";",
    },
    "urlhaus": {
        "url": "https://urlhaus.abuse.ch/downloads/text_online/",
        "kind": "url",
        "comment": "#",
    },
}


class BlocklistUpdater:
    def __init__(self, config: dict, blocked_ips: set, blocked_domains: set):
        cfg = config.get("blocklist", {})
        self._enabled: bool = cfg.get("auto_update", True)
        self._interval: int = cfg.get("refresh_interval_seconds", 3600)
        self._ips = blocked_ips
        self._domains = blocked_domains
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._stats = {"last_update": None, "total_added": 0}

    def start(self) -> None:
        if not self._enabled:
            logger.info("Blocklist auto-update disabled")
            return
        self._running = True
        # First fetch in background so startup isn't delayed
        threading.Thread(target=self._fetch_all, daemon=True, name="BlocklistInit").start()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="BlocklistUpdater")
        self._thread.start()
        logger.info("BlocklistUpdater started (refresh every %ds)", self._interval)

    def stop(self) -> None:
        self._running = False

    def get_stats(self) -> dict:
        return {**self._stats, "total_ips": len(self._ips), "total_domains": len(self._domains)}

    # ------------------------------------------------------------------

    def _loop(self) -> None:
        while self._running:
            time.sleep(self._interval)
            if self._running:
                self._fetch_all()

    def _fetch_all(self) -> None:
        added = 0
        for name, feed in _FEEDS.items():
            try:
                added += self._fetch(name, feed)
            except Exception as exc:
                logger.warning("Feed '%s' fetch failed: %s", name, exc)
        self._stats["last_update"] = time.time()
        self._stats["total_added"] += added
        if added:
            logger.info(
                "Blocklist refreshed: +%d new entries (total %d IPs, %d domains)",
                added, len(self._ips), len(self._domains),
            )

    def _fetch(self, name: str, feed: dict) -> int:
        resp = requests.get(feed["url"], timeout=15)
        resp.raise_for_status()
        added = 0
        comment = feed["comment"]

        for raw in resp.text.splitlines():
            line = raw.split(comment)[0].strip()
            if not line:
                continue

            if feed["kind"] == "ip":
                try:
                    ipaddress.ip_address(line)
                    if line not in self._ips:
                        self._ips.add(line)
                        added += 1
                except ValueError:
                    pass

            elif feed["kind"] == "cidr":
                cidr = line.split(";")[0].strip()
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    ip_str = str(net.network_address)
                    if ip_str not in self._ips:
                        self._ips.add(ip_str)
                        added += 1
                except ValueError:
                    pass

            elif feed["kind"] == "url":
                try:
                    host = urlparse(line).hostname
                    if not host:
                        continue
                    try:
                        ipaddress.ip_address(host)
                        if host not in self._ips:
                            self._ips.add(host)
                            added += 1
                    except ValueError:
                        low = host.lower()
                        if low not in self._domains:
                            self._domains.add(low)
                            added += 1
                except Exception:
                    pass

        return added
