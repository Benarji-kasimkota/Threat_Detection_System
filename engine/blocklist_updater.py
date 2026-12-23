"""
Blocklist Auto-Updater — fetches public threat feeds in the background and
merges them into the live Blocklist.

Feeds (free, no API key):
  - Feodo Tracker : botnet C2 IPs
  - Spamhaus DROP : hijacked / criminal IP ranges (CIDR)
  - URLhaus       : malware URLs — only URLs whose host is a bare IP address
                    become IP blocks. URL *hostnames* are not turned into domain
                    blocks: most are compromised sites or shared hosting (GitHub,
                    Discord, Google Drive, Dropbox, S3, CloudFront …) where one bad
                    URL does not make the whole domain malicious. Domain blocks from
                    any feed also skip the built-in shared-hosting allowlist
                    (engine.blocklist.SHARED_HOSTING_DOMAINS).

Network failures are expected (offline homes, sandboxes, captive portals):
they are logged at INFO/DEBUG and never raise, never block startup.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from typing import Callable, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

_FEEDS = {
    "feodo_tracker": {"url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "kind": "ip", "comment": "#"},
    "spamhaus_drop": {"url": "https://www.spamhaus.org/drop/drop.txt", "kind": "cidr", "comment": ";"},
    "urlhaus": {"url": "https://urlhaus.abuse.ch/downloads/text_online/", "kind": "url", "comment": "#"},
}


class BlocklistUpdater:
    def __init__(self, config: dict, blocklist, on_update: Optional[Callable[[dict], None]] = None):
        cfg = config.get("blocklist", {}) or {}
        self._enabled: bool = bool(cfg.get("auto_update", True))
        self._interval: int = max(60, int(cfg.get("refresh_interval_seconds", 3600)))
        self._initial_delay: float = float(cfg.get("initial_delay_seconds", 5))
        self._timeout: float = float(cfg.get("timeout_seconds", 10))
        feeds = cfg.get("feeds")
        self._feeds = {k: v for k, v in _FEEDS.items() if not feeds or k in feeds}
        self._bl = blocklist
        self._on_update = on_update
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._stats = {"enabled": self._enabled, "last_update": None, "last_attempt": None,
                       "total_added": 0, "feeds": {}}

    def start(self) -> None:
        if not self._enabled:
            logger.info("Blocklist auto-update disabled")
            return
        self._thread = threading.Thread(target=self._loop, daemon=True, name="BlocklistUpdater")
        self._thread.start()
        logger.info("BlocklistUpdater started (refresh every %ds)", self._interval)

    def stop(self) -> None:
        self._stop.set()

    def join(self, timeout: float = 2.0) -> None:
        if self._thread:
            self._thread.join(timeout)

    def get_stats(self) -> dict:
        s = dict(self._stats)
        s["feeds"] = dict(self._stats["feeds"])
        s.update(self._bl.stats())
        s["total_ips"] = s["ips"] + s["networks"]
        s["total_domains"] = s["domains"]
        return s

    # ------------------------------------------------------------------
    def _loop(self) -> None:
        if self._stop.wait(self._initial_delay):
            return
        while not self._stop.is_set():
            self.fetch_all()
            if self._stop.wait(self._interval):
                return

    def fetch_all(self) -> int:
        try:
            import requests  # noqa: F401
        except Exception:  # pragma: no cover
            logger.info("requests not available — blocklist feeds skipped")
            return 0
        added = 0
        ok_any = False
        self._stats["last_attempt"] = time.time()
        for name, feed in self._feeds.items():
            if self._stop.is_set():
                break
            try:
                n = self._fetch(feed)
                added += n
                ok_any = True
                self._bl.note_source(name, n)
                self._stats["feeds"][name] = {"ok": True, "added": n, "ts": time.time()}
            except Exception as exc:
                self._stats["feeds"][name] = {"ok": False, "error": type(exc).__name__, "ts": time.time()}
                logger.info("Blocklist feed '%s' unavailable (%s)", name, type(exc).__name__)
                logger.debug("Feed '%s' error detail: %s", name, exc)
        if ok_any:
            self._stats["last_update"] = time.time()
        self._stats["total_added"] += added
        if self._on_update:
            try:
                self._on_update({"added": added, "ok": ok_any, "feeds": dict(self._stats["feeds"])})
            except Exception:
                logger.debug("blocklist on_update callback failed", exc_info=True)
        return added

    def _fetch(self, feed: dict) -> int:
        import requests
        resp = requests.get(feed["url"], timeout=self._timeout)
        resp.raise_for_status()
        added = 0
        comment = feed["comment"]
        for raw in resp.text.splitlines():
            line = raw.split(comment)[0].strip()
            if not line:
                continue
            kind = feed["kind"]
            if kind == "ip":
                added += self._bl.add_ip(line)
            elif kind == "cidr":
                added += self._bl.add_network(line.split(";")[0].strip())
            elif kind == "url":
                try:
                    host = urlparse(line).hostname
                except ValueError:
                    continue
                if not host:
                    continue
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    continue            # a hostname: never a domain block (see module docstring)
                added += self._bl.add_ip(host)
            elif kind == "domain":
                added += self._bl.add_domain(line)   # shared-hosting domains are refused
        return added
