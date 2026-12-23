"""
Blocklist — known-bad IPs, CIDR ranges and domains.

* Exact IPs live in a set.
* CIDR ranges (e.g. Spamhaus DROP) are stored per prefix length as a set of
  integer network addresses, so a membership check costs one mask + one set
  lookup per distinct prefix length (typically < 10).
* Domains match exactly or on a label boundary: "evil.com" matches
  "evil.com" and "a.evil.com" but NOT "notevil.com".
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from typing import Optional

logger = logging.getLogger(__name__)

# Shared hosting / CDN / file-sharing domains. Malware is often *hosted* on them (a
# GitHub release, a Discord attachment, a Drive link), so URL feeds list them — but
# blocking the whole domain would flag every home on the planet. Feed and intel
# entries for these (or their subdomains) never become domain blocks. A domain in
# the local blocklist file is the user's explicit choice and is still honoured.
SHARED_HOSTING_DOMAINS = frozenset({
    "github.com", "githubusercontent.com", "github.io", "githubassets.com", "gitlab.com", "bitbucket.org",
    "discord.com", "discordapp.com", "discordapp.net", "discord.gg", "cdn.discordapp.com",
    "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "drive.google.com",
    "docs.google.com", "sites.google.com", "storage.googleapis.com", "firebasestorage.googleapis.com",
    "dropbox.com", "dropboxusercontent.com", "onedrive.live.com", "1drv.ms", "live.com", "sharepoint.com",
    "microsoft.com", "windows.net", "azureedge.net", "blob.core.windows.net",
    "amazonaws.com", "cloudfront.net", "s3.amazonaws.com", "akamaihd.net", "akamaized.net",
    "cloudflare.com", "pages.dev", "workers.dev", "r2.dev", "fastly.net", "herokuapp.com", "netlify.app",
    "vercel.app", "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net",
    "mediafire.com", "mega.nz", "wetransfer.com", "transfer.sh", "pastebin.com", "telegram.org", "t.me",
    "apple.com", "icloud.com", "facebook.com", "fbcdn.net", "twitter.com", "x.com", "youtube.com",
    "wordpress.com", "blogspot.com", "weebly.com", "wixsite.com", "000webhostapp.com", "ngrok.io",
    "ngrok-free.app", "duckdns.org", "no-ip.com", "ddns.net",
})


def is_shared_hosting(domain: Optional[str]) -> bool:
    """True if `domain` is (or is a subdomain of) a shared-hosting / CDN domain."""
    if not domain:
        return False
    d = str(domain).strip().lower().rstrip(".")
    labels = d.split(".")
    for i in range(len(labels) - 1):
        if ".".join(labels[i:]) in SHARED_HOSTING_DOMAINS:
            return True
    return False


class Blocklist:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ips: set[str] = set()
        self._nets4: dict[int, set[int]] = {}
        self._nets6: list[ipaddress.IPv6Network] = []
        self._domains: set[str] = set()
        self._cache: dict[str, Optional[str]] = {}
        self._sources: dict[str, int] = {}

    # ------------------------------------------------------------------ add
    def add_ip(self, ip: str) -> bool:
        ip = ip.strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return False
        with self._lock:
            if ip in self._ips:
                return False
            self._ips.add(ip)
            self._cache.clear()
        return True

    def add_network(self, cidr: str) -> bool:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            return False
        if net.num_addresses == 1:
            return self.add_ip(str(net.network_address))
        with self._lock:
            if net.version == 4:
                bucket = self._nets4.setdefault(net.prefixlen, set())
                key = int(net.network_address)
                if key in bucket:
                    return False
                bucket.add(key)
            else:
                if net in self._nets6:
                    return False
                self._nets6.append(net)
            self._cache.clear()
        return True

    def add_domain(self, domain: str, allow_shared: bool = False) -> bool:
        """Add a domain block. Shared-hosting / CDN domains are refused unless
        allow_shared=True (used for the user's own blocklist file)."""
        d = domain.strip().lower().rstrip(".")
        if d.startswith("*."):
            d = d[2:]
        if not d or " " in d:
            return False
        if not allow_shared and is_shared_hosting(d):
            logger.debug("Not blocking shared-hosting domain %s", d)
            return False
        with self._lock:
            if d in self._domains:
                return False
            self._domains.add(d)
        return True

    def add_entry(self, line: str, allow_shared: bool = False) -> bool:
        """Add an IP, CIDR or domain from one text line."""
        line = line.strip()
        if not line:
            return False
        if "/" in line:
            return self.add_network(line)
        try:
            ipaddress.ip_address(line)
            return self.add_ip(line)
        except ValueError:
            return self.add_domain(line, allow_shared=allow_shared)

    def load_file(self, path: str) -> int:
        added = 0
        try:
            with open(path, encoding="utf-8") as fh:
                for raw in fh:
                    line = raw.split("#", 1)[0].split(";", 1)[0].strip()
                    if line and self.add_entry(line, allow_shared=True):
                        added += 1
        except FileNotFoundError:
            logger.warning("Blocklist not found at %s", path)
        self._sources["local_file"] = added
        logger.info("Blocklist loaded from %s: %s", path, self.stats())
        return added

    def note_source(self, name: str, added: int) -> None:
        self._sources[name] = self._sources.get(name, 0) + added

    # ---------------------------------------------------------------- query
    def match_ip(self, ip: Optional[str]) -> Optional[str]:
        """Return the matching entry (IP or CIDR string) or None."""
        if not ip:
            return None
        cache = self._cache
        if ip in cache:
            return cache[ip]
        hit: Optional[str] = None
        if ip in self._ips:
            hit = ip
        else:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                addr = None
            if addr is not None:
                if addr.version == 4:
                    val = int(addr)
                    for plen, bucket in list(self._nets4.items()):
                        masked = val & ((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF)
                        if masked in bucket:
                            hit = f"{ipaddress.IPv4Address(masked)}/{plen}"
                            break
                else:
                    for net in self._nets6:
                        if addr in net:
                            hit = str(net)
                            break
        if len(cache) > 50_000:
            cache.clear()
        cache[ip] = hit
        return hit

    def match_domain(self, qname: Optional[str]) -> Optional[str]:
        if not qname or not self._domains:
            return None
        q = qname.lower().rstrip(".")
        labels = q.split(".")
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self._domains:
                return cand
        return None

    def contains_ip(self, ip: str) -> bool:
        return self.match_ip(ip) is not None

    # ------------------------------------------------------------- stats
    @property
    def size(self) -> int:
        return len(self._ips) + sum(len(b) for b in self._nets4.values()) + len(self._nets6)

    def stats(self) -> dict:
        return {
            "ips": len(self._ips),
            "networks": sum(len(b) for b in self._nets4.values()) + len(self._nets6),
            "domains": len(self._domains),
            "sources": dict(self._sources),
        }

    # Legacy accessors (old code passed the raw sets around)
    @property
    def ips(self) -> set[str]:
        return self._ips

    @property
    def domains(self) -> set[str]:
        return self._domains
