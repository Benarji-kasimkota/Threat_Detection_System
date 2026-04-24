"""
GeoIP lookup using MaxMind GeoLite2-City database.
Gracefully degrades to empty results if the .mmdb file is not present.

To enable: download GeoLite2-City.mmdb from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
and place it at data/GeoLite2-City.mmdb  (free registration required).
"""

import logging
from functools import lru_cache
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_PRIVATE_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                     "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
                     "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
                     "127.", "::1", "fe80:")


def _is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in _PRIVATE_PREFIXES)


class GeoIPLookup:
    def __init__(self, config: dict):
        geo_cfg = config.get("geoip", {})
        self._enabled = geo_cfg.get("enabled", True)
        self._reader = None

        if not self._enabled:
            return

        db_path = Path(geo_cfg.get("db_path", "data/GeoLite2-City.mmdb"))
        try:
            import geoip2.database
            if db_path.exists():
                self._reader = geoip2.database.Reader(str(db_path))
                logger.info("GeoIP database loaded from %s", db_path)
            else:
                logger.warning(
                    "GeoIP database not found at %s — GeoIP disabled. "
                    "Download free DB from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data",
                    db_path,
                )
        except ImportError:
            logger.warning("geoip2 package not installed — GeoIP disabled.")

    @property
    def available(self) -> bool:
        return self._reader is not None

    def lookup(self, ip: str) -> dict:
        """Return geo info dict for an IP. Returns {} for private IPs or on any failure."""
        if not self._reader or _is_private(ip):
            return {}
        try:
            resp = self._reader.city(ip)
            return {
                "country": resp.country.name or "",
                "country_iso": resp.country.iso_code or "",
                "city": resp.city.name or "",
                "lat": resp.location.latitude,
                "lon": resp.location.longitude,
            }
        except Exception:
            return {}
