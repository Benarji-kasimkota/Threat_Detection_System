"""
GeoIP lookup using MaxMind GeoLite2-City database.
Gracefully degrades to empty results if the .mmdb file is not present.

To enable: download GeoLite2-City.mmdb from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
and place it at data/GeoLite2-City.mmdb  (free registration required).
"""

import ipaddress
import logging
from functools import lru_cache
from pathlib import Path
from typing import Optional

from engine.netutil import resolve_path

logger = logging.getLogger(__name__)

def _is_private(ip: str) -> bool:
    """True for anything that is not a globally routable address (RFC1918,
    loopback, link-local, CGNAT, documentation ranges, multicast ...)."""
    try:
        return not ipaddress.ip_address(ip).is_global
    except ValueError:
        return True


class GeoIPLookup:
    def __init__(self, config: dict):
        geo_cfg = config.get("geoip", {})
        self._enabled = geo_cfg.get("enabled", True)
        self._reader = None

        if not self._enabled:
            return

        db_path = Path(resolve_path(geo_cfg.get("db_path", "data/GeoLite2-City.mmdb")))
        try:
            import geoip2.database
            if db_path.exists():
                self._reader = geoip2.database.Reader(str(db_path))
                logger.info("GeoIP database loaded from %s", db_path)
            else:
                logger.info(
                    "GeoIP database not found at %s — GeoIP disabled. "
                    "Download free DB from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data",
                    db_path,
                )
        except ImportError:
            logger.info("geoip2 package not installed — GeoIP disabled.")

    @property
    def available(self) -> bool:
        return self._reader is not None

    def lookup(self, ip: str) -> dict:
        """Return geo info dict for an IP. Returns {} for private IPs or on any failure."""
        if not self._reader or not ip or _is_private(ip):
            return {}
        return dict(self._cached(ip))

    @lru_cache(maxsize=4096)
    def _cached(self, ip: str) -> tuple:
        try:
            resp = self._reader.city(ip)
            return tuple({
                "country": resp.country.name or "",
                "country_iso": resp.country.iso_code or "",
                "city": resp.city.name or "",
                "lat": resp.location.latitude,
                "lon": resp.location.longitude,
            }.items())
        except Exception:
            return ()
