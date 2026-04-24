"""
Threat Intelligence module — queries VirusTotal and abuse.ch URLhaus,
caches results locally to minimize repeated API calls.
"""

import time
import logging
import hashlib
import requests
from typing import Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class ThreatVerdict:
    indicator: str          # IP or domain checked
    is_malicious: bool
    confidence: float       # 0.0 – 1.0
    source: str             # "virustotal", "urlhaus", "cache", "clean"
    details: dict = field(default_factory=dict)
    checked_at: float = field(default_factory=time.time)


class ThreatIntelCache:
    """Simple in-memory TTL cache."""

    def __init__(self, ttl_seconds: int = 3600):
        self._store: dict[str, tuple[ThreatVerdict, float]] = {}
        self._ttl = ttl_seconds

    def get(self, key: str) -> Optional[ThreatVerdict]:
        entry = self._store.get(key)
        if entry is None:
            return None
        verdict, stored_at = entry
        if time.time() - stored_at > self._ttl:
            del self._store[key]
            return None
        return verdict

    def set(self, key: str, verdict: ThreatVerdict) -> None:
        self._store[key] = (verdict, time.time())

    def size(self) -> int:
        return len(self._store)


class VirusTotalClient:
    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str, cache_ttl: int = 3600):
        self._api_key = api_key
        self._cache = ThreatIntelCache(ttl_seconds=cache_ttl)
        self._headers = {"x-apikey": api_key}

    def _get(self, endpoint: str) -> Optional[dict]:
        try:
            resp = requests.get(
                f"{self.BASE_URL}{endpoint}",
                headers=self._headers,
                timeout=10,
            )
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            logger.warning("VirusTotal request failed: %s", exc)
            return None

    def check_ip(self, ip: str) -> ThreatVerdict:
        cached = self._cache.get(f"vt:ip:{ip}")
        if cached:
            return cached

        data = self._get(f"/ip_addresses/{ip}")
        if data is None:
            return ThreatVerdict(ip, False, 0.0, "virustotal_error")

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) or 1
        confidence = malicious / total

        verdict = ThreatVerdict(
            indicator=ip,
            is_malicious=malicious > 0,
            confidence=confidence,
            source="virustotal",
            details={"stats": stats, "country": data.get("data", {}).get("attributes", {}).get("country", "")},
        )
        self._cache.set(f"vt:ip:{ip}", verdict)
        return verdict

    def check_domain(self, domain: str) -> ThreatVerdict:
        cached = self._cache.get(f"vt:domain:{domain}")
        if cached:
            return cached

        data = self._get(f"/domains/{domain}")
        if data is None:
            return ThreatVerdict(domain, False, 0.0, "virustotal_error")

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) or 1
        confidence = malicious / total

        verdict = ThreatVerdict(
            indicator=domain,
            is_malicious=malicious > 0,
            confidence=confidence,
            source="virustotal",
            details={"stats": stats},
        )
        self._cache.set(f"vt:domain:{domain}", verdict)
        return verdict


class URLhausClient:
    API_URL = "https://urlhaus-api.abuse.ch/v1"

    def __init__(self, cache_ttl: int = 1800):
        self._cache = ThreatIntelCache(ttl_seconds=cache_ttl)

    def _post(self, endpoint: str, payload: dict) -> Optional[dict]:
        try:
            resp = requests.post(
                f"{self.API_URL}{endpoint}/",
                data=payload,
                timeout=10,
            )
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            logger.warning("URLhaus request failed: %s", exc)
            return None

    def check_host(self, host: str) -> ThreatVerdict:
        cache_key = f"urlhaus:host:{host}"
        cached = self._cache.get(cache_key)
        if cached:
            return cached

        data = self._post("/host", {"host": host})
        if data is None:
            return ThreatVerdict(host, False, 0.0, "urlhaus_error")

        query_status = data.get("query_status", "no_results")
        is_malicious = query_status == "is_host"
        urls_count = len(data.get("urls", []))
        confidence = min(1.0, urls_count / 5.0) if is_malicious else 0.0

        verdict = ThreatVerdict(
            indicator=host,
            is_malicious=is_malicious,
            confidence=confidence,
            source="urlhaus",
            details={"query_status": query_status, "urls_count": urls_count},
        )
        self._cache.set(cache_key, verdict)
        return verdict

    def check_url(self, url: str) -> ThreatVerdict:
        url_hash = hashlib.md5(url.encode()).hexdigest()
        cache_key = f"urlhaus:url:{url_hash}"
        cached = self._cache.get(cache_key)
        if cached:
            return cached

        data = self._post("/url", {"url": url})
        if data is None:
            return ThreatVerdict(url, False, 0.0, "urlhaus_error")

        query_status = data.get("query_status", "no_results")
        url_status = data.get("url_status", "")
        is_malicious = query_status == "is_listed" and url_status in ("online", "unknown")
        confidence = 0.9 if is_malicious else 0.0

        verdict = ThreatVerdict(
            indicator=url,
            is_malicious=is_malicious,
            confidence=confidence,
            source="urlhaus",
            details={"query_status": query_status, "url_status": url_status},
        )
        self._cache.set(cache_key, verdict)
        return verdict


class ThreatIntelService:
    """Unified facade that queries multiple intel sources."""

    def __init__(self, config: dict):
        vt_cfg = config.get("virustotal", {})
        uh_cfg = config.get("urlhaus", {})

        self._vt_enabled = vt_cfg.get("enabled", False)
        self._vt: Optional[VirusTotalClient] = None
        if self._vt_enabled:
            api_key = vt_cfg.get("api_key", "")
            if api_key and api_key != "YOUR_VIRUSTOTAL_API_KEY":
                self._vt = VirusTotalClient(api_key, cache_ttl=vt_cfg.get("cache_ttl_seconds", 3600))
            else:
                logger.warning("VirusTotal enabled but no valid API key configured.")
                self._vt_enabled = False

        self._urlhaus = URLhausClient(cache_ttl=uh_cfg.get("cache_ttl_seconds", 1800))

    def check_indicator(self, indicator: str, kind: str = "ip") -> ThreatVerdict:
        """Check an IP or domain across all configured sources.

        Returns the most severe verdict found.
        """
        verdicts: list[ThreatVerdict] = []

        if self._vt_enabled and self._vt:
            try:
                if kind == "ip":
                    verdicts.append(self._vt.check_ip(indicator))
                else:
                    verdicts.append(self._vt.check_domain(indicator))
            except Exception as exc:
                logger.error("VirusTotal check error: %s", exc)

        try:
            verdicts.append(self._urlhaus.check_host(indicator))
        except Exception as exc:
            logger.error("URLhaus check error: %s", exc)

        malicious = [v for v in verdicts if v.is_malicious]
        if malicious:
            best = max(malicious, key=lambda v: v.confidence)
            return best

        if verdicts:
            return ThreatVerdict(indicator, False, 0.0, "clean")

        return ThreatVerdict(indicator, False, 0.0, "no_data")
