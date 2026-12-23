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
            logger.info("VirusTotal request failed: %s", exc)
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
            logger.info("URLhaus request failed: %s", exc)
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
        # URLhaus host lookups are opt-in (urlhaus.lookup_enabled); never per packet.
        self._urlhaus_enabled = bool(uh_cfg.get("lookup_enabled", False))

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

        if self._urlhaus_enabled:
            try:
                verdicts.append(self._urlhaus.check_host(indicator))
            except Exception as exc:
                logger.info("URLhaus check error: %s", exc)

        malicious = [v for v in verdicts if v.is_malicious]
        if malicious:
            best = max(malicious, key=lambda v: v.confidence)
            return best

        if verdicts:
            return ThreatVerdict(indicator, False, 0.0, "clean")

        return ThreatVerdict(indicator, False, 0.0, "no_data")


# ---------------------------------------------------------------------------
# Background (non-blocking) intel lookups for the engine
# ---------------------------------------------------------------------------

import queue as _queue
import threading as _threading


class AsyncIntel:
    """Optional, off by default. Queues external IPs (and, if
    `urlhaus.lookup_enabled`, DNS names) for background reputation checks.

    * Active only when VirusTotal is enabled with a real key, or URLhaus
      lookups are explicitly enabled.
    * Never blocks the packet path: submit() is a non-blocking put on a
      bounded queue; each indicator is checked at most once per cache TTL.
    * Rate limited (`virustotal.requests_per_minute`, default 4 — the free tier).
    * on_verdict(indicator, kind, verdict) is called from the worker thread for
      malicious verdicts only.
    """

    def __init__(self, config: dict, on_verdict=None):
        vt = config.get("virustotal", {}) or {}
        uh = config.get("urlhaus", {}) or {}
        key = str(vt.get("api_key") or "")
        self.vt_enabled = bool(vt.get("enabled", False)) and bool(key) and key != "YOUR_VIRUSTOTAL_API_KEY"
        self.urlhaus_enabled = bool(uh.get("lookup_enabled", False))
        self.enabled = self.vt_enabled or self.urlhaus_enabled
        self._rpm = max(1, int(vt.get("requests_per_minute", 4)))
        self._ttl = int(vt.get("cache_ttl_seconds", 3600))
        self._on_verdict = on_verdict
        self._config = config
        self._seen: dict[str, float] = {}
        self._q: "_queue.Queue[tuple[str, str]]" = _queue.Queue(maxsize=200)
        self._stop = _threading.Event()
        self._thread = None
        self._svc = None
        self.stats = {"enabled": self.enabled, "queued": 0, "checked": 0, "malicious": 0, "errors": 0}

    def start(self) -> None:
        if not self.enabled:
            return
        try:
            self._svc = ThreatIntelService(self._config)
        except Exception as exc:  # noqa: BLE001
            logger.info("Threat intel disabled: %s", exc)
            self.enabled = False
            return
        self._thread = _threading.Thread(target=self._loop, daemon=True, name="HGThreatIntel")
        self._thread.start()

    def submit(self, indicator: str, kind: str = "ip") -> None:
        if not self.enabled or not indicator:
            return
        if kind == "domain" and not self.urlhaus_enabled:
            return
        if kind == "ip" and not self.vt_enabled and not self.urlhaus_enabled:
            return
        now = time.time()
        last = self._seen.get(indicator)
        if last and now - last < self._ttl:
            return
        self._seen[indicator] = now
        if len(self._seen) > 20000:
            self._seen.clear()
        try:
            self._q.put_nowait((indicator, kind))
            self.stats["queued"] += 1
        except _queue.Full:
            pass

    def stop(self) -> None:
        self._stop.set()

    def join(self, timeout: float = 2.0) -> None:
        if self._thread:
            self._thread.join(timeout)

    def _loop(self) -> None:
        interval = 60.0 / self._rpm
        while not self._stop.is_set():
            try:
                indicator, kind = self._q.get(timeout=0.5)
            except _queue.Empty:
                continue
            try:
                verdict = self._svc.check_indicator(indicator, kind)
                self.stats["checked"] += 1
                if verdict.is_malicious:
                    self.stats["malicious"] += 1
                    if self._on_verdict:
                        self._on_verdict(indicator, kind, verdict)
            except Exception as exc:  # noqa: BLE001
                self.stats["errors"] += 1
                logger.debug("Intel lookup failed for %s: %s", indicator, exc)
            if self._stop.wait(interval):
                return
