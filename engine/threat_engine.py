"""
Threat Engine — receives packet data, scores threats via rule-based checks,
behavioral analysis, DPI, custom rules, and Isolation Forest anomaly detection.
Persists to SQLite and fires alerts with deduplication.
"""

import json
import logging
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

import numpy as np
from sklearn.ensemble import IsolationForest

from engine.threat_intel import ThreatIntelService
from engine.behavioral import BehavioralAnalyzer
from engine.dpi import DPIEngine
from engine.geoip import GeoIPLookup
from engine.device_tracker import DeviceTracker
from engine.blocklist_updater import BlocklistUpdater
from engine.rules import RuleEngine

logger = logging.getLogger(__name__)

_DB_LOCK = threading.Lock()
_PROTOCOL_MAP = {"TCP": 0, "UDP": 1, "ICMP": 2, "OTHER": 3}


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def _get_conn(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str) -> None:
    with _DB_LOCK:
        conn = _get_conn(db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS packets (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    REAL    NOT NULL,
                src_ip       TEXT,
                dst_ip       TEXT,
                dst_port     INTEGER,
                protocol     TEXT,
                dns_query    TEXT,
                pkt_size     INTEGER,
                threat_score REAL,
                threat_type  TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    REAL    NOT NULL,
                threat_type  TEXT    NOT NULL,
                src_ip       TEXT,
                dst_ip       TEXT,
                severity     TEXT    NOT NULL,
                score        REAL,
                details      TEXT,
                geo_country  TEXT,
                geo_city     TEXT,
                notified     INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_ts  ON alerts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(timestamp);
        """)
        conn.commit()
        conn.close()
    logger.info("Database initialised at %s", db_path)


# ---------------------------------------------------------------------------
# Blocklist loader
# ---------------------------------------------------------------------------

def load_blocklist(path: str) -> tuple[set[str], set[str]]:
    import ipaddress
    ips: set[str] = set()
    domains: set[str] = set()
    try:
        with open(path) as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    ipaddress.ip_address(line)
                    ips.add(line)
                except ValueError:
                    domains.add(line.lower())
    except FileNotFoundError:
        logger.warning("Blocklist not found at %s", path)
    logger.info("Blocklist loaded: %d IPs, %d domains", len(ips), len(domains))
    return ips, domains


# ---------------------------------------------------------------------------
# Feature extraction for ML
# ---------------------------------------------------------------------------

def extract_features(pkt: dict, unique_ports: int = 0, pkt_rate: float = 0.0) -> list[float]:
    proto = _PROTOCOL_MAP.get(str(pkt.get("protocol", "OTHER")).upper(), 3)
    size = float(pkt.get("pkt_size", 0))
    port = float(pkt.get("dst_port", 0))
    hour = float(datetime.fromtimestamp(float(pkt.get("timestamp", time.time()))).hour)
    dns_len = float(len(pkt.get("dns_query") or ""))
    return [
        size,
        port,
        float(proto),
        size / max(1.0, port),          # size/port ratio
        hour,                           # time-of-day pattern
        dns_len,                        # DNS query length
        float(unique_ports),            # unique ports seen from this IP
        min(pkt_rate, 500.0),           # packet rate (capped)
    ]


# ---------------------------------------------------------------------------
# Threat Engine
# ---------------------------------------------------------------------------

class ThreatEngine:
    def __init__(self, config: dict, alert_callback: Optional[Callable] = None):
        self._cfg = config
        self._alert_cb = alert_callback

        td_cfg = config.get("threat_detection", {})
        self._alert_threshold: float = td_cfg.get("threat_score_alert_threshold", 70)
        self._high_severity: float = td_cfg.get("threat_score_high_severity", 85)
        self._db_path: str = config.get("database", {}).get("path", "logs.db")
        self._retrain_every: int = td_cfg.get("retrain_every_n_packets", 1000)

        # Alert deduplication
        dedup_cfg = config.get("alert_dedup", {})
        self._dedup_enabled: bool = dedup_cfg.get("enabled", True)
        self._dedup_cooldown: float = dedup_cfg.get("cooldown_seconds", 60)
        self._alert_cooldowns: dict[str, float] = {}
        self._dedup_lock = threading.Lock()

        # Blocklist
        blocklist_path = td_cfg.get("malicious_ip_list", "data/malicious_ips.txt")
        self._blocked_ips, self._blocked_domains = load_blocklist(blocklist_path)

        # Sub-engines
        self._intel = ThreatIntelService(config)
        self._behavioral = BehavioralAnalyzer(config)
        self._dpi = DPIEngine(config)
        self._geoip = GeoIPLookup(config)
        self._device_tracker = DeviceTracker(config)
        self._rules = RuleEngine(config.get("custom_rules_file", "rules.yaml"))
        self._blocklist_updater = BlocklistUpdater(config, self._blocked_ips, self._blocked_domains)

        # ML model
        self._model: Optional[IsolationForest] = None
        self._warmup_buf: deque = deque(maxlen=500)
        self._model_lock = threading.Lock()
        self._contamination: float = td_cfg.get("isolation_forest_contamination", 0.05)
        self._n_estimators: int = td_cfg.get("isolation_forest_n_estimators", 100)
        self._model_trained = False

        # Stats
        self._recent_window: int = config.get("dashboard", {}).get("live_traffic_window_seconds", 60)
        self._recent_packets: deque = deque(maxlen=10000)
        self._packet_count = 0
        self._threat_count_today = 0
        self._lock = threading.Lock()

        init_db(self._db_path)
        self._device_tracker.start()
        self._blocklist_updater.start()

        # Periodic behavioral profile cleanup
        threading.Thread(target=self._cleanup_loop, daemon=True, name="Cleanup").start()

        logger.info("ThreatEngine ready (alert threshold=%.0f, high-severity=%.0f)",
                    self._alert_threshold, self._high_severity)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def process_packet(self, pkt: dict) -> dict:
        with self._lock:
            self._packet_count += 1
            count = self._packet_count

        self._device_tracker.record_packet(pkt)

        # Enrich with behavioral profile stats for ML features
        beh_profiles = self._behavioral.get_profiles()
        src_profile = next((p for p in beh_profiles if p["ip"] == pkt.get("src_ip")), {})
        unique_ports = src_profile.get("unique_ports", 0)
        pkt_count = src_profile.get("packet_count", 0)
        pkt_rate = pkt_count / max(1.0, time.time() - src_profile.get("last_seen", time.time()) + 1)

        score, threat_type = self._score_packet(pkt, unique_ports, pkt_rate)
        pkt["threat_score"] = score
        pkt["threat_type"] = threat_type

        now = float(pkt.get("timestamp", time.time()))
        with self._lock:
            self._recent_packets.append({
                "ts": now, "score": score, "pkt_size": pkt.get("pkt_size", 0)
            })

        self._persist_packet(pkt)

        if score >= self._alert_threshold:
            severity = "HIGH" if score >= self._high_severity else "MEDIUM"
            alert_key = f"{pkt.get('src_ip')}:{pkt.get('dst_ip')}:{threat_type}"
            if not self._is_duplicate(alert_key):
                with self._lock:
                    self._threat_count_today += 1
                self._device_tracker.record_alert(pkt.get("src_ip", ""))
                self._raise_alert(pkt, score, severity, threat_type)

        # Periodic ML retrain
        if count % self._retrain_every == 0 and self._model_trained:
            threading.Thread(target=self._train_model, daemon=True, name="MLRetrain").start()

        return pkt

    def get_live_stats(self) -> dict:
        cutoff = time.time() - self._recent_window
        with self._lock:
            recent = [p for p in self._recent_packets if p["ts"] >= cutoff]
            return {
                "total_packets": self._packet_count,
                "threats_today": self._threat_count_today,
                "packets_last_minute": len(recent),
                "avg_pkt_size": (
                    sum(p["pkt_size"] for p in recent) / len(recent) if recent else 0
                ),
                "scanning_active": True,
                "blocklist_size": len(self._blocked_ips),
                "model_trained": self._model_trained,
                "geoip_available": self._geoip.available,
                "blocklist_stats": self._blocklist_updater.get_stats(),
            }

    def get_recent_alerts(self, limit: int = 50) -> list[dict]:
        with _DB_LOCK:
            conn = _get_conn(self._db_path)
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            conn.close()
        return [dict(r) for r in rows]

    def get_alerts_in_range(self, from_ts: float, to_ts: float, limit: int = 500) -> list[dict]:
        with _DB_LOCK:
            conn = _get_conn(self._db_path)
            rows = conn.execute(
                "SELECT * FROM alerts WHERE timestamp >= ? AND timestamp <= ? ORDER BY timestamp DESC LIMIT ?",
                (from_ts, to_ts, limit),
            ).fetchall()
            conn.close()
        return [dict(r) for r in rows]

    def get_top_threats(self, limit: int = 20) -> list[dict]:
        with _DB_LOCK:
            conn = _get_conn(self._db_path)
            rows = conn.execute("""
                SELECT src_ip, dst_ip, threat_type, COUNT(*) as count, MAX(score) as max_score
                FROM alerts
                GROUP BY src_ip, dst_ip, threat_type
                ORDER BY count DESC, max_score DESC
                LIMIT ?
            """, (limit,)).fetchall()
            conn.close()
        return [dict(r) for r in rows]

    def get_packets_in_range(self, from_ts: float, to_ts: float, limit: int = 1000) -> list[dict]:
        with _DB_LOCK:
            conn = _get_conn(self._db_path)
            rows = conn.execute(
                "SELECT * FROM packets WHERE timestamp >= ? AND timestamp <= ? ORDER BY timestamp DESC LIMIT ?",
                (from_ts, to_ts, limit),
            ).fetchall()
            conn.close()
        return [dict(r) for r in rows]

    def get_threat_type_breakdown(self) -> list[dict]:
        with _DB_LOCK:
            conn = _get_conn(self._db_path)
            rows = conn.execute("""
                SELECT threat_type, COUNT(*) as count, AVG(score) as avg_score
                FROM alerts
                GROUP BY threat_type
                ORDER BY count DESC
            """).fetchall()
            conn.close()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def _score_packet(self, pkt: dict, unique_ports: int = 0, pkt_rate: float = 0.0) -> tuple[float, str]:
        scores: list[tuple[float, str]] = []

        # Rule 1: blocklist IP
        dst_ip = pkt.get("dst_ip", "")
        src_ip = pkt.get("src_ip", "")
        if dst_ip in self._blocked_ips or src_ip in self._blocked_ips:
            scores.append((95.0, "BLOCKLIST_IP_MATCH"))

        # Rule 2: blocklist domain (DNS)
        dns_q = (pkt.get("dns_query") or "").lower()
        if dns_q and any(dns_q.endswith(d) for d in self._blocked_domains):
            scores.append((90.0, "BLOCKLIST_DOMAIN_MATCH"))

        # Rule 3: suspicious port
        dst_port = pkt.get("dst_port", 0)
        if dst_port in {4444, 1337, 31337, 6666, 6667, 6668, 6669}:
            scores.append((80.0, "SUSPICIOUS_PORT"))
        elif dst_port in {23, 135, 139, 445}:
            scores.append((65.0, "RISKY_SERVICE_PORT"))

        # Rule 4: oversized packet
        if pkt.get("pkt_size", 0) > 8000 and dst_port not in {80, 443, 8080, 8443}:
            scores.append((55.0, "OVERSIZED_PACKET"))

        # Behavioral analysis
        beh = self._behavioral.analyze(pkt)
        if beh:
            scores.append(beh)

        # Deep packet inspection
        dpi = self._dpi.inspect(pkt)
        if dpi:
            scores.append(dpi)

        # Custom YAML rules
        rule = self._rules.evaluate(pkt)
        if rule:
            scores.append(rule)

        # ML anomaly score
        ml_score = self._ml_score(pkt, unique_ports, pkt_rate)
        if ml_score > 0:
            scores.append((ml_score, "ML_ANOMALY"))

        if not scores:
            return 0.0, "CLEAN"

        best_score, best_type = max(scores, key=lambda x: x[0])
        return round(min(100.0, best_score), 2), best_type

    # ------------------------------------------------------------------
    # Alert deduplication
    # ------------------------------------------------------------------

    def _is_duplicate(self, key: str) -> bool:
        if not self._dedup_enabled:
            return False
        now = time.time()
        with self._dedup_lock:
            last = self._alert_cooldowns.get(key, 0)
            if now - last < self._dedup_cooldown:
                return True
            self._alert_cooldowns[key] = now
            return False

    # ------------------------------------------------------------------
    # ML
    # ------------------------------------------------------------------

    def _ml_score(self, pkt: dict, unique_ports: int, pkt_rate: float) -> float:
        features = extract_features(pkt, unique_ports, pkt_rate)
        self._warmup_buf.append(features)

        if len(self._warmup_buf) >= 100 and not self._model_trained:
            self._train_model()

        if not self._model_trained:
            return 0.0

        with self._model_lock:
            try:
                decision = self._model.decision_function([features])[0]
                if decision < 0:
                    return round(min(60.0, abs(decision) * 30), 2)
            except Exception as exc:
                logger.debug("ML scoring error: %s", exc)
        return 0.0

    def _train_model(self) -> None:
        with self._model_lock:
            try:
                X = np.array(list(self._warmup_buf))
                self._model = IsolationForest(
                    n_estimators=self._n_estimators,
                    contamination=self._contamination,
                    random_state=42,
                )
                self._model.fit(X)
                self._model_trained = True
                logger.info("Isolation Forest trained on %d samples", len(X))
            except Exception as exc:
                logger.error("Model training failed: %s", exc)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _persist_packet(self, pkt: dict) -> None:
        with _DB_LOCK:
            try:
                conn = _get_conn(self._db_path)
                conn.execute("""
                    INSERT INTO packets
                        (timestamp, src_ip, dst_ip, dst_port, protocol, dns_query, pkt_size, threat_score, threat_type)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    pkt.get("timestamp", time.time()),
                    pkt.get("src_ip"), pkt.get("dst_ip"),
                    pkt.get("dst_port"), pkt.get("protocol"),
                    pkt.get("dns_query"), pkt.get("pkt_size"),
                    pkt.get("threat_score"), pkt.get("threat_type"),
                ))
                conn.commit()
                conn.close()
            except Exception as exc:
                logger.error("Packet persist error: %s", exc)

    def _raise_alert(self, pkt: dict, score: float, severity: str, threat_type: str) -> None:
        geo = self._geoip.lookup(pkt.get("dst_ip", ""))

        details = json.dumps({
            "protocol": pkt.get("protocol"),
            "dst_port": pkt.get("dst_port"),
            "pkt_size": pkt.get("pkt_size"),
            "dns_query": pkt.get("dns_query"),
            "geo": geo,
        })

        alert = {
            "timestamp": pkt.get("timestamp", time.time()),
            "threat_type": threat_type,
            "src_ip": pkt.get("src_ip"),
            "dst_ip": pkt.get("dst_ip"),
            "severity": severity,
            "score": score,
            "details": details,
            "geo_country": geo.get("country", ""),
            "geo_city": geo.get("city", ""),
        }

        with _DB_LOCK:
            try:
                conn = _get_conn(self._db_path)
                conn.execute("""
                    INSERT INTO alerts
                        (timestamp, threat_type, src_ip, dst_ip, severity, score, details, geo_country, geo_city)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    alert["timestamp"], alert["threat_type"],
                    alert["src_ip"], alert["dst_ip"],
                    alert["severity"], alert["score"], alert["details"],
                    alert["geo_country"], alert["geo_city"],
                ))
                conn.commit()
                conn.close()
            except Exception as exc:
                logger.error("Alert persist error: %s", exc)

        geo_str = f" [{geo['country']}]" if geo.get("country") else ""
        logger.warning(
            "ALERT [%s] score=%.1f type=%s src=%s dst=%s%s",
            severity, score, threat_type,
            pkt.get("src_ip"), pkt.get("dst_ip"), geo_str,
        )

        if self._alert_cb:
            try:
                self._alert_cb(alert)
            except Exception as exc:
                logger.error("Alert callback error: %s", exc)

    # ------------------------------------------------------------------
    # Maintenance
    # ------------------------------------------------------------------

    def _cleanup_loop(self) -> None:
        while True:
            time.sleep(600)
            self._behavioral.cleanup()
            # Purge old cooldown entries
            now = time.time()
            with self._dedup_lock:
                stale = [k for k, t in self._alert_cooldowns.items()
                         if now - t > self._dedup_cooldown * 10]
                for k in stale:
                    del self._alert_cooldowns[k]
