"""
HomeGuard Threat Engine (SOC v3) — contract §6.

Pipeline per packet (thread-safe, no disk I/O on the hot path):
    normalise → direction/zone → containment check → blocklist (IP/CIDR/domain)
    → port heuristics → inventory (new/rogue device, ARP spoofing, foreign subnet)
    → behavioral (scan, brute force, DDoS, beaconing, IoT botnet) → DPI (DNS
    tunneling, exfil volume) → custom YAML rules → combine signals → dedup →
    alert (+ MITRE context, incident correlation, SIEM detection event, risk)
Packets are written to SQLite in batches by the storage writer thread; alerts,
SIEM events and incidents are written synchronously. Callbacks run on a
dedicated dispatcher thread so slow consumers never stall detection.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import queue
import threading
import time
from collections import deque
from datetime import date, datetime
from typing import Callable, Optional

import numpy as np

from engine import mitre
from engine.behavioral import BehavioralAnalyzer, CountWindow
from engine.blocklist import Blocklist, is_shared_hosting
from engine.blocklist_updater import BlocklistUpdater
from engine.device_tracker import ArpTablePoller, DeviceTracker
from engine.dpi import DPIEngine
from engine.geoip import GeoIPLookup
from engine.incidents import IncidentManager
from engine.inventory import Inventory
from engine.netutil import NetClassifier, cfg_get, is_reply_packet, resolve_path
from engine.rules import RuleEngine
from engine.siem import SIEM
from engine.signals import Signal
from engine.storage import Storage
from engine.threat_intel import AsyncIntel

logger = logging.getLogger(__name__)

VERSION = "3.0.0"
_PROTOCOL_MAP = {"TCP": 0, "UDP": 1, "ICMP": 2, "ARP": 3, "OTHER": 3}

SUSPICIOUS_PORTS = {4444: "Metasploit handler", 1337: "'leet' backdoor", 31337: "Back Orifice",
                    6666: "IRC", 6667: "IRC", 6668: "IRC", 6669: "IRC", 12345: "NetBus", 5554: "Sasser",
                    9001: "Tor ORPort"}
RISKY_INBOUND = {23: "Telnet", 2323: "Telnet (alt)", 135: "Windows RPC", 137: "NetBIOS", 139: "NetBIOS/SMB",
                 445: "SMB file sharing", 3389: "Remote Desktop", 5900: "VNC", 21: "FTP", 1900: "UPnP/SSDP",
                 161: "SNMP", 1433: "MS SQL", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
                 27017: "MongoDB", 9200: "Elasticsearch", 7547: "TR-069 router management", 8291: "MikroTik Winbox"}
RISKY_UPNP_PORTS = {21, 22, 23, 2323, 135, 139, 445, 3389, 5900, 7547, 8291}
_LOCAL_TYPES = {"NEW_DEVICE", "ROGUE_DEVICE", "UNEXPECTED_SUBNET", "ARP_SPOOFING", "UPNP_PORT_OPENED",
                "ROUTER_BRUTE_FORCE"}
_COMPROMISE_TYPES = {"C2_BEACONING", "DATA_EXFILTRATION", "IOT_BOTNET", "DNS_TUNNELING"}
# Detections of a steady state (a periodic check-in keeps matching for hours): after the
# first alert for a pair, repeats back off exponentially instead of every 60 s.
_BACKOFF_TYPES = {"C2_BEACONING"}
_INT64_MAX = 2 ** 63 - 1
_PKT_FIELDS = ("timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "pkt_size", "dns_query",
               "tcp_flags", "src_mac", "dst_mac", "arp_op", "app", "auth_result", "sim", "threat_score",
               "threat_type", "direction", "action", "alert_id")


# ---------------------------------------------------------------------------
# Legacy helpers (kept for backwards compatibility)
# ---------------------------------------------------------------------------

def extract_features(pkt: dict, unique_ports: int = 0, pkt_rate: float = 0.0) -> list[float]:
    proto = _PROTOCOL_MAP.get(str(pkt.get("protocol", "OTHER")).upper(), 3)
    size = float(pkt.get("pkt_size") or 0)
    port = float(pkt.get("dst_port") or 0)
    hour = float(datetime.fromtimestamp(float(pkt.get("timestamp") or time.time())).hour)
    dns_len = float(len(pkt.get("dns_query") or ""))
    return [size, port, float(proto), size / max(1.0, port), hour, dns_len, float(unique_ports),
            min(float(pkt_rate), 500.0)]


def load_blocklist(path: str) -> tuple[set[str], set[str]]:
    """Legacy: returns (ips, domains). CIDRs are kept as strings in the IP set."""
    bl = Blocklist()
    bl.load_file(path)
    return set(bl.ips), set(bl.domains)


def _local_midnight(now: Optional[float] = None) -> float:
    d = datetime.fromtimestamp(now or time.time())
    return d.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def _int(v, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


class _BehavioralShim:
    def __init__(self, analyzer: BehavioralAnalyzer):
        self._a = analyzer

    def get_profiles(self) -> list[dict]:
        return self._a.get_profiles()


# ---------------------------------------------------------------------------
# Threat Engine
# ---------------------------------------------------------------------------

class ThreatEngine:
    def __init__(self, config: dict, alert_callback: Optional[Callable] = None,
                 event_callback: Optional[Callable] = None, incident_callback: Optional[Callable] = None):
        self._cfg = config or {}
        cfg = self._cfg
        self._alert_cb = alert_callback
        self._event_cb = event_callback
        self._incident_cb = incident_callback
        self._started_at = time.time()
        self._closed = False
        self.epoch = 0  # bumps on reset(); the simulator watches it

        td = cfg.get("threat_detection", {}) or {}
        self._alert_threshold: float = float(td.get("threat_score_alert_threshold", 70))
        self._high_severity: float = float(td.get("threat_score_high_severity", 85))
        self._critical_severity: float = float(td.get("threat_score_critical", 95))
        self._retrain_every: int = int(td.get("retrain_every_n_packets", 1000))
        self._retrain_interval: float = float(td.get("retrain_interval_seconds", 300))
        self._contamination: float = float(td.get("isolation_forest_contamination", 0.05))
        self._n_estimators: int = int(td.get("isolation_forest_n_estimators", 100))
        dedup = cfg.get("alert_dedup", {}) or {}
        self._dedup_enabled = bool(dedup.get("enabled", True))
        self._dedup_cooldown = float(dedup.get("cooldown_seconds", 60))
        self._max_log_age_days = float(cfg_get(cfg, "database.max_log_age_days", 30) or 0)
        self._router_bf_threshold = int(cfg_get(cfg, "behavioral.router_bruteforce_threshold", 5))
        self._router_bf_window = float(cfg_get(cfg, "behavioral.router_bruteforce_window", 300))
        self._recent_window = float(cfg_get(cfg, "dashboard.live_traffic_window_seconds", 60))
        self._backoff_start = float(cfg_get(cfg, "alert_dedup.backoff_start_seconds", 900))
        self._backoff_max = float(cfg_get(cfg, "alert_dedup.backoff_max_seconds", 86400))
        self._max_packets = int(cfg_get(cfg, "storage.max_packets", 2_000_000) or 0)
        self._max_events = int(cfg_get(cfg, "storage.max_events", 1_000_000) or 0)
        self._max_alerts = int(cfg_get(cfg, "storage.max_alerts", 200_000) or 0)

        self.net = NetClassifier(cfg_get(cfg, "network.home_networks", None) or ["192.168.1.0/24"],
                                 cfg_get(cfg, "network.gateway", None))
        self._lock = threading.RLock()

        self._db_path = resolve_path(str(cfg_get(cfg, "database.path", "logs.db")))
        self._storage = Storage(self._db_path)
        self._siem = SIEM(self._storage)

        self._blocklist = Blocklist()
        self._blocklist_path = resolve_path(td.get("malicious_ip_list", "data/malicious_ips.txt"))
        self._blocklist.load_file(self._blocklist_path)
        self._geoip = GeoIPLookup(cfg)
        self._inventory = Inventory(cfg, self.net, geo_lookup=self._geoip.lookup)
        self._behavioral_engine = BehavioralAnalyzer(cfg, self.net)
        self._dpi = DPIEngine(cfg, self.net)
        self._rules_path = resolve_path(cfg.get("custom_rules_file", "rules.yaml"))
        self._rules = RuleEngine(self._rules_path)
        self._incidents = IncidentManager(self._storage, float(cfg_get(cfg, "incidents.window_seconds", 900)),
                                          label=self._inventory.label)
        self._intel = AsyncIntel(cfg, on_verdict=self._on_intel_verdict)
        self._blocklist_updater = BlocklistUpdater(cfg, self._blocklist, on_update=self._on_blocklist_update)

        # Legacy attribute shims used by dashboard/server.py
        self._device_tracker = DeviceTracker(self.get_ip_table)
        self._behavioral = _BehavioralShim(self._behavioral_engine)
        self._blocked_ips = self._blocklist.ips
        self._blocked_domains = self._blocklist.domains

        # ML
        self._model = None
        self._model_trained = False
        self._model_lock = threading.Lock()
        self._ml_buf: deque = deque(maxlen=2000)
        self._ml_samples_since_train = 0
        self._ml_last_train = 0.0
        self._ml_training = False

        self._sim_active = False
        self._learning_saved = False
        self._init_runtime_state()

        # Restore persisted state (assets, leases, user blocks, learning, data mode)
        self.data_mode_mismatch = False
        self._restore_note = ""
        self._restore_state()
        self._alerts_total = int(self._storage.scalar("SELECT COUNT(*) FROM alerts"))
        self._threats_today = int(self._storage.scalar(
            "SELECT COUNT(*) FROM alerts WHERE COALESCE(created_at, timestamp) >= ?", (_local_midnight(),)))

        # Threads
        self._stop = threading.Event()
        self._cbq: "queue.Queue[Optional[tuple]]" = queue.Queue()
        self._dispatcher = threading.Thread(target=self._dispatch_loop, daemon=True, name="HGCallbacks")
        self._dispatcher.start()
        self._maint = threading.Thread(target=self._maintenance_loop, daemon=True, name="HGMaintenance")
        self._maint.start()
        self._blocklist_updater.start()
        self._intel.start()
        self._arp_poller = None
        if self.mode == "live" and cfg_get(cfg, "device_tracking.enabled", True):
            self._arp_poller = ArpTablePoller(float(cfg_get(cfg, "device_tracking.refresh_interval", 30)),
                                              self._inventory.observe_arp_table)
            self._arp_poller.start()

        self._emit("system", "system", "started",
                   f"HomeGuard engine {VERSION} started ({self.mode} mode, home networks "
                   f"{', '.join(str(n) for n in self.net.home_networks)}, blocklist {self._blocklist.size} "
                   f"IPs/ranges + {len(self._blocklist.domains)} domains)",
                   data={"version": VERSION, "mode": self.mode, "learning_seconds": self._inventory.learning_remaining()})
        if self.data_mode_mismatch:
            self._emit("system", "system", "data_mode_mismatch", self._restore_note, severity="medium",
                       data={"db": self._db_path, "stored_mode": "simulation", "mode": "live"})
        logger.info("ThreatEngine %s ready (alert ≥%.0f, high ≥%.0f, critical ≥%.0f, db=%s)", VERSION,
                    self._alert_threshold, self._high_severity, self._critical_severity, self._db_path)

    def _restore_state(self) -> None:
        """Load the persisted inventory. A live-mode engine never loads simulator data:
        rows tagged source="simulation" are skipped, and on a DB whose recorded data mode
        is "simulation" (written by an engine started with network.simulate) the whole
        stored inventory (assets, leases, gateway MAC) is discarded — the inventory starts
        clean and `data_mode_mismatch` is set."""
        st = self._storage
        live = not bool(cfg_get(self._cfg, "network.simulate", False))
        try:
            stored_mode = st.get_state("data_mode", None)
            blocked = st.get_state("blocked_ips", []) or []
            leases = st.get_state("leases", []) or []
            rows = st.load_assets()
            if live and stored_mode == "simulation":
                self.data_mode_mismatch = True
                n_rows = len(rows)
                st.execute("DELETE FROM assets")
                st.set_state("leases", [])
                st.set_state("learning_done", False)
                rows, leases = [], []
                self._restore_note = (f"This database was last used by the simulator; its {n_rows} simulated "
                                      f"devices, leases and gateway MAC were discarded and live inventory "
                                      f"starts clean (alert history is kept)")
                logger.warning("Live mode on a simulation database (%s): %s", self._db_path, self._restore_note)
            res = self._inventory.load(rows, leases, blocked, skip_simulation=live)
            if res["skipped"]:
                logger.info("Live mode: skipped %d simulator-sourced assets/leases", res["skipped"])
            self._blocked = set(blocked)
            st.set_state("data_mode", "live" if live else "simulation")
            # R-16: a populated DB whose learning period already ended does not learn again
            if st.get_state("learning_done", False) and res["assets"] and self._inventory.learning:
                self._inventory.end_learning(announce=False)
        except Exception:  # noqa: BLE001
            logger.exception("Could not restore persisted inventory")

    def _init_runtime_state(self) -> None:
        self._packet_count = 0
        self._last_packet_wall = 0.0
        self._dedup: dict[str, float] = {}
        self._dedup_backoff: dict[str, float] = {}
        self._max_pkt_ts = 0.0
        self._auth_fail: dict[tuple, CountWindow] = {}
        self._recent: deque = deque(maxlen=2000)
        self._recent_threats: deque = deque(maxlen=500)
        self._buckets: dict[int, list] = {}
        self._today = date.today()
        self._blocked: set[str] = set()
        self._ml_counter = 0

    # ==================================================================
    # Properties / small helpers
    # ==================================================================
    @property
    def mode(self) -> str:
        return "simulation" if (cfg_get(self._cfg, "network.simulate", False) or self._sim_active) else "live"

    def set_simulation_active(self, active: bool) -> None:
        self._sim_active = bool(active)

    def end_learning(self) -> None:
        """End the inventory learning period now (used by the simulator)."""
        self._inventory.end_learning()
        self._storage.set_state("learning_done", True)

    def relearn(self, seconds: Optional[float] = None) -> dict:
        """Start a new device-learning period (default inventory.learning_period_seconds).
        Devices first seen during it are marked expected; existing assets keep their state."""
        with self._lock:
            period = self._inventory.restart_learning(seconds)
            self._learning_saved = period <= 0
        self._storage.set_state("learning_done", period <= 0)
        self._emit("response", "inventory", "relearn",
                   f"Device learning restarted for {period:.0f} s: new devices seen now are treated as expected",
                   data={"seconds": period})
        return {"learning": self._inventory.learning, "learning_remaining_s": round(self._inventory.learning_remaining(), 1)}

    def set_asset_flag(self, ip: str, flag: str, value: bool = True) -> dict:
        """Set/clear a user flag on an asset. Supported: "bridge" (a Wi-Fi extender / MAC-NAT
        bridge that legitimately answers ARP for several IPs — skips the one-MAC-many-IPs rule)."""
        ip = self._valid_ip(ip)
        with self._lock:
            asset = self._inventory.set_flag(ip, flag, bool(value))
        self._emit("response", "inventory", "flag_changed",
                   f"{self._inventory.label(ip)}: flag '{flag}' {'set' if value else 'cleared'}",
                   src_ip=ip, data={"flag": flag, "value": bool(value)})
        return asset

    def register_device(self, ip: str, mac: Optional[str] = None, hostname: str = "", device_type: str = "",
                        role: Optional[str] = None, trusted: bool = False, source: str = "api",
                        bridge: bool = False) -> Optional[dict]:
        """Declare an expected device (like config known_devices). The simulator passes
        source="simulation" so live mode never loads its devices."""
        with self._lock:
            self._inventory.register(ip=ip, mac=mac, hostname=hostname, device_type=device_type,
                                     role=role, trusted=trusted, source=source or "api", bridge=bridge)
            return self._inventory.get(ip) if ip else None

    def _severity(self, score: float) -> str:
        if score >= self._critical_severity:
            return "CRITICAL"
        if score >= self._high_severity:
            return "HIGH"
        return "MEDIUM"

    def _dispatch(self, fn: Optional[Callable], arg) -> None:
        if fn is not None and not self._closed:
            self._cbq.put((fn, arg))

    def _dispatch_loop(self) -> None:
        while True:
            item = self._cbq.get()
            try:
                if item is None:
                    return
                fn, arg = item
                try:
                    fn(arg)
                except Exception as exc:  # noqa: BLE001
                    logger.error("Callback %s failed: %s", getattr(fn, "__name__", fn), exc)
            finally:
                self._cbq.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until queued packets are on disk and callbacks have run."""
        ok = self._storage.flush(timeout)
        deadline = time.time() + timeout
        while self._cbq.unfinished_tasks and time.time() < deadline:
            time.sleep(0.005)
        return ok and not self._cbq.unfinished_tasks

    def _emit(self, source: str, category: str, action: str, message: str, severity: str = "info",
              derive: bool = False, **kw) -> dict:
        ev = dict(kw)
        ev.update(source=source, category=category, action=action, message=message, severity=severity)
        if derive:
            return self.ingest_event(ev)
        stored = self._siem.store(ev)
        self._dispatch(self._event_cb, stored)
        return stored

    def _roll_day(self) -> None:
        today = date.today()
        if today != self._today:
            self._today = today
            self._threats_today = 0

    # ==================================================================
    # Packet path
    # ==================================================================
    def process_packet(self, pkt: dict) -> dict:
        if not isinstance(pkt, dict):
            raise TypeError("packet must be a dict")
        try:
            ts = float(pkt.get("timestamp") or time.time())
        except (TypeError, ValueError):
            ts = time.time()
        pkt["timestamp"] = ts
        proto = str(pkt.get("protocol") or "OTHER").upper()
        pkt["protocol"] = proto
        pkt["src_port"] = _int(pkt.get("src_port"))
        pkt["dst_port"] = dport = _int(pkt.get("dst_port"))
        pkt["pkt_size"] = size = _int(pkt.get("pkt_size"))
        src = pkt.get("src_ip") or ""
        dst = pkt.get("dst_ip") or ""
        net = self.net
        direction = net.direction(src, dst)
        pkt["direction"] = direction
        pkt["action"] = "allow"
        pkt["alert_id"] = None

        with self._lock:
            self._packet_count += 1
            self._last_packet_wall = time.time()
            if ts > self._max_pkt_ts:
                self._max_pkt_ts = ts
            sigs: list[Signal] = []

            # -- user containment
            if self._blocked:
                hit = src if src in self._blocked else (dst if dst in self._blocked else None)
                if hit:
                    pkt["action"] = "blocked"
                    sigs.append(Signal("BLOCKED_IP_TRAFFIC", 72, key=f"blocked:{hit}",
                                       detail=f"{src} → {dst}:{dport} ({proto}) involves blocked address {hit}"))

            # -- blocklist IP / CIDR (external side only)
            for ip in (dst, src):
                if ip and net.is_routable_wan(ip):
                    entry = self._blocklist.match_ip(ip)
                    if entry:
                        inside = src if ip == dst else dst
                        listed = ip if entry == ip else f"{ip} (in listed range {entry})"
                        sigs.append(Signal("BLOCKLIST_IP_MATCH", 92, key=f"bl:{ip}:{inside}",
                                           detail=f"{listed} is on the blocklist"))
                        break

            # -- blocklist domain
            qname = pkt.get("dns_query")
            if qname:
                dom = self._blocklist.match_domain(str(qname))
                if dom:
                    client = dst if pkt["src_port"] == 53 and net.is_lan(dst) else src
                    sigs.append(Signal("BLOCKLIST_DOMAIN_MATCH", 90, key=f"bld:{client}:{dom}", detail=str(qname),
                                       src=client if client != src else None,
                                       dst=src if client != src else None))

            # -- port heuristics
            if proto in ("TCP", "UDP") and dport and not is_reply_packet(pkt):
                if dport in SUSPICIOUS_PORTS and not net.is_special(dst):
                    sigs.append(Signal("SUSPICIOUS_PORT", 80, key=f"sp:{src}:{dst}:{dport}",
                                       detail=SUSPICIOUS_PORTS[dport]))
                # "inbound" = from a routable internet address (never link-local / ULA /
                # multicast / foreign-private sources, see NetClassifier.direction)
                if direction == "inbound" and dport in RISKY_INBOUND:
                    sigs.append(Signal("RISKY_SERVICE_PORT", 82 if dport in (23, 2323) else 76,
                                       key=f"risky:{src}:{dst}", detail=f"{RISKY_INBOUND[dport]}, port {dport}"))

            # -- inventory / behaviour / DPI / rules
            sigs.extend(self._inventory.observe_packet(pkt, ts))
            sigs.extend(self._behavioral_engine.analyze(pkt, ts, direction))
            sigs.extend(self._dpi.inspect(pkt, ts, direction))
            if self._rules.rules:
                rp = dict(pkt)
                rp["src_zone"] = net.zone(src)
                rp["dst_zone"] = net.zone(dst)
                sigs.extend(self._rules.evaluate(rp))

            # -- ML warm-up sampling (1 in 4 packets)
            self._ml_counter += 1
            if self._ml_counter & 3 == 0:
                self._ml_buf.append(self._features(pkt, ts))
                self._ml_samples_since_train += 1

            if sigs:
                score, ttype, raised = self._handle_signals(sigs, pkt, ts, origin="packet")
                if raised:
                    pkt["alert_id"] = raised[0]["id"]
            else:
                score, ttype = 0.0, "CLEAN"
            pkt["threat_score"] = round(score, 2)
            pkt["threat_type"] = ttype
            is_threat = score >= self._alert_threshold
            self._account(pkt, ts, src, dst, proto, size, is_threat)
            snap = {k: pkt.get(k) for k in _PKT_FIELDS}
            self._recent.append(snap)
            if is_threat:
                self._recent_threats.append(snap)

        self._storage.enqueue_packet(pkt)
        if self._intel.enabled and direction in ("inbound", "outbound"):
            self._intel.submit(dst if direction == "outbound" else src, "ip")
            if qname:
                self._intel.submit(str(qname), "domain")
        return pkt

    def _features(self, pkt: dict, ts: float) -> list[float]:
        prof = self._behavioral_engine.profile(pkt.get("src_ip") or "")
        up = len(prof.ports) if prof else 0
        rate = prof.current_rate(ts) if prof else 0.0
        return extract_features(pkt, up, rate)

    def _account(self, pkt: dict, ts: float, src: str, dst: str, proto: str, size: int, threat: bool) -> None:
        sec = int(ts)
        b = self._buckets.get(sec)
        if b is None:
            b = self._buckets[sec] = [0, 0, 0, {}, {}]
        b[0] += 1
        b[1] += size
        if threat:
            b[2] += 1
        e = b[3].get(proto)
        if e is None:
            b[3][proto] = [1, size]
        else:
            e[0] += 1
            e[1] += size
        talkers = b[4]
        for ip in (src, dst):
            if ip and not self.net.is_special(ip):
                e = talkers.get(ip)
                if e is None:
                    if len(talkers) < 300:
                        talkers[ip] = [1, size]
                else:
                    e[0] += 1
                    e[1] += size

    # ==================================================================
    # Signals → alerts
    # ==================================================================
    def _handle_signals(self, sigs: list[Signal], ctx: dict, ts: float, origin: str):
        sigs.sort(key=lambda s: s.score, reverse=True)
        strong = {s.type for s in sigs if s.score >= 60 and s.type != "ML_ANOMALY"}
        bonus = 3.0 * max(0, len(strong) - 1)
        top = sigs[0]
        final = min(100.0, top.score + bonus)
        raised: list[dict] = []
        if final >= self._alert_threshold:
            for s in sigs:
                sc = min(100.0, s.score + bonus)
                if sc < self._alert_threshold:
                    break
                if self._is_duplicate(s, ctx, ts):
                    continue
                raised.append(self._create_alert(s, sigs, sc, ctx, ts, origin))
                break
            for s in sigs:
                if s.oneshot and s.score >= self._alert_threshold \
                        and not any(a["threat_type"] == s.type for a in raised) \
                        and not self._is_duplicate(s, ctx, ts):
                    raised.append(self._create_alert(s, sigs, min(100.0, s.score + bonus), ctx, ts, origin))
        return final, top.type, raised

    def _is_duplicate(self, s: Signal, ctx: dict, ts: float) -> bool:
        if not self._dedup_enabled:
            return False
        key = f"{s.key or (str(ctx.get('src_ip')) + ':' + str(ctx.get('dst_ip')))}|{s.type}"
        last = self._dedup.get(key)
        cooldown = self._dedup_backoff.get(key, self._dedup_cooldown)
        if last is not None and abs(ts - last) < cooldown:
            return True
        self._dedup[key] = ts
        if s.type in _BACKOFF_TYPES:
            # exponential back-off per pair: 60 s → 15 min → 1 h → 4 h → 16 h → 24 h
            nxt = self._backoff_start if key not in self._dedup_backoff else cooldown * 4
            self._dedup_backoff[key] = min(self._backoff_max, nxt)
        return False

    def _correlation_keys(self, ttype: str, src: Optional[str], dst: Optional[str], sig: Signal,
                          ctx: Optional[dict] = None):
        """Returns (attacker keys, compromised keys, link-only keys)."""
        net = self.net
        gw = net.gateway

        def ok(ip):
            return bool(ip) and not net.is_special(ip) and ip != gw

        attacker: set = set()
        comp: set = set()
        link: set = set()
        router_owned = False
        if ttype == "DDOS_INDICATOR":
            attacker = {dst}
        elif ttype in _LOCAL_TYPES:
            attacker = {src}
            if sig.data.get("success") and dst:
                comp = {dst}
                router_owned = dst == gw
            if ttype == "UPNP_PORT_OPENED":
                link = {f"owned:{gw}"}
        elif ttype == "BRUTE_FORCE_SUCCESS":
            attacker, comp = {src}, {dst}
        elif net.is_routable_wan(src):
            attacker = {src}
        elif net.is_wan(dst):
            attacker = {src, dst}
        else:
            attacker = {src}
        attacker = {ip for ip in attacker if ok(ip)}
        comp = {ip for ip in comp if ok(ip)}
        if router_owned:
            comp.add(f"owned:{gw}")
        # same physical device (MAC) → same incident, even across IP changes / foreign subnets
        mac = (ctx or {}).get("src_mac")
        if mac and src and (net.is_lan(src) or net.is_foreign_private(src)) and src != gw:
            gw_mac = self._inventory.arp_bindings.get(gw, (None,))[0]
            if mac != gw_mac and src in attacker:
                attacker.add(f"mac:{str(mac).lower()}")
        if not attacker and not comp:
            attacker = {src or dst or "unknown"}
        return attacker, comp, link

    def _create_alert(self, sig: Signal, all_sigs: list[Signal], score: float, ctx: dict, ts: float,
                      origin: str) -> dict:
        net = self.net
        src = sig.src or ctx.get("src_ip")
        dst = sig.dst or ctx.get("dst_ip")
        direction = net.direction(src, dst) if (sig.src or sig.dst) else (ctx.get("direction") or net.direction(src, dst))
        severity = self._severity(score)

        by_type: dict[str, float] = {}
        for s in all_sigs:
            by_type[s.type] = max(by_type.get(s.type, 0.0), s.score)
        if origin == "packet" and self._model_trained:
            ml = self._ml_score(ctx, ts)
            if ml > 0:
                by_type["ML_ANOMALY"] = max(by_type.get("ML_ANOMALY", 0.0), ml)
        signals = [{"type": t, "score": round(v, 1)} for t, v in sorted(by_type.items(), key=lambda kv: -kv[1])]

        ext = dst if net.is_routable_wan(dst) else (src if net.is_routable_wan(src) else None)
        geo = self._geoip.lookup(ext) if ext else {}
        inv = self._inventory
        d = mitre.describe(sig.type, {
            "src": src, "dst": dst, "src_label": inv.label(src), "dst_label": inv.label(dst),
            "dst_port": ctx.get("dst_port") or "", "detail": sig.detail, "direction": direction,
            "success": bool(sig.data.get("success")),
        }, extra=sig.meta)
        details = json.dumps({
            "protocol": ctx.get("protocol"), "src_port": ctx.get("src_port"), "dst_port": ctx.get("dst_port"),
            "pkt_size": ctx.get("pkt_size"), "dns_query": ctx.get("dns_query"), "tcp_flags": ctx.get("tcp_flags"),
            "geo": geo, "detail": sig.detail, "data": sig.data, "origin": origin, "sim": bool(ctx.get("sim")),
        }, default=str)
        now = time.time()
        row = {
            "timestamp": ts, "created_at": now, "threat_type": sig.type, "severity": severity,
            "score": round(score, 2), "src_ip": src, "dst_ip": dst,
            "src_port": ctx.get("src_port") or None, "dst_port": ctx.get("dst_port") or None,
            "protocol": ctx.get("protocol"), "direction": direction,
            "title": d["title"], "description": d["description"], "recommendation": d["recommendation"],
            "mitre": json.dumps(d["mitre"]), "signals": json.dumps(signals), "details": details,
            "geo_country": geo.get("country", ""), "geo_city": geo.get("city", ""), "notified": 0,
        }
        aid = self._storage.insert("alerts", row)
        alert = dict(row)
        alert.update(id=aid, mitre=d["mitre"], signals=signals, incident_id=None)
        alert.pop("created_at", None)

        attacker, comp, link = self._correlation_keys(sig.type, src, dst, sig, ctx)
        primary = src if src in attacker else (next((k for k in sorted(attacker) if not k.startswith(("mac:", "owned:"))),
                                                    src))
        # correlation runs on packet / event time (a replayed PCAP keeps its own timeline);
        # created_at / updated_at stay wall clock (retention, sorting)
        inc, merged = self._incidents.on_alert(alert, attacker, comp, now=now, primary=primary, link=link,
                                               ts=ts)
        for m in merged:
            self._dispatch(self._incident_cb, m)
        alert["incident_id"] = inc["id"]
        self._storage.execute("UPDATE alerts SET incident_id=? WHERE id=?", (inc["id"], aid))

        self._apply_risk(sig, alert, attacker, comp, now)
        self._roll_day()
        self._threats_today += 1
        self._alerts_total += 1

        ev = self._siem.store({
            "ts": ts, "source": "detection", "category": "alert", "severity": severity.lower(),
            "action": "detected", "src_ip": src, "dst_ip": dst, "src_port": alert["src_port"],
            "dst_port": alert["dst_port"], "protocol": alert["protocol"],
            "message": f"[{severity}] {d['title']}: {inv.label(src)} → {inv.label(dst)} — {sig.detail}".rstrip(" —"),
            "tags": [sig.type, d["mitre"].get("id", ""), d["mitre"].get("tactic", "")],
            "data": {"alert_id": aid, "threat_type": sig.type, "score": alert["score"], "incident_id": inc["id"],
                     "signals": signals},
        })
        logger.warning("ALERT [%s] %.0f %s %s → %s (%s)", severity, score, sig.type, src, dst, sig.detail)
        self._dispatch(self._alert_cb, alert)
        self._dispatch(self._event_cb, ev)
        self._dispatch(self._incident_cb, inc)
        return alert

    def _apply_risk(self, sig: Signal, alert: dict, attacker: set, comp: set, now: float) -> None:
        inv = self._inventory
        score = alert["score"]
        src, dst = alert.get("src_ip"), alert.get("dst_ip")
        t = sig.type
        flag_src = {"ARP_SPOOFING": "arp_spoofer", "ROGUE_DEVICE": "rogue", "UNEXPECTED_SUBNET": "unexpected_subnet",
                    "NEW_DEVICE": "unexpected"}.get(t)
        for ip in attacker:
            if ip.startswith(("mac:", "owned:")):
                continue
            flag = flag_src if ip == src else None
            if t in _COMPROMISE_TYPES and self.net.is_lan(ip):
                flag = "compromised"
            if t == "BLOCKLIST_IP_MATCH" and self.net.is_wan(ip):
                flag = "blocklisted"
            inv.add_risk(ip, score * 0.6, now, flag=flag)
        for ip in comp:
            if not ip.startswith(("mac:", "owned:")):
                inv.add_risk(ip, score * 0.6, now, flag="compromised")
        for ip in (src, dst):
            if ip and ip not in attacker and ip not in comp:
                flag = "blocklisted" if (t == "BLOCKLIST_IP_MATCH" and self.net.is_wan(ip)) else None
                inv.add_risk(ip, score * (0.6 if flag else 0.25), now, flag=flag)

    # ==================================================================
    # SIEM events
    # ==================================================================
    def ingest_event(self, event: dict) -> dict:
        if not isinstance(event, dict):
            raise TypeError("event must be a dict")
        with self._lock:
            ev = self._siem.store(event)
            self._dispatch(self._event_cb, ev)
            try:
                self._derive(ev)
            except Exception:  # noqa: BLE001
                logger.exception("Event derivation failed for %s", ev.get("id"))
        return ev

    def _derive(self, ev: dict) -> None:
        cat = ev["category"]
        act = ev["action"].lower()
        data = ev.get("data") or {}
        tags = [t.lower() for t in ev.get("tags") or []]
        gw = self.net.gateway
        ts = ev["ts"]
        sigs: list[Signal] = []

        if cat == "dhcp":
            ip = data.get("ip") or (ev.get("dst_ip") if ev.get("src_ip") in (None, gw) else ev.get("src_ip")) \
                or ev.get("dst_ip")
            if not ip or not self.net.is_lan(ip):
                return
            if act in ("lease", "renew", "ack", "assign", "bound", "dhcpack"):
                sim = "simulation" in (ev.get("tags") or []) or ev["source"] == "simulation"
                lease, new_mac = self._inventory.handle_lease(
                    ip, data.get("mac"), data.get("hostname") or "", ts, float(data.get("lease_seconds") or 86400),
                    source="simulation" if sim else "")
                self._storage.set_state("leases", self._inventory.lease_list())
                if new_mac and not self._inventory.learning:
                    a = self._inventory.get(ip) or {}
                    vendor = f", {a.get('vendor')}" if a.get("vendor") else ""
                    self._emit("system", "inventory", "new_device",
                               f"New device joined via DHCP: {lease['hostname'] or ip} ({lease['mac']}{vendor}) at {ip}",
                               severity="low", src_ip=ip, data={"mac": lease["mac"], "hostname": lease["hostname"]})
            elif act in ("release", "expire", "expired"):
                self._inventory.release_lease(ip)
                self._storage.set_state("leases", self._inventory.lease_list())
            return

        if cat == "auth":
            attacker = ev.get("src_ip")
            target = ev.get("dst_ip") or gw
            if not attacker:
                return
            is_router = target == gw or ev["source"] == "router" or data.get("service") in ("router", "admin", "web_admin")
            port = ev.get("dst_port") or (22 if data.get("service") == "ssh" else 0)
            key = (attacker, target)
            if act in ("login_failed", "login_failure", "auth_failed", "failed", "failure"):
                w = self._auth_fail.get(key)
                if w is None:
                    w = self._auth_fail[key] = CountWindow(self._router_bf_window)
                n = w.add(ts)
                if n >= self._router_bf_threshold:
                    user = f" (user '{data.get('user')}')" if data.get("user") else ""
                    if is_router:
                        sigs.append(Signal("ROUTER_BRUTE_FORCE", 84 + min(10.0, n - self._router_bf_threshold),
                                           key=f"rbf:{attacker}:{target}",
                                           detail=f"{n} failed admin logins in {self._router_bf_window / 60:.0f} min{user}"))
                    else:
                        sigs.append(Signal("BRUTE_FORCE", 85 + min(10.0, (n - self._router_bf_threshold) / 3.0),
                                           key=f"bf:{attacker}:{target}:{port}",
                                           detail=f"{n} failed logins logged by {ev['source']}{user}"))
            elif act in ("login_success", "login_ok", "accepted", "success"):
                w = self._auth_fail.get(key)
                n = w.count(ts) if w else 0
                if n >= 3:
                    if is_router:
                        sigs.append(Signal("ROUTER_BRUTE_FORCE", 96, key=f"rbfs:{attacker}:{target}",
                                           detail=f"admin login SUCCEEDED after {n} failures", oneshot=True,
                                           data={"success": True}))
                    else:
                        sigs.append(Signal("BRUTE_FORCE_SUCCESS", 96, key=f"bfs:{attacker}:{target}:{port}",
                                           detail=f"login succeeded after {n} failures (from {ev['source']} log)",
                                           oneshot=True))
        elif ("upnp" in act or "upnp" in tags or data.get("upnp") or act in ("port_mapping", "portmap")) \
                and act not in ("upnp_delete", "upnp_remove", "unmap"):
            internal = data.get("internal_ip") or ev.get("src_ip")
            ext_port = _int(data.get("external_port") or ev.get("dst_port"))
            int_port = _int(data.get("internal_port") or ext_port)
            proto = str(data.get("protocol") or ev.get("protocol") or "TCP").upper()
            if internal:
                risky = ext_port in RISKY_UPNP_PORTS or int_port in RISKY_UPNP_PORTS
                sigs.append(Signal("UPNP_PORT_OPENED", 88 if risky else 74, key=f"upnp:{internal}:{ext_port}",
                                   detail=f"internet {proto} port {ext_port} → {internal}:{int_port}"
                                          + (" (a commonly attacked service)" if risky else ""),
                                   src=internal, dst=gw, data={"external_port": ext_port, "internal_port": int_port}))
        elif cat == "arp" and act in ("mac_changed", "conflict", "arp_conflict", "spoof", "spoofing"):
            ip = data.get("ip") or ev.get("src_ip")
            if ip:
                sigs.append(Signal("ARP_SPOOFING", 97 if ip == gw else 88, key=f"arpev:{ip}",
                                   detail=f"{ev['source']} reported {ip} moving from {data.get('old_mac', '?')} "
                                          f"to {data.get('new_mac', '?')}", src=ip))

        if sigs:
            ctx = {"timestamp": ts, "src_ip": ev.get("src_ip"), "dst_ip": ev.get("dst_ip"),
                   "src_port": ev.get("src_port"), "dst_port": ev.get("dst_port"), "protocol": ev.get("protocol"),
                   "direction": self.net.direction(ev.get("src_ip"), ev.get("dst_ip")),
                   "sim": "simulation" in (ev.get("tags") or [])}
            self._handle_signals(sigs, ctx, ts, origin="event")

    def search_events(self, q: str = "", source=None, category=None, severity=None, from_ts=None, to_ts=None,
                      limit: int = 200, offset: int = 0) -> dict:
        return self._siem.search(q, source, category, severity, from_ts, to_ts, limit, offset)

    # ==================================================================
    # Threat intel / blocklist callbacks
    # ==================================================================
    def _on_intel_verdict(self, indicator: str, kind: str, verdict) -> None:
        if kind != "ip" and is_shared_hosting(indicator):
            logger.info("Intel verdict for shared-hosting domain %s ignored (allowlisted)", indicator)
            return
        with self._lock:
            if kind == "ip":
                self._blocklist.add_ip(indicator)
            else:
                self._blocklist.add_domain(indicator)
            sig = Signal("THREAT_INTEL_MATCH", 88, key=f"intel:{indicator}",
                         detail=f"{verdict.source}, confidence {verdict.confidence:.0%}")
            ctx = {"timestamp": time.time(), "src_ip": None, "dst_ip": indicator if kind == "ip" else None,
                   "dns_query": indicator if kind == "domain" else None}
            for p in reversed(self._recent):
                if indicator in (p.get("src_ip"), p.get("dst_ip"), p.get("dns_query")):
                    ctx.update({k: p.get(k) for k in ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")})
                    break
            self._handle_signals([sig], ctx, ctx["timestamp"], origin="intel")

    def _on_blocklist_update(self, info: dict) -> None:
        if info.get("ok"):
            msg = f"Blocklist feeds refreshed: +{info.get('added', 0)} entries (total {self._blocklist.size} IPs/ranges)"
            sev = "info"
        else:
            msg = "Blocklist feeds unreachable — using the local blocklist"
            sev = "low"
        try:
            self._emit("system", "config", "blocklist_update", msg, severity=sev, data=info)
        except Exception:  # noqa: BLE001
            logger.debug("blocklist event failed", exc_info=True)

    # ==================================================================
    # ML
    # ==================================================================
    def _ml_score(self, pkt: dict, ts: float) -> float:
        model = self._model
        if model is None:
            return 0.0
        try:
            decision = float(model.decision_function([self._features(pkt, ts)])[0])
        except Exception as exc:  # noqa: BLE001
            logger.debug("ML scoring error: %s", exc)
            return 0.0
        return round(min(60.0, abs(decision) * 30), 2) if decision < 0 else 0.0

    def _train_model(self) -> None:
        if self._ml_training:
            return
        self._ml_training = True
        try:
            from sklearn.ensemble import IsolationForest
            X = np.array(list(self._ml_buf), dtype=float)
            if X.ndim != 2 or len(X) < 50:   # buffer cleared by reset() meanwhile
                return
            model = IsolationForest(n_estimators=self._n_estimators, contamination=self._contamination,
                                    random_state=42)
            model.fit(X)
            with self._model_lock:
                self._model = model
            first = not self._model_trained
            self._model_trained = True
            self._ml_samples_since_train = 0
            self._ml_last_train = time.time()
            self._emit("system", "system", "model_trained",
                       f"Anomaly model {'trained' if first else 'retrained'} on {len(X)} traffic samples",
                       data={"samples": len(X)})
            logger.info("Isolation Forest trained on %d samples", len(X))
        except Exception as exc:  # noqa: BLE001
            logger.error("Model training failed: %s", exc)
        finally:
            self._ml_training = False

    # ==================================================================
    # Maintenance
    # ==================================================================
    def _maintenance_loop(self) -> None:
        tick = 0
        last_purge = time.time() - 3600 + 60  # first purge one minute after start
        while not self._stop.wait(1.0):
            tick += 1
            try:
                now = time.time()
                self._roll_day()
                if tick % 5 == 0:
                    with self._lock:
                        self._clean_dedup(now)
                if tick % 10 == 0:
                    self._behavioral_engine.cleanup(now)
                    self._dpi.cleanup(now)
                    with self._lock:
                        self._inventory.evict()
                        snapshot = self._inventory.dirty_snapshot()
                        gone = self._inventory.take_evicted()
                    self._storage.save_assets(snapshot)
                    self._storage.delete_assets(gone)
                    self._incidents.evict(now)
                learned = self._inventory.poll_learning_end()
                if learned is not None:
                    self._emit("system", "inventory", "learning_complete",
                               f"Device learning period finished: {learned} LAN devices marked as expected. "
                               f"New devices will now raise alerts.", data={"learned": learned})
                if not self._learning_saved and not self._inventory.learning:
                    self._learning_saved = True
                    self._storage.set_state("learning_done", True)
                if tick % 60 == 0:
                    self._enforce_storage_caps()
                n = len(self._ml_buf)
                if not self._model_trained and n >= 500:
                    self._train_model()
                elif self._model_trained and self._ml_samples_since_train >= self._retrain_every \
                        and now - self._ml_last_train >= self._retrain_interval:
                    self._train_model()
                if now - last_purge >= 3600:
                    last_purge = now
                    if self._max_log_age_days > 0:
                        res = self._storage.purge(self._max_log_age_days)
                        if any(res.values()):
                            self._emit("system", "system", "retention_purge",
                                       f"Retention: removed records older than {self._max_log_age_days:g} days "
                                       f"({', '.join(f'{v} {k}' for k, v in res.items() if v)})", data=res)
            except Exception:  # noqa: BLE001
                logger.exception("Maintenance tick failed")

    def _clean_dedup(self, now: float) -> None:
        # dedup times are packet times: measure staleness against the newest packet seen
        # (an imported capture of old traffic keeps its dedup state), never beyond wall + 60 s
        ref = min(self._max_pkt_ts or now, now + 60)
        self._clean_dedup_at(ref, now)

    def _clean_dedup_at(self, ref: float, now: float) -> None:
        stale = ref - self._dedup_cooldown * 10
        bo = self._dedup_backoff
        for k in [k for k, t in self._dedup.items() if t < stale and (k not in bo or t < ref - bo[k])]:
            del self._dedup[k]
            bo.pop(k, None)
        for k in [k for k in bo if k not in self._dedup]:
            del bo[k]
        for k in [k for k, w in self._auth_fail.items() if now - w.last > self._router_bf_window * 2]:
            del self._auth_fail[k]
        for sec in [s for s in self._buckets if s < now - 3700]:
            del self._buckets[sec]

    def _enforce_storage_caps(self) -> dict:
        """storage.max_packets / max_events / max_alerts (0 = unlimited): drop the oldest rows."""
        res = self._storage.enforce_caps({"packets": self._max_packets, "events": self._max_events,
                                          "alerts": self._max_alerts})
        if any(res.values()):
            logger.info("Storage cap: removed oldest rows %s", res)
        return res

    def purge_old_records(self, max_age_days: Optional[float] = None) -> dict:
        """Retention purge by wall-clock insertion time (not packet time), in chunks."""
        return self._storage.purge(self._max_log_age_days if max_age_days is None else max_age_days)

    # ==================================================================
    # Stats / risk
    # ==================================================================
    def _bucket_sum(self, seconds: int, now: Optional[float] = None) -> tuple[int, int, int]:
        now_i = int(now or time.time())
        p = b = t = 0
        for sec in range(now_i - seconds + 1, now_i + 1):
            bk = self._buckets.get(sec)
            if bk:
                p += bk[0]
                b += bk[1]
                t += bk[2]
        return p, b, t

    def get_live_stats(self) -> dict:
        self._roll_day()
        with self._lock:
            p60, b60, _ = self._bucket_sum(int(self._recent_window))
            p10, b10, _ = self._bucket_sum(10)
            inc = self._incidents.open_counts()
            counts = self._inventory.counts()
            return {
                "total_packets": self._packet_count,
                "threats_today": self._threats_today,
                "alerts_total": self._alerts_total,
                "packets_last_minute": p60,
                "pps": round(p10 / 10.0, 2),
                "bps": round(b10 * 8 / 10.0, 1),
                "avg_pkt_size": round(b60 / p60, 1) if p60 else 0,
                "open_incidents": inc["total"],
                "assets_total": counts["total"],
                "assets_lan": counts["lan"],
                "assets_wan": counts["wan"],
                "assets_foreign_private": counts["foreign_private"],
                "assets_unexpected": counts["unexpected"],
                "data_mode_mismatch": self.data_mode_mismatch,
                "blocked_ips": len(self._blocked),
                "scanning_active": (time.time() - self._last_packet_wall) < 15,
                "mode": self.mode,
                "model_trained": self._model_trained,
                "geoip_available": self._geoip.available,
                "blocklist_size": self._blocklist.size,
                "blocklist_stats": self._blocklist_updater.get_stats(),
                "learning": self._inventory.learning,
                "learning_remaining_s": round(self._inventory.learning_remaining(), 1),
                "intel": dict(self._intel.stats),
                "uptime_s": round(time.time() - self._started_at, 1),
                "version": VERSION,
            }

    def get_risk_summary(self) -> dict:
        now = time.time()
        drivers: list[str] = []
        with self._lock:
            active = self._incidents.active()
            unexpected = self._inventory.unexpected_assets()
            max_risk, max_ip = self._inventory.max_risk()
            label = self._inventory.label
        rows = self._storage.query("SELECT severity, COUNT(*) AS n FROM alerts WHERE COALESCE(created_at, timestamp) "
                                   ">= ? GROUP BY severity", (now - 3600,))
        recent = {r["severity"]: r["n"] for r in rows}
        inc_pts = 0.0
        sev_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for inc in active:
            sev_count[inc["severity"]] = sev_count.get(inc["severity"], 0) + 1
            inc_pts += {"CRITICAL": 40, "HIGH": 22, "MEDIUM": 10}.get(inc["severity"], 8)
        inc_pts = min(60.0, inc_pts)
        if active:
            parts = [f"{v} {k.lower()}" for k, v in sev_count.items() if v]
            drivers.append(f"{len(active)} open incident{'s' if len(active) != 1 else ''} ({', '.join(parts)})")
            worst = max(active, key=lambda i: ({"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}.get(i["severity"], 0),
                                               i["updated_at"]))
            drivers.append(f"Most serious: {worst['title']}")
        unexp_pts = min(25.0, 10.0 * len(unexpected))
        if unexpected:
            names = ", ".join(label(a["ip"]) for a in unexpected[:3])
            drivers.append(f"{len(unexpected)} unexpected or suspicious device{'s' if len(unexpected) != 1 else ''} "
                           f"on your network: {names}")
        rec_pts = min(30.0, 8 * recent.get("CRITICAL", 0) + 4 * recent.get("HIGH", 0) + 1.5 * recent.get("MEDIUM", 0))
        n_recent = sum(recent.values())
        if n_recent:
            drivers.append(f"{n_recent} alert{'s' if n_recent != 1 else ''} in the last hour "
                           f"({recent.get('CRITICAL', 0)} critical, {recent.get('HIGH', 0)} high)")
        asset_pts = 0.25 * max_risk
        if max_risk >= 30 and max_ip:
            drivers.append(f"Highest-risk host: {label(max_ip)} (risk {max_risk:.0f}/100)")
        if self._blocked:
            drivers.append(f"{len(self._blocked)} address{'es' if len(self._blocked) != 1 else ''} contained by you")
        score = round(min(100.0, inc_pts + unexp_pts + rec_pts + asset_pts), 1)
        level = ("low" if score < 15 else "guarded" if score < 35 else "elevated" if score < 60
                 else "high" if score < 80 else "severe")
        if not drivers:
            drivers.append("No open incidents or unexpected devices — the network looks normal")
        return {"score": score, "level": level, "drivers": drivers}

    # ==================================================================
    # Traffic queries
    # ==================================================================
    def get_recent_packets(self, limit: int = 200, threats_only: bool = False) -> list[dict]:
        """Newest first."""
        with self._lock:
            src = self._recent_threats if threats_only else self._recent
            items = list(src)[-max(1, int(limit)):]
        items.reverse()
        return [dict(p) for p in items]

    def get_traffic_series(self, seconds: int = 300, bucket: int = 5) -> list[dict]:
        seconds = max(1, min(int(seconds), 3600))
        bucket = max(1, int(bucket))
        now = int(time.time())
        start = now - seconds + 1
        start -= start % bucket
        out = []
        with self._lock:
            for b0 in range(start, now + 1, bucket):
                p = by = t = 0
                for sec in range(b0, b0 + bucket):
                    bk = self._buckets.get(sec)
                    if bk:
                        p += bk[0]
                        by += bk[1]
                        t += bk[2]
                out.append({"ts": b0, "packets": p, "bytes": by, "threats": t})
        return out

    def get_protocol_breakdown(self, seconds: int = 300) -> list[dict]:
        now = int(time.time())
        agg: dict[str, list] = {}
        with self._lock:
            for sec in range(now - int(seconds) + 1, now + 1):
                bk = self._buckets.get(sec)
                if not bk:
                    continue
                for proto, (p, b) in bk[3].items():
                    e = agg.setdefault(proto, [0, 0])
                    e[0] += p
                    e[1] += b
        return sorted(({"protocol": k, "packets": v[0], "bytes": v[1]} for k, v in agg.items()),
                      key=lambda d: d["packets"], reverse=True)

    def get_top_talkers(self, seconds: int = 300, limit: int = 10) -> list[dict]:
        now = int(time.time())
        agg: dict[str, list] = {}
        with self._lock:
            for sec in range(now - int(seconds) + 1, now + 1):
                bk = self._buckets.get(sec)
                if not bk:
                    continue
                for ip, (p, b) in bk[4].items():
                    e = agg.setdefault(ip, [0, 0])
                    e[0] += p
                    e[1] += b
            label = self._inventory.label
            rows = sorted(agg.items(), key=lambda kv: kv[1][1], reverse=True)[: max(1, int(limit))]
            return [{"ip": ip, "packets": v[0], "bytes": v[1], "label": label(ip), "zone": self.net.zone(ip)}
                    for ip, v in rows]

    def get_packets_in_range(self, from_ts: float, to_ts: float, limit: int = 1000) -> list[dict]:
        self._storage.flush(2.0)
        return self._storage.query("SELECT * FROM packets WHERE timestamp >= ? AND timestamp <= ? "
                                   "ORDER BY timestamp DESC LIMIT ?", (from_ts, to_ts, int(limit)))

    # ==================================================================
    # Alerts
    # ==================================================================
    @staticmethod
    def _alert_row(r: dict) -> dict:
        a = dict(r)
        a.pop("created_at", None)
        t = a.get("threat_type") or "UNKNOWN"
        try:
            a["mitre"] = json.loads(a["mitre"]) if a.get("mitre") else mitre.mitre_for(t, a.get("direction") or "")
        except (TypeError, ValueError):
            a["mitre"] = mitre.mitre_for(t)
        try:
            a["signals"] = json.loads(a["signals"]) if a.get("signals") else [{"type": t, "score": a.get("score")}]
        except (TypeError, ValueError):
            a["signals"] = []
        info = mitre.info(t)
        a["title"] = a.get("title") or info.get("title") or t.replace("_", " ").title()
        a["description"] = a.get("description") or ""
        a["recommendation"] = a.get("recommendation") or info.get("recommendation", "")
        if a.get("severity") == "HIGH" and (a.get("score") or 0) >= 95:
            a["severity"] = "CRITICAL"
        return a

    @staticmethod
    def _sev_filter(severity) -> tuple[str, list]:
        if not severity:
            return "", []
        vals = severity if isinstance(severity, (list, tuple)) else str(severity).split(",")
        vals = [v.strip().upper() for v in vals if v.strip()]
        if len(vals) == 1 and vals[0].endswith("+"):
            order = ["MEDIUM", "HIGH", "CRITICAL"]
            base = vals[0][:-1]
            vals = order[order.index(base):] if base in order else vals
        if not vals:
            return "", []
        return f" WHERE severity IN ({','.join('?' * len(vals))})", vals

    def get_recent_alerts(self, limit: int = 50, severity=None) -> list[dict]:
        where, params = self._sev_filter(severity)
        rows = self._storage.query(f"SELECT * FROM alerts{where} ORDER BY timestamp DESC, id DESC LIMIT ?",
                                   params + [int(limit)])
        return [self._alert_row(r) for r in rows]

    def get_alert(self, alert_id: int) -> Optional[dict]:
        try:
            alert_id = int(alert_id)
        except (TypeError, ValueError):
            return None
        if not 0 <= alert_id <= _INT64_MAX:
            return None
        rows = self._storage.query("SELECT * FROM alerts WHERE id=?", (alert_id,))
        return self._alert_row(rows[0]) if rows else None

    def mark_notified(self, alert_id: int) -> bool:
        """Record that an alert was delivered by email or webhook (sets alerts.notified = 1)."""
        try:
            alert_id = int(alert_id)
        except (TypeError, ValueError):
            return False
        if not 0 <= alert_id <= _INT64_MAX:
            return False
        cur = self._storage.execute("UPDATE alerts SET notified=1 WHERE id=?", (alert_id,))
        return bool(getattr(cur, "rowcount", 0))

    def get_alerts_in_range(self, from_ts: float, to_ts: float, limit: int = 500) -> list[dict]:
        rows = self._storage.query("SELECT * FROM alerts WHERE timestamp >= ? AND timestamp <= ? "
                                   "ORDER BY timestamp DESC LIMIT ?", (from_ts, to_ts, int(limit)))
        return [self._alert_row(r) for r in rows]

    def get_top_threats(self, limit: int = 20) -> list[dict]:
        return self._storage.query("""
            SELECT src_ip, dst_ip, threat_type, COUNT(*) AS count, MAX(score) AS max_score
            FROM alerts GROUP BY src_ip, dst_ip, threat_type
            ORDER BY count DESC, max_score DESC LIMIT ?""", (int(limit),))

    def get_threat_type_breakdown(self) -> list[dict]:
        return self._storage.query("""
            SELECT threat_type, COUNT(*) AS count, AVG(score) AS avg_score
            FROM alerts GROUP BY threat_type ORDER BY count DESC""")

    # ==================================================================
    # IP table
    # ==================================================================
    def get_ip_table(self, limit: Optional[int] = None) -> list[dict]:
        """The IP table. limit=N: every LAN / foreign-private asset plus the top N WAN assets
        by risk then bytes (use for frequent pushes, e.g. the WS `ips` topic)."""
        with self._lock:
            return self._inventory.table(limit)

    def get_devices(self) -> list[dict]:
        return self.get_ip_table()

    def get_behavioral_profiles(self) -> list[dict]:
        return self._behavioral_engine.get_profiles()

    def get_ip_detail(self, ip: str) -> Optional[dict]:
        with self._lock:
            asset = self._inventory.get(ip)
            pkts = [dict(p) for p in reversed(self._recent) if ip in (p.get("src_ip"), p.get("dst_ip"))][:50]
        alerts = [self._alert_row(r) for r in self._storage.query(
            "SELECT * FROM alerts WHERE src_ip=? OR dst_ip=? ORDER BY timestamp DESC LIMIT 50", (ip, ip))]
        events = self._siem.search(ip=ip, limit=50)["events"]
        if asset is None and not alerts and not events:
            return None
        if len(pkts) < 5:
            self._storage.flush(1.0)
            pkts = self._storage.query("SELECT * FROM packets WHERE src_ip=? OR dst_ip=? ORDER BY timestamp DESC "
                                       "LIMIT 50", (ip, ip)) or pkts
        if asset is None:
            asset = {"ip": ip, "zone": self.net.zone(ip), "status": "unknown", "flags": [], "risk": 0}
        incidents = [i for i in self._incidents.list(limit=200) if ip in i["ips"]][:20]
        return {"asset": asset, "alerts": alerts, "events": events, "packets": pkts, "incidents": incidents}

    @staticmethod
    def _valid_ip(ip: str) -> str:
        try:
            return str(ipaddress.ip_address(str(ip).strip()))
        except ValueError as exc:
            raise ValueError(f"invalid IP address: {ip!r}") from exc

    def set_ip_status(self, ip: str, status: str, note: str = "") -> dict:
        ip = self._valid_ip(ip)
        status = (status or "").lower().strip()
        if status == "blocked":
            return self.block_ip(ip, note)
        with self._lock:
            was_blocked = ip in self._blocked
            asset = self._inventory.set_status(ip, status, note)
        if was_blocked:
            self.unblock_ip(ip)
            asset = self._inventory.get(ip) or asset
        self._emit("response", "inventory", "status_changed",
                   f"{self._inventory.label(ip)} marked as {status}" + (f": {note}" if note else ""),
                   severity="info", src_ip=ip, data={"status": status, "note": note})
        return asset

    def block_ip(self, ip: str, reason: str = "") -> dict:
        ip = self._valid_ip(ip)
        with self._lock:
            self._blocked.add(ip)
            self._inventory.set_blocked(ip, True)
            self._storage.set_state("blocked_ips", sorted(self._blocked))
            incs = self._incidents.add_timeline(
                ip, f"Containment: {ip} blocked by user" + (f" — {reason}" if reason else ""))
            asset = self._inventory.get(ip)
        self._emit("response", "inventory", "blocked",
                   f"Blocked {self._inventory.label(ip)}" + (f": {reason}" if reason else "")
                   + " (HomeGuard flags its traffic; add it to your router firewall to drop it)",
                   severity="medium", src_ip=ip, data={"reason": reason})
        for inc in incs:
            self._dispatch(self._incident_cb, inc)
        return asset

    def unblock_ip(self, ip: str) -> dict:
        ip = self._valid_ip(ip)
        with self._lock:
            was = ip in self._blocked
            self._blocked.discard(ip)
            self._inventory.set_blocked(ip, False)
            self._storage.set_state("blocked_ips", sorted(self._blocked))
            incs = self._incidents.add_timeline(ip, f"Containment lifted: {ip} unblocked") if was else []
            asset = self._inventory.get(ip) or {"ip": ip, "status": "unknown"}
        if was:
            self._emit("response", "inventory", "unblocked", f"Unblocked {self._inventory.label(ip)}",
                       severity="info", src_ip=ip)
        for inc in incs:
            self._dispatch(self._incident_cb, inc)
        return asset

    def get_router_leases(self) -> list[dict]:
        return self._inventory.lease_list()

    # ==================================================================
    # Incidents / MITRE / rules
    # ==================================================================
    def get_incidents(self, status=None, limit: int = 100) -> list[dict]:
        return self._incidents.list(status, limit)

    def get_incident(self, incident_id: int) -> Optional[dict]:
        return self._incidents.get(incident_id)

    def update_incident(self, incident_id: int, status: Optional[str] = None, note: Optional[str] = None) -> Optional[dict]:
        with self._lock:
            before = self._incidents.get(incident_id)
            inc = self._incidents.update(incident_id, status, note)
        if inc is None:
            return None
        parts = []
        if status and before and before["status"] != inc["status"]:
            parts.append(f"status {before['status']} → {inc['status']}")
        if note:
            parts.append(f"note: {note[:200]}")
        if parts:
            self._emit("response", "incident", "status_changed" if status else "note",
                       f"Incident #{inc['id']} ({inc['title']}): {'; '.join(parts)}",
                       data={"incident_id": inc["id"], "status": inc["status"]})
        self._dispatch(self._incident_cb, inc)
        return inc

    def get_mitre_coverage(self) -> list[dict]:
        rule_types = {r["type"]: (r["meta"].get("mitre") or {"tactic": "Execution", "technique": "Custom detection rule",
                                                              "id": "CUSTOM"})
                      for r in self._rules.rules}
        catalog = mitre.coverage_catalog(rule_types)
        hits_by_id: dict[str, int] = {}
        hits_by_type: dict[str, int] = {}
        for r in self._storage.query("SELECT mitre, threat_type, COUNT(*) AS n FROM alerts GROUP BY mitre, threat_type"):
            try:
                mid = json.loads(r["mitre"]).get("id") if r["mitre"] else mitre.mitre_for(r["threat_type"])["id"]
            except (TypeError, ValueError, AttributeError):
                mid = None
            if mid:
                hits_by_id[mid] = hits_by_id.get(mid, 0) + r["n"]
            hits_by_type[r["threat_type"]] = hits_by_type.get(r["threat_type"], 0) + r["n"]
        for tac in catalog:
            for tech in tac["techniques"]:
                tech["hits"] = hits_by_id.get(tech["id"], 0)
                tech["hits_by_type"] = {t: hits_by_type.get(t, 0) for t in tech["threat_types"]}
        return catalog

    def get_rules(self) -> list[dict]:
        b = self._behavioral_engine
        d = self._dpi
        builtin = [
            ("BLOCKLIST_IP_MATCH", "Traffic to/from an IP or CIDR on the blocklist", 92, {"entries": self._blocklist.size}),
            ("BLOCKLIST_DOMAIN_MATCH", "DNS lookup of a blocklisted domain (label-boundary match)", 90,
             {"domains": len(self._blocklist.domains)}),
            ("SUSPICIOUS_PORT", "Connection to a hacker-tool port", 80, {"ports": sorted(SUSPICIOUS_PORTS)}),
            ("RISKY_SERVICE_PORT", "Inbound connection from the internet to a risky service", 76,
             {"ports": sorted(RISKY_INBOUND)}),
            ("PORT_SCAN", "Many ports on one host, or one port on many hosts", 82,
             {"ports": b.scan_threshold, "hosts": b.sweep_threshold, "window_s": b.scan_window}),
            ("BRUTE_FORCE", "Repeated connection attempts / failed logins to an auth service", 82,
             {"attempts": b.brute_threshold, "failures": b.brute_fail_threshold, "window_s": b.brute_window,
              "ports": sorted(b.brute_ports)}),
            ("BRUTE_FORCE_SUCCESS", "Successful login after failures", 96, {"min_failures": 3}),
            ("DDOS_INDICATOR", "Flood toward one target", 88,
             {"packets": b.ddos_threshold, "window_s": b.ddos_window, "min_sources": b.ddos_min_sources}),
            ("C2_BEACONING", "Machine-regular check-ins to an internet host", 78,
             {"min_intervals": b.beacon_min, "max_cv": b.beacon_max_cv}),
            ("DNS_TUNNELING", "Long / encoded DNS labels, or many of them under one domain", 86,
             {"label_len": d._dns_len_threshold, "volume": d._dns_volume}),
            ("DATA_EXFILTRATION", "Large asymmetric upload to one internet host", 82,
             {"bytes": d._exfil_bytes, "window_s": d._exfil_window}),
            ("ARP_SPOOFING", "IP→MAC rebinding (gateway = critical) or one MAC for many IPs", 90, {}),
            ("ROGUE_DEVICE", "MAC does not match DHCP lease, or cloned MAC", 86, {}),
            ("NEW_DEVICE", "Unknown LAN device after the learning period", 72,
             {"learning_s": self._inventory._learning_period}),
            ("UNEXPECTED_SUBNET", "Private address outside the home networks", 78, {}),
            ("IOT_BOTNET", "Telnet attempts to many hosts (Mirai-style)", 88, {"hosts": b.iot_threshold}),
            ("BLOCKED_IP_TRAFFIC", "Traffic involving an address you blocked", 72, {}),
            ("ROUTER_BRUTE_FORCE", "Repeated router admin login failures (router/syslog events)", 84,
             {"failures": self._router_bf_threshold, "window_s": self._router_bf_window}),
            ("UPNP_PORT_OPENED", "A device opened an internet port mapping via UPnP", 74, {}),
            ("ML_ANOMALY", "Isolation-forest anomaly (supporting signal only, max 60)", 60, {}),
        ]
        out = [{"name": mitre.info(t).get("title") or t, "type": t, "kind": "builtin", "enabled": True,
                "score": s, "description": desc, "mitre": mitre.mitre_for(t), "thresholds": th}
               for t, desc, s, th in builtin]
        for r in self._rules.rules:
            out.append({"name": r["name"], "type": r["type"], "kind": "custom", "enabled": r["enabled"],
                        "score": r["score"], "logic": r["logic"], "conditions": r["conditions"],
                        "description": r["meta"].get("description") or r["meta"].get("title") or r["name"],
                        "mitre": r["meta"].get("mitre") or {}, "dedup": r["dedup"]})
        return out

    def reload_rules(self) -> dict:
        with self._lock:
            n = self._rules.reload(self._rules_path)
            errors = list(self._rules.errors)
        self._emit("system", "config", "rules_reloaded",
                   f"Custom rules reloaded: {n} rule{'s' if n != 1 else ''}"
                   + (f", {len(errors)} error(s)" if errors else ""),
                   severity="low" if errors else "info", data={"count": n, "errors": errors})
        return {"count": n, "errors": errors}

    # ==================================================================
    # Lifecycle
    # ==================================================================
    def reset(self) -> None:
        with self._lock:
            self._storage.wipe()
            self._init_runtime_state()
            self._inventory.reset()
            self._incidents.reset()
            self._behavioral_engine.reset()
            self._dpi.reset()
            self._alerts_total = 0
            self._threats_today = 0
            self._ml_buf.clear()
            self._ml_samples_since_train = 0
            with self._model_lock:
                self._model = None
            self._model_trained = False
            self.epoch += 1
        self._emit("system", "system", "reset", "All data wiped — fresh start (demo reset)",
                   data={"epoch": self.epoch})

    def shutdown(self) -> None:
        if self._closed:
            return
        self._stop.set()
        self._blocklist_updater.stop()
        self._intel.stop()
        if self._arp_poller:
            self._arp_poller.stop()
        self._maint.join(timeout=5)
        try:
            self._storage.save_assets(self._inventory.dirty_snapshot())
            self._storage.delete_assets(self._inventory.take_evicted())
        except Exception:  # noqa: BLE001
            logger.debug("asset save on shutdown failed", exc_info=True)
        self._storage.flush(5)
        self._closed = True
        self._cbq.put(None)
        self._dispatcher.join(timeout=5)
        self._blocklist_updater.join(1)
        self._intel.join(1)
        if self._arp_poller:
            self._arp_poller.join(1)
        self._storage.close()
        logger.info("ThreatEngine shut down")
