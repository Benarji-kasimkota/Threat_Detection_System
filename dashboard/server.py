"""
HomeGuard SOC — dashboard server (FastAPI). Contract §8 (HTTP) and §9 (WebSocket).

Run it with ``python run.py`` (recommended), ``python -m dashboard.server`` or
``uvicorn dashboard.server:app``. Tests build an isolated app with
``create_app(config={...})``: importing this module starts no threads; the
engine, simulator, capture agent, syslog receiver and WebSocket broadcaster
start in the app lifespan and stop when it ends.

Main pieces
* ``Runtime``  — everything one running app owns (engine, simulator, …) plus
  the engine/simulator callbacks.
* ``WSHub``    — one broadcaster. Worker threads hand messages to the event
  loop with ``call_soon_threadsafe``; every client has its own bounded send
  queue (drop-oldest) and sender task, so a slow browser never stalls others.
* ``create_app`` — routes, auth, security middleware, lifespan.
"""

from __future__ import annotations

import asyncio
import copy
import csv
import io
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import socket
import sys
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket  # noqa: E402
from fastapi.exceptions import RequestValidationError  # noqa: E402
from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse, RedirectResponse,  # noqa: E402
                               Response, StreamingResponse)
from fastapi.staticfiles import StaticFiles  # noqa: E402
from starlette.exceptions import HTTPException as StarletteHTTPException  # noqa: E402
from starlette.websockets import WebSocketDisconnect, WebSocketState  # noqa: E402

from dashboard.auth import COOKIE_NAME, AuthManager, client_ip, is_authenticated, is_ip  # noqa: E402

logger = logging.getLogger("homeguard.server")

VERSION = "3.0.0"
DASHBOARD_DIR = Path(__file__).resolve().parent
STATIC_DIR = DASHBOARD_DIR / "static"
DEFAULT_CONFIG_PATH = ROOT / "config.yaml"

IP_STATUSES = ("trusted", "known", "new", "unknown", "suspicious", "malicious", "blocked")
INCIDENT_STATUSES = ("open", "investigating", "contained", "resolved")
ALERT_SEVERITIES = ("MEDIUM", "HIGH", "CRITICAL")
EVENT_SEVERITIES = ("info", "low", "medium", "high", "critical")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_TOKEN_RX = re.compile(r"^[A-Za-z0-9_.,-]{1,80}$")
_SCENARIO_RX = re.compile(r"^[a-z0-9_]{1,64}$")
_CSV_RISKY = ("=", "+", "-", "@", "\t", "\r")


# ===========================================================================
# Config & logging
# ===========================================================================

def load_config(path: Optional[str] = None) -> dict:
    p = Path(path or os.environ.get("HOMEGUARD_CONFIG") or DEFAULT_CONFIG_PATH)
    with open(p, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    if not isinstance(cfg, dict):
        raise ValueError(f"{p} does not contain a YAML mapping")
    return cfg


def cfg_get(cfg: dict, dotted: str, default: Any = None) -> Any:
    node: Any = cfg or {}
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return default if node is None else node


DEFAULT_DB = "logs.db"          # config.yaml's database.path: the live database
DEFAULT_SIM_DB = "logs-sim.db"  # simulate mode's own database, so demo data never shows up in live mode (R-2)


def resolve_db_path(cfg: dict) -> str:
    """Pick (and write back into ``cfg``) the database for this run's mode.

    Live mode uses ``database.path``. Simulate mode uses ``database.sim_path`` if set, else
    ``logs-sim.db`` when ``database.path`` is still the shipped default; a custom ``database.path``
    (or ``run.py --db``) is an explicit choice and is used as given in either mode.
    """
    db = cfg.get("database")
    if not isinstance(db, dict):
        db = cfg["database"] = {}
    path = str(db.get("path") or DEFAULT_DB)
    if db.get("_resolved"):  # already decided (run.py resolves before the app starts)
        return path
    if bool(cfg_get(cfg, "network.simulate", True)) and not db.get("_explicit"):
        if db.get("sim_path"):
            path = str(db["sim_path"])
        elif Path(path).name == DEFAULT_DB and Path(path).parent == Path("."):
            path = DEFAULT_SIM_DB
    db.pop("_explicit", None)
    db["path"] = path
    db["_resolved"] = True
    return path


def _is_loopback_host(host: str) -> bool:
    h = str(host or "").strip().strip("[]").lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def insecure_no_auth_allowed(cfg: dict) -> bool:
    return bool(cfg_get(cfg, "dashboard.insecure_no_auth", False))


def _enforce_bind_policy(cfg: dict) -> None:
    """R-18: refuse to start on a non-loopback dashboard.host with auth off (run.py checks this too)."""
    host = str(cfg_get(cfg, "dashboard.host", "127.0.0.1"))
    auth_on = bool(cfg_get(cfg, "auth.enabled", False))
    if not auth_on and not _is_loopback_host(host) and not insecure_no_auth_allowed(cfg):
        msg = (f"Refusing to start: dashboard.host is {host} with auth disabled, so anyone on the network could "
               f"control HomeGuard. Enable auth (python -m dashboard.auth prints a password hash), or set "
               f"dashboard.insecure_no_auth: true if you really mean it.")
        logger.error(msg)
        raise RuntimeError(msg)


_LOG_FILES: set[str] = set()


def setup_logging(config: dict) -> None:
    """Idempotent: console handler once per process, a rotating file handler per log file."""
    level = getattr(logging, str(cfg_get(config, "logging.level", "INFO")).upper(), logging.INFO)
    root = logging.getLogger()
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    if not root.handlers:
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        root.addHandler(sh)
    root.setLevel(level)
    log_file = cfg_get(config, "logging.log_file", None)
    if log_file:
        path = Path(log_file)
        path = path if path.is_absolute() else ROOT / path
        if str(path) not in _LOG_FILES:
            try:
                fh = logging.handlers.RotatingFileHandler(path, maxBytes=int(cfg_get(config, "logging.max_bytes", 10_485_760)),
                                                          backupCount=int(cfg_get(config, "logging.backup_count", 3)))
                fh.setFormatter(fmt)
                root.addHandler(fh)
                _LOG_FILES.add(str(path))
            except OSError as exc:
                logger.warning("Cannot open log file %s: %s", path, exc)


def _json_dumps(obj: Any) -> str:
    return json.dumps(obj, default=str, separators=(",", ":"))


def _ws_msg(mtype: str, data: Any) -> str:
    """Serialised WS message. Call it inside asyncio.to_thread for big payloads (R-22: ips, topology, snapshot)."""
    return _json_dumps({"type": mtype, "data": data})


# ===========================================================================
# WebSocket hub
# ===========================================================================

class WSClient:
    def __init__(self, ws: WebSocket, maxsize: int, token: Optional[str]):
        self.ws = ws
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        self.token = token
        self.dropped = 0
        self.sent = 0
        self.connected_at = time.time()
        self.task: Optional[asyncio.Task] = None
        self.closing = False

    def put(self, text: str) -> None:
        try:
            self.queue.put_nowait(text)
        except asyncio.QueueFull:  # drop the oldest message, keep the stream current
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            self.dropped += 1
            try:
                self.queue.put_nowait(text)
            except asyncio.QueueFull:
                pass

    async def sender(self, send_timeout: float) -> None:
        try:
            while True:
                text = await self.queue.get()
                if text is None:
                    break
                await asyncio.wait_for(self.ws.send_text(text), timeout=send_timeout)
                self.sent += 1
        except (asyncio.TimeoutError, WebSocketDisconnect, RuntimeError, OSError):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - e.g. websockets ConnectionClosed
            logger.debug("ws sender ended", exc_info=True)
        finally:
            self.closing = True
            await _safe_close(self.ws, 1011 if self.queue.qsize() else 1000)


async def _safe_close(ws: WebSocket, code: int = 1000) -> None:
    try:
        if ws.application_state == WebSocketState.CONNECTED and ws.client_state == WebSocketState.CONNECTED:
            await ws.close(code=code)
    except Exception:  # noqa: BLE001
        pass


class WSHub:
    """Single broadcaster. ``publish`` (event-loop thread) / ``publish_threadsafe`` (any thread)."""

    def __init__(self, queue_size: int = 500, send_timeout: float = 10.0):
        self.clients: set[WSClient] = set()
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.queue_size = queue_size
        self.send_timeout = send_timeout
        self.published = 0

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop

    def add(self, client: WSClient) -> None:
        self.clients.add(client)
        client.task = asyncio.create_task(client.sender(self.send_timeout))

    def remove(self, client: WSClient) -> None:
        self.clients.discard(client)
        if client.task and not client.task.done():
            client.put(None)  # type: ignore[arg-type]

    def _deliver(self, text: str) -> None:
        self.published += 1
        for c in list(self.clients):
            c.put(text)

    def publish(self, mtype: str, data: Any) -> None:
        """Small messages only: serialises on the event loop. Big ones go through ``publish_text``."""
        if self.clients:
            self._deliver(_ws_msg(mtype, data))

    def publish_text(self, text: str) -> None:
        """Deliver an already-serialised message (built off the event loop with ``_ws_msg``)."""
        if self.clients:
            self._deliver(text)

    def publish_threadsafe(self, mtype: str, data: Any) -> None:
        loop = self.loop
        if loop is None or loop.is_closed() or not self.clients:
            return
        try:
            text = _ws_msg(mtype, data)
            loop.call_soon_threadsafe(self._deliver, text)
        except RuntimeError:  # loop closing during shutdown
            pass
        except Exception:  # noqa: BLE001
            logger.debug("publish_threadsafe failed", exc_info=True)

    async def kick_token(self, token: str, code: int = 4401) -> int:
        n = 0
        for c in list(self.clients):
            if c.token and c.token == token:
                self.remove(c)
                await _safe_close(c.ws, code)
                n += 1
        return n

    async def close_all(self) -> None:
        for c in list(self.clients):
            self.remove(c)
            await _safe_close(c.ws, 1001)

    def stats(self) -> dict:
        return {"clients": len(self.clients), "published": self.published,
                "dropped": sum(c.dropped for c in self.clients)}


# ===========================================================================
# Runtime — one running HomeGuard instance
# ===========================================================================

class Runtime:
    def __init__(self, config: dict):
        self.config = config
        self.engine = None
        self.sim = None
        self.capture = None
        self.syslog = None
        self.notifier = None
        self.auth = AuthManager(config)
        self.hub = WSHub(int(cfg_get(config, "dashboard.ws_queue_size", 500)))
        self.simulate = bool(cfg_get(config, "network.simulate", True))
        self.started_at = time.time()
        self.tasks: list[asyncio.Task] = []
        self._last_pkt_count = 0
        self._login_event_at: dict[str, float] = {}

    # -- lifecycle ------------------------------------------------------------
    def start(self) -> None:
        """Blocking start (run in a worker thread from the lifespan)."""
        from alerts.notifier import Notifier
        from engine.threat_engine import ThreatEngine

        cfg = self.config
        self.notifier = Notifier(cfg, on_delivered=self._mark_notified)
        self.engine = ThreatEngine(cfg, alert_callback=self.on_alert, event_callback=self.on_event,
                                   incident_callback=self.on_incident)
        if self.simulate:
            from simulation import SimulationController
            self.sim = SimulationController(self.engine, cfg, narrate_callback=self.on_narrate)
            if cfg_get(cfg, "simulation.autostart_baseline", True):
                self.sim.start_baseline(float(cfg_get(cfg, "simulation.baseline_rate", 8)))
        else:
            from agent.packet_capture import PacketCaptureAgent
            self.capture = PacketCaptureAgent(cfg, self.engine, on_error=self._capture_error)
            self.capture.start()
            if cfg_get(cfg, "simulation.allow_in_live", False):
                from simulation import SimulationController
                self.sim = SimulationController(self.engine, cfg, narrate_callback=self.on_narrate)
        if cfg_get(cfg, "syslog.enabled", False):
            from agent.syslog_receiver import SyslogReceiver
            self.syslog = SyslogReceiver(cfg, self.engine)
            if not self.syslog.start():
                self.engine.ingest_event({"source": "system", "category": "system", "action": "error",
                                          "severity": "medium", "message": f"Syslog receiver not started: {self.syslog.error}"})
        self._last_pkt_count = 0

    def stop(self) -> None:
        for name, fn in (("simulator", lambda: self.sim and self.sim.shutdown()),
                         ("capture", lambda: self.capture and self.capture.stop()),
                         ("syslog", lambda: self.syslog and self.syslog.stop()),
                         ("engine", lambda: self.engine and self.engine.shutdown()),
                         ("notifier", lambda: self.notifier and self.notifier.close()),
                         ("auth", lambda: self.auth.close())):
            try:
                fn()
            except Exception:  # noqa: BLE001
                logger.exception("Error stopping %s", name)

    def _mark_notified(self, alert_id) -> None:
        """Notifier callback after a successful email/webhook. Uses ``engine.mark_notified`` when the engine
        offers it (requested from Core; a no-op until then)."""
        fn = getattr(self.engine, "mark_notified", None)
        if callable(fn):
            fn(alert_id)

    def _capture_error(self, msg: str) -> None:
        if self.engine is not None:
            self.engine.ingest_event({"source": "system", "category": "system", "action": "capture_error",
                                      "severity": "high", "message": f"Live capture unavailable: {msg}",
                                      "data": {"interface": cfg_get(self.config, "network.interface")}})

    # -- engine / simulator callbacks (worker threads) -------------------------
    def on_alert(self, alert: dict) -> None:
        self.hub.publish_threadsafe("alert", alert)
        if self.notifier is not None:
            self.notifier.handle_alert(alert)

    def on_event(self, event: dict) -> None:
        self.hub.publish_threadsafe("event", event)

    def on_incident(self, incident: dict) -> None:
        self.hub.publish_threadsafe("incident", incident)

    def on_narrate(self, n: dict) -> None:
        if n.get("kind") == "state":
            self.hub.publish_threadsafe("sim", {"status": n.get("status"), "narration": None})
            return
        try:
            status = self.sim.status() if self.sim else None
        except Exception:  # noqa: BLE001
            status = None
        self.hub.publish_threadsafe("sim", {"status": status, "narration": n})

    # -- data builders (blocking; call via asyncio.to_thread) ------------------
    def sim_status(self) -> Optional[dict]:
        return self.sim.status() if self.sim else None

    def topology(self) -> dict:
        eng = self.engine
        table = eng.get_ip_table()
        by_ip = {a["ip"]: a for a in table}
        gw = getattr(getattr(eng, "net", None), "gateway", None) or cfg_get(self.config, "network.gateway")

        def enrich(node: dict) -> dict:
            a = by_ip.get(node.get("ip"))
            if a:
                node.update(status=a.get("status"), risk=a.get("risk"), flags=a.get("flags") or [],
                            expected=a.get("expected"), alerts=a.get("alerts"), blocked=a.get("blocked", False),
                            vendor=a.get("vendor"))
            return node

        if self.sim is not None and self.simulate:
            topo = copy.deepcopy(self.sim.topology())
            topo["source"] = "simulation"
            known = {d["ip"] for d in topo.get("devices", [])} | {topo.get("router", {}).get("ip")}
            for a in table:  # devices the simulator did not declare (rogue, new) appear on the map
                if a.get("zone") in ("lan", "foreign_private") and a["ip"] not in known:
                    topo["devices"].append({"ip": a["ip"], "mac": a.get("mac"), "name": a.get("hostname") or a["ip"],
                                            "type": a.get("device_type") or "unknown", "wireless": False,
                                            "unexpected": True})
            inet = {h.get("ip") for h in topo.get("internet", [])}
            threats = [a for a in table if a.get("zone") == "wan" and a["ip"] not in inet
                       and ((a.get("alerts") or 0) > 0 or a.get("status") in ("suspicious", "malicious", "blocked"))]
            threats.sort(key=lambda a: -(a.get("risk") or 0))
            for a in threats[:12]:
                topo["internet"].append({"ip": a["ip"], "name": a.get("hostname") or a["ip"], "kind": "threat"})
        else:
            router_a = by_ip.get(gw) or next((a for a in table if a.get("role") == "gateway"), None) or {"ip": gw}
            devices = [{"ip": a["ip"], "mac": a.get("mac"), "name": a.get("hostname") or a["ip"],
                        "type": a.get("device_type") or "unknown", "wireless": False,
                        "unexpected": not a.get("expected")}
                       for a in table if a.get("zone") in ("lan", "foreign_private") and a["ip"] != router_a.get("ip")]
            wan = sorted((a for a in table if a.get("zone") == "wan"),
                         key=lambda a: (-(a.get("alerts") or 0), -((a.get("packets_in") or 0) + (a.get("packets_out") or 0))))
            internet = [{"ip": a["ip"], "name": a.get("hostname") or a["ip"],
                         "kind": "threat" if (a.get("alerts") or 0) else "external"} for a in wan[:15]]
            topo = {"router": {"ip": router_a.get("ip"), "mac": router_a.get("mac"),
                               "name": router_a.get("hostname") or "Router", "type": "router"},
                    "devices": devices, "internet": internet, "source": "inventory"}
        enrich(topo["router"])
        for n in topo["devices"]:
            enrich(n)
        for n in topo["internet"]:
            enrich(n)
        return topo

    def snapshot(self) -> dict:
        eng = self.engine
        stats = eng.get_live_stats()
        self._last_pkt_count = max(self._last_pkt_count, int(stats.get("total_packets") or 0))
        return {
            "stats": stats,
            "risk": eng.get_risk_summary(),
            "alerts": eng.get_recent_alerts(30),
            "incidents": eng.get_incidents(limit=20),
            "ips": eng.get_ip_table(),
            "events": eng.search_events(limit=50).get("events", []),
            "sim": self.sim_status(),
            "topology": self.topology(),
            "leases": eng.get_router_leases(),
            "scenarios": self.sim.list_scenarios() if self.sim else [],
            "server": {"version": VERSION, "mode": eng.mode, "simulate": self.simulate, "time": time.time(),
                       "auth_enabled": self.auth.enabled},
        }

    def tick_data(self) -> tuple[dict, dict, list]:
        eng = self.engine
        stats = eng.get_live_stats()
        risk = eng.get_risk_summary()
        count = int(stats.get("total_packets") or 0)
        delta = count - self._last_pkt_count if count >= self._last_pkt_count else count  # reset → counter restarted
        self._last_pkt_count = count
        packets: list = []
        if delta > 0:
            packets = eng.get_recent_packets(min(delta, 60))
            packets.reverse()  # newest last
        return stats, risk, packets

    def health(self) -> dict:
        eng = self.engine
        return {"status": "ok" if eng is not None else "starting", "version": VERSION,
                "engine_version": (eng.get_live_stats().get("version") if eng else None),
                "mode": eng.mode if eng else ("simulation" if self.simulate else "live"),
                "simulate": self.simulate, "uptime_s": round(time.time() - self.started_at, 1),
                "auth_enabled": self.auth.enabled, "ws": self.hub.stats(),
                "capture": self.capture.status() if self.capture else None,
                "syslog": self.syslog.status() if self.syslog else {"enabled": False}}

    def public_config(self) -> dict:
        c = self.config
        keys = {
            "network": ["home_networks", "gateway", "simulate", "interface", "trusted_subnets"],
            "threat_detection": ["threat_score_alert_threshold", "threat_score_high_severity", "threat_score_critical"],
            "behavioral": None, "inventory": None, "incidents": None,
            "simulation": ["baseline_rate", "autostart_baseline", "allow_in_live"],
            "syslog": ["enabled", "host", "port"],
            "dashboard": ["host", "port"],
            "database": ["max_log_age_days"],
            "blocklist": ["auto_update", "refresh_interval_seconds"],
        }
        out: dict[str, Any] = {}
        for sect, allowed in keys.items():
            val = c.get(sect) or {}
            if isinstance(val, dict):
                out[sect] = {k: v for k, v in val.items() if allowed is None or k in allowed}
        out["known_devices"] = len(c.get("known_devices") or [])
        out["auth"] = {"enabled": self.auth.enabled, "session_ttl_hours": round(self.auth.ttl / 3600, 2),
                       "max_failures": self.auth.max_failures, "lockout_window_seconds": self.auth.window}
        out["notifications"] = self.notifier.status() if self.notifier else {}
        return out

    def emit_login_event(self, action: str, ip: str, server: Optional[tuple], severity: str, message: str,
                         user_agent: str = "") -> None:
        if self.engine is None:
            return
        if action == "login_blocked":  # at most one lockout event per IP per 10 s
            now = time.time()
            if now - self._login_event_at.get(ip, 0) < 10:
                return
            self._login_event_at[ip] = now
        host = server[0] if server else None
        port = server[1] if server else None
        if not host or not is_ip(str(host)) or host in ("0.0.0.0", "::"):
            host = "127.0.0.1"
        try:
            self.engine.ingest_event({
                "source": "system", "category": "auth", "action": action, "severity": severity,
                "src_ip": ip if is_ip(ip) else None, "dst_ip": host, "dst_port": port, "protocol": "TCP",
                "message": message, "tags": ["dashboard", "auth"],
                "data": {"service": "dashboard", "client": ip, "user_agent": user_agent[:160]}})
        except Exception:  # noqa: BLE001
            logger.exception("could not record login event")


# ===========================================================================
# Helpers
# ===========================================================================

def _rt(request) -> Runtime:
    rt = getattr(request.app.state, "rt", None)
    if rt is None or rt.engine is None:
        raise HTTPException(status_code=503, detail="HomeGuard is starting up")
    return rt


async def _call(fn: Callable, *args, **kw):
    return await asyncio.to_thread(fn, *args, **kw)


MAX_BODY = 65536          # JSON bodies of API POSTs
MAX_LOGIN_BODY = 4096     # POST /login (form or JSON), read before anyone is authenticated
PCAP_IMPORT_PATHS = ("/pcap/import", "/api/pcap/import")  # keep their own pcap.max_upload_mb limit


def _body_limit(path: str) -> Optional[int]:
    if path in PCAP_IMPORT_PATHS:
        return None
    return MAX_LOGIN_BODY if path == "/login" else MAX_BODY


def _declared_length(request) -> Optional[int]:
    clen = request.headers.get("content-length")
    if clen is None:
        return None
    clen = clen.strip()
    if not clen.isdigit():
        raise HTTPException(status_code=400, detail="invalid Content-Length")
    return int(clen)


async def _read_capped(request: Request, limit: int) -> bytes:
    """Read the request body, refusing it (413) as soon as it is known to exceed ``limit`` bytes (R-7).

    A declared Content-Length over the limit is refused before reading; otherwise the stream is read
    with a running cap, so a chunked or lying client cannot make the server buffer more than ``limit``.
    """
    n = _declared_length(request)
    if n is not None and n > limit:
        raise HTTPException(status_code=413, detail=f"request body too large (limit {limit} bytes)")
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise HTTPException(status_code=413, detail=f"request body too large (limit {limit} bytes)")
    raw = bytes(buf)
    request._body = raw  # lets request.form() / request.body() reuse what was read
    return raw


async def _body(request: Request, limit: int = MAX_BODY) -> dict:
    raw = await _read_capped(request, limit)
    if not raw or not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="request body must be JSON") from None
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="request body must be a JSON object")
    return data


MAX_ROW_ID = 2 ** 63 - 1  # SQLite INTEGER range


def _row_id(value: int, what: str) -> int:
    """BUG-5: ids outside SQLite's INTEGER range cannot exist — answer 404 instead of overflowing."""
    if value < 1 or value > MAX_ROW_ID:
        raise HTTPException(status_code=404, detail=f"{what} {str(value)[:24]} not found")
    return value


def _valid_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"invalid IP address: {str(ip)[:64]!r}") from None


def _text(data: dict, key: str, maxlen: int) -> str:
    v = data.get(key, "")
    if v is None:
        return ""
    if not isinstance(v, (str, int, float)):
        raise HTTPException(status_code=400, detail=f"'{key}' must be a string")
    v = str(v).strip()
    if len(v) > maxlen:
        raise HTTPException(status_code=400, detail=f"'{key}' is longer than {maxlen} characters")
    return v


def _tokens(value: Optional[str], allowed: tuple, name: str, upper: bool) -> Optional[str]:
    if value is None or value == "":
        return None
    parts = []
    for tok in str(value).split(","):
        t = tok.strip()
        t = t.upper() if upper else t.lower()
        base = t[:-1] if t.endswith("+") else t
        if base not in allowed:
            raise HTTPException(status_code=400, detail=f"invalid {name} {tok.strip()[:20]!r}; use one of "
                                                        f"{', '.join(allowed)}")
        parts.append(t)
    return ",".join(parts)


def _plain_token(value: Optional[str], name: str) -> Optional[str]:
    if value is None or value == "":
        return None
    if not _TOKEN_RX.match(value):
        raise HTTPException(status_code=400, detail=f"invalid {name}")
    return value


def _event_filters(q: str, source: Optional[str], category: Optional[str], severity: Optional[str],
                   from_ts: Optional[float], to_ts: Optional[float]) -> dict:
    if len(q or "") > 500:
        raise HTTPException(status_code=400, detail="q is longer than 500 characters")
    if from_ts is not None and to_ts is not None and from_ts > to_ts:
        raise HTTPException(status_code=400, detail="from_ts must be <= to_ts")
    sev = _tokens(severity, EVENT_SEVERITIES, "severity", upper=False)
    return {"q": q or "", "source": _plain_token(source, "source"), "category": _plain_token(category, "category"),
            "severity": sev, "from_ts": from_ts, "to_ts": to_ts}


def _csv_cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        v = json.dumps(v, default=str, separators=(",", ":"))
    s = str(v)
    if s and s[0] in _CSV_RISKY:  # neutralise spreadsheet formula injection
        s = "'" + s
    return s


def _wants_html(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "text/html" in accept and "application/json" not in accept


def _safe_next(target: Optional[str]) -> str:
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


# ===========================================================================
# App factory
# ===========================================================================

def create_app(config: Optional[dict] = None, config_path: Optional[str] = None) -> FastAPI:
    """Build a HomeGuard app. With neither argument, config.yaml is read when the app starts."""
    holder: dict[str, Any] = {"config": copy.deepcopy(config) if config is not None else None}

    def resolve_config() -> dict:
        if holder["config"] is None:
            holder["config"] = load_config(config_path)
        return holder["config"]

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        cfg = resolve_config()
        setup_logging(cfg)
        resolve_db_path(cfg)
        _enforce_bind_policy(cfg)
        rt = Runtime(cfg)
        app.state.rt = rt
        app.state.auth = rt.auth
        rt.hub.bind(asyncio.get_running_loop())
        _configure_hosts(app, cfg)
        STATIC_DIR.mkdir(parents=True, exist_ok=True)
        host = str(cfg_get(cfg, "dashboard.host", "127.0.0.1"))
        app.state.insecure_no_auth = insecure_no_auth_allowed(cfg)
        if not rt.auth.enabled and not _is_loopback_host(host):
            logger.warning("Dashboard host is %s with auth DISABLED — anyone on the network can control HomeGuard. "
                           "Enable auth (see config.yaml) before exposing it.", host)
        await _call(rt.start)
        rt.tasks.append(asyncio.create_task(_ticker(rt), name="hg-ticker"))
        scenario = cfg_get(cfg, "simulation.autorun_scenario", None)
        if scenario and rt.sim is not None:
            rt.tasks.append(asyncio.create_task(_autorun(rt, str(scenario)), name="hg-autorun"))
        logger.info("HomeGuard SOC %s ready (%s mode, auth %s)", VERSION, rt.engine.mode,
                    "on" if rt.auth.enabled else "off")
        try:
            yield
        finally:
            logger.info("HomeGuard shutting down…")
            for t in rt.tasks:
                t.cancel()
            await asyncio.gather(*rt.tasks, return_exceptions=True)
            await rt.hub.close_all()
            await _call(rt.stop)
            rt.hub.loop = None

    app = FastAPI(title="HomeGuard SOC", version=VERSION, lifespan=lifespan, docs_url="/api/docs",
                  redoc_url=None, openapi_url="/api/openapi.json")
    app.state.rt = None
    app.state.auth = AuthManager(config or {}) if config is not None else None
    app.state.allowed_hosts = None
    app.state.cors_origins = set()
    app.state.insecure_no_auth = bool(config is not None and insecure_no_auth_allowed(config))

    cors = list(cfg_get(config or {}, "dashboard.cors_origins", []) or []) if config is not None else []
    if config is None:
        try:  # CORS must be configured before startup; read the file only for this key
            cors = list(cfg_get(load_config(config_path), "dashboard.cors_origins", []) or [])
        except Exception:  # noqa: BLE001
            cors = []
    cors = _clean_cors(cors)
    if cors:
        from fastapi.middleware.cors import CORSMiddleware
        app.add_middleware(CORSMiddleware, allow_origins=cors, allow_credentials=True,
                           allow_methods=["GET", "POST"], allow_headers=["Content-Type"])
    app.state.cors_origins = {o.rstrip("/") for o in cors}

    _install_middleware(app)
    _install_error_handlers(app)
    _install_routes(app)
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR), check_dir=False), name="static")
    return app


def _clean_cors(origins: list) -> list:
    """R-19: only exact origins. A wildcard would let any web page drive the API with the user's cookie."""
    out = []
    for o in origins:
        o = str(o or "").strip().rstrip("/")
        if not o:
            continue
        if "*" in o or o == "null":
            logger.error("dashboard.cors_origins: ignoring %r — wildcards and 'null' are not allowed; list exact "
                         "origins such as http://192.168.1.5:3000", o)
            continue
        out.append(o)
    return out


def _configure_hosts(app: FastAPI, cfg: dict) -> None:
    allowed = [str(h).lower() for h in (cfg_get(cfg, "dashboard.allowed_hosts", []) or [])]
    if "*" in allowed:
        app.state.allowed_hosts = None
        return
    names = {"localhost", "testserver", socket.gethostname().lower()}
    names.add(socket.gethostname().lower().split(".")[0] + ".local")
    dh = str(cfg_get(cfg, "dashboard.host", "")).lower()
    if dh and dh not in ("0.0.0.0", "::"):
        names.add(dh)
    app.state.allowed_hosts = names | set(allowed)


def _host_ok(app: FastAPI, host_header: str) -> bool:
    allowed = app.state.allowed_hosts
    if allowed is None:
        return True
    h = (host_header or "").strip().lower()
    if h.startswith("["):
        h = h[1:h.find("]")] if "]" in h else h
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    if not h:
        return False
    return is_ip(h) or h in allowed or h.endswith(".localhost")


def _origin_ok(app: FastAPI, origin: Optional[str], host_header: str) -> bool:
    if not origin:
        return True
    if origin == "null":
        return False
    if origin.rstrip("/") in app.state.cors_origins:
        return True
    try:
        return urlsplit(origin).netloc.lower() == (host_header or "").lower()
    except ValueError:
        return False


def _local_access_ok(conn) -> bool:
    """R-18: with auth off, refuse connections that arrived on a non-loopback address — this also covers
    ``uvicorn dashboard.server:app --host 0.0.0.0``, where the bind address never reaches the config."""
    auth = getattr(conn.app.state, "auth", None)
    if auth is None or auth.enabled or getattr(conn.app.state, "insecure_no_auth", False):
        return True
    server = conn.scope.get("server")
    if not server or not server[0]:
        return True
    try:
        return ipaddress.ip_address(str(server[0])).is_loopback
    except ValueError:  # not an IP (test client, unix socket): nothing to judge
        return True


def _install_middleware(app: FastAPI) -> None:
    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = request.headers.get("host", "")
        if not _local_access_ok(request):
            return JSONResponse({"error": "dashboard auth is disabled, so HomeGuard only answers on loopback "
                                          "(enable auth to use it from other devices)"}, status_code=403)
        if not _host_ok(app, host):  # DNS-rebinding protection
            return JSONResponse({"error": "host not allowed (add it to dashboard.allowed_hosts)"}, status_code=400)
        if request.method not in SAFE_METHODS and not _origin_ok(app, request.headers.get("origin"), host):
            return JSONResponse({"error": "cross-origin request blocked"}, status_code=403)
        limit = _body_limit(request.url.path) if request.method not in SAFE_METHODS else None
        if limit is not None:  # R-7: refuse a declared-oversize body before routing, auth or any read
            clen = (request.headers.get("content-length") or "").strip()
            if clen and (not clen.isdigit() or int(clen) > limit):
                return JSONResponse({"error": f"request body too large (limit {limit} bytes)"
                                     if clen.isdigit() else "invalid Content-Length"},
                                    status_code=413 if clen.isdigit() else 400)
        if request.url.path in ("/api/docs", "/api/openapi.json") and not is_authenticated(request):
            return JSONResponse({"error": "Authentication required"}, status_code=401)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
        if request.url.path.startswith("/api/") or request.url.path in ("/alerts", "/traffic", "/threats", "/devices",
                                                                         "/behavioral", "/history", "/breakdown"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def _install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        detail = exc.detail if isinstance(exc.detail, str) else (exc.detail or "error")
        return JSONResponse({"error": detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        details = []
        for err in exc.errors():
            loc = ".".join(str(x) for x in err.get("loc", ()) if x not in ("query", "path", "body"))
            details.append(f"{loc}: {err.get('msg')}" if loc else str(err.get("msg")))
        return JSONResponse({"error": "invalid request: " + "; ".join(details)[:500], "details": details},
                            status_code=400)

    @app.exception_handler(Exception)
    async def server_error(request: Request, exc: Exception):
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse({"error": "internal server error"}, status_code=500)


# ===========================================================================
# Background tasks
# ===========================================================================

async def _ticker(rt: Runtime) -> None:
    """stats+risk and packet batches every 1 s, the IP table every 3 s, topology every 5 s
    (only while clients are connected)."""
    tick = 0
    loop = asyncio.get_running_loop()
    next_t = loop.time()
    while True:
        next_t += 1.0
        await asyncio.sleep(max(0.0, next_t - loop.time()))
        tick += 1
        try:
            if not rt.hub.clients:
                rt._last_pkt_count = int(getattr(rt.engine, "_packet_count", rt._last_pkt_count))
                continue
            for text in await _call(_tick_messages, rt, tick):  # built and serialised off the event loop
                rt.hub.publish_text(text)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("ticker failed")
        if loop.time() - next_t > 5:  # fell far behind (suspended host): resync
            next_t = loop.time()


def _tick_messages(rt: Runtime, tick: int) -> list[str]:
    stats, risk, packets = rt.tick_data()
    out = [_ws_msg("stats", {"stats": stats, "risk": risk})]
    if packets:
        out.append(_ws_msg("packets", packets))
    if tick % 3 == 0:
        out.append(_ws_msg("ips", rt.engine.get_ip_table(limit=200)))
    if tick % 5 == 0:
        out.append(_ws_msg("topology", rt.topology()))
    return out


def _ips_msg(rt: Runtime) -> str:
    return _ws_msg("ips", rt.engine.get_ip_table(limit=200))


def _snapshot_msg(rt: Runtime) -> str:
    return _ws_msg("snapshot", rt.snapshot())


async def _autorun(rt: Runtime, scenario: str) -> None:
    delay = float(cfg_get(rt.config, "simulation.autorun_delay_seconds", 5))
    speed = float(cfg_get(rt.config, "simulation.autorun_speed", 1.0))
    await asyncio.sleep(delay)
    try:
        res = await _call(rt.sim.run_scenario, scenario, speed)
        logger.info("Auto-started scenario %s (run %s, ~%ss)", scenario, res.get("run_id"), res.get("duration_s"))
    except ValueError as exc:
        logger.error("Could not auto-run scenario %s: %s", scenario, exc)


# ===========================================================================
# Routes
# ===========================================================================

def _install_routes(app: FastAPI) -> None:  # noqa: C901 - one place for the whole HTTP surface
    from fastapi import APIRouter, Depends

    from dashboard.auth import require_api_auth

    api = APIRouter(dependencies=[Depends(require_api_auth)])

    # ------------------------------------------------------------------ pages / auth
    @app.get("/", include_in_schema=False)
    async def index(request: Request):
        auth = request.app.state.auth
        if auth is not None and auth.enabled and not auth.verify(request.cookies.get(COOKIE_NAME)):
            return RedirectResponse("/login", status_code=302)
        page = DASHBOARD_DIR / "index.html"
        if page.exists():
            return FileResponse(page, headers={"Cache-Control": "no-cache"})
        return HTMLResponse("<!DOCTYPE html><title>HomeGuard</title><p>Dashboard UI not installed yet. "
                            "The API is at <a href='/api/docs'>/api/docs</a>.</p>")

    @app.get("/login", include_in_schema=False)
    async def login_page(request: Request):
        auth = request.app.state.auth
        if auth is None or not auth.enabled or auth.verify(request.cookies.get(COOKIE_NAME)):
            return RedirectResponse("/", status_code=302)
        page = DASHBOARD_DIR / "login.html"
        if page.exists():
            return FileResponse(page, headers={"Cache-Control": "no-cache"})
        return HTMLResponse("<!DOCTYPE html><title>HomeGuard login</title><form method='post' action='/login'>"
                            "<input type='password' name='password' autofocus><button>Sign in</button></form>")

    @app.post("/login", include_in_schema=False)
    async def login(request: Request):
        rt = _rt(request)
        auth = rt.auth
        ip = client_ip(request)
        ctype = request.headers.get("content-type", "")
        as_json = "application/json" in ctype or not _wants_html(request)
        nxt = "/"
        if "application/json" in ctype:
            data = await _body(request, MAX_LOGIN_BODY)
            password = data.get("password", "")
        else:
            await _read_capped(request, MAX_LOGIN_BODY)
            form = await request.form(max_files=0, max_fields=10)
            password = form.get("password", "")
            nxt = _safe_next(str(form.get("next") or "/"))
        password = password if isinstance(password, str) else ""
        if not auth.enabled:
            return JSONResponse({"ok": True, "auth_enabled": False}) if as_json else RedirectResponse(nxt, 303)
        ua = request.headers.get("user-agent", "")
        # R-8: the attempt is counted before bcrypt runs, so N concurrent guesses cannot all be evaluated.
        wait, n = auth.begin_attempt(ip)
        if wait:
            await _call(rt.emit_login_event, "login_blocked", ip, request.scope.get("server"), "medium",
                        f"Dashboard login locked out for {ip} (too many failed attempts)", ua)
            headers = {"Retry-After": str(int(wait + 0.999))}
            msg = f"too many failed logins — try again in {int(wait + 0.999)} s"
            if as_json:
                return JSONResponse({"error": msg, "retry_after": int(wait + 0.999)}, status_code=429, headers=headers)
            return RedirectResponse(f"/login?error=locked&retry={int(wait + 0.999)}", 303, headers=headers) \
                if request.headers.get("sec-fetch-mode") == "navigate" else \
                HTMLResponse(f"<!DOCTYPE html><title>HomeGuard</title><p>{msg}. <a href='/login'>Back</a></p>",
                             status_code=429, headers=headers)
        ok = await asyncio.get_running_loop().run_in_executor(auth.executor, auth.check_password, password)
        if ok:
            auth.clear_failures(ip)
            token = auth.create_session(ip)
            await _call(rt.emit_login_event, "login_success", ip, request.scope.get("server"), "info",
                        f"Dashboard login succeeded from {ip}", ua)
            resp = JSONResponse({"ok": True}) if as_json else RedirectResponse(nxt, 303)
            resp.set_cookie(COOKIE_NAME, token, **auth.cookie_kwargs(request))
            return resp
        await _call(rt.emit_login_event, "login_failed", ip, request.scope.get("server"), "low",
                    f"Failed dashboard login from {ip} ({n} in the last {int(auth.window)} s)", ua)
        if as_json:
            return JSONResponse({"error": "invalid password", "remaining": max(0, auth.max_failures - n)},
                                status_code=401)
        return RedirectResponse("/login?error=1", 303)

    async def _logout(request: Request):
        rt = getattr(request.app.state, "rt", None)
        token = request.cookies.get(COOKIE_NAME)
        if rt is not None and token:
            if rt.auth.revoke(token):
                await _call(rt.emit_login_event, "logout", client_ip(request), request.scope.get("server"), "info",
                            f"Dashboard logout from {client_ip(request)}")
            await rt.hub.kick_token(token)
        resp = JSONResponse({"ok": True}) if not _wants_html(request) else RedirectResponse("/login", 303)
        resp.delete_cookie(COOKIE_NAME, path="/")
        return resp

    app.post("/logout", include_in_schema=False)(_logout)
    app.get("/logout", include_in_schema=False)(_logout)

    @app.get("/api/auth/status")
    async def auth_status(request: Request):
        auth = request.app.state.auth
        enabled = bool(auth and auth.enabled)
        return {"auth_enabled": enabled,
                "authenticated": (not enabled) or auth.verify(request.cookies.get(COOKIE_NAME))}

    # ------------------------------------------------------------------ core API
    @api.get("/api/health")
    async def health(request: Request):
        return await _call(_rt(request).health)

    @api.get("/api/stats")
    async def stats(request: Request):
        return await _call(_rt(request).engine.get_live_stats)

    @api.get("/api/risk")
    async def risk(request: Request):
        return await _call(_rt(request).engine.get_risk_summary)

    @api.get("/api/config")
    async def public_config(request: Request):
        return await _call(_rt(request).public_config)

    @api.get("/api/notifications")
    async def notifications(request: Request):
        rt = _rt(request)
        return rt.notifier.status() if rt.notifier else {}

    # traffic
    @api.get("/api/traffic/series")
    async def traffic_series(request: Request, seconds: int = Query(300, ge=10, le=3600),
                             bucket: int = Query(5, ge=1, le=300)):
        series = await _call(_rt(request).engine.get_traffic_series, seconds, bucket)
        return {"series": series, "seconds": seconds, "bucket": bucket}

    @api.get("/api/traffic/packets")
    async def traffic_packets(request: Request, limit: int = Query(100, ge=1, le=2000), threats_only: bool = False):
        pkts = await _call(_rt(request).engine.get_recent_packets, limit, threats_only)
        return {"packets": pkts, "count": len(pkts)}

    @api.get("/api/traffic/protocols")
    async def traffic_protocols(request: Request, seconds: int = Query(300, ge=10, le=3600)):
        return {"protocols": await _call(_rt(request).engine.get_protocol_breakdown, seconds), "seconds": seconds}

    @api.get("/api/traffic/talkers")
    async def traffic_talkers(request: Request, seconds: int = Query(300, ge=10, le=3600),
                              limit: int = Query(10, ge=1, le=100)):
        return {"talkers": await _call(_rt(request).engine.get_top_talkers, seconds, limit), "seconds": seconds}

    # IP table
    @api.get("/api/ips")
    async def ips(request: Request, zone: Optional[str] = None, status: Optional[str] = None):
        if zone is not None and zone not in ("lan", "wan", "foreign_private", "special"):
            raise HTTPException(400, "invalid zone")
        st = _tokens(status, IP_STATUSES, "status", upper=False)
        rows = await _call(_rt(request).engine.get_ip_table)
        if zone:
            rows = [r for r in rows if r.get("zone") == zone]
        if st:
            wanted = set(st.split(","))
            rows = [r for r in rows if r.get("status") in wanted]
        return {"ips": rows, "count": len(rows)}

    @api.get("/api/ips/{ip}")
    async def ip_detail(request: Request, ip: str):
        ip = _valid_ip(ip)
        d = await _call(_rt(request).engine.get_ip_detail, ip)
        if d is None:
            raise HTTPException(404, f"no data for {ip}")
        return d

    async def _after_ip_action(rt: Runtime, action: str, ip: str, asset: dict) -> None:
        rt.hub.publish("response", {"action": action, "ip": ip, "asset": asset, "ts": time.time()})
        rt.hub.publish_text(await _call(_ips_msg, rt))

    @api.post("/api/ips/{ip}/status")
    async def ip_status(request: Request, ip: str):
        rt = _rt(request)
        ip = _valid_ip(ip)
        data = await _body(request)
        status = _text(data, "status", 20).lower()
        if status not in IP_STATUSES:
            raise HTTPException(400, f"invalid status; use one of {', '.join(IP_STATUSES)}")
        note = _text(data, "note", 500)
        try:
            asset = await _call(rt.engine.set_ip_status, ip, status, note)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        await _after_ip_action(rt, "status", ip, asset)
        return {"ok": True, "asset": asset}

    @api.post("/api/ips/{ip}/block")
    async def ip_block(request: Request, ip: str):
        rt = _rt(request)
        ip = _valid_ip(ip)
        reason = _text(await _body(request), "reason", 500)
        try:
            asset = await _call(rt.engine.block_ip, ip, reason)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        await _after_ip_action(rt, "block", ip, asset)
        return {"ok": True, "asset": asset}

    @api.post("/api/ips/{ip}/unblock")
    async def ip_unblock(request: Request, ip: str):
        rt = _rt(request)
        ip = _valid_ip(ip)
        try:
            asset = await _call(rt.engine.unblock_ip, ip)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        await _after_ip_action(rt, "unblock", ip, asset)
        return {"ok": True, "asset": asset}

    @api.post("/api/ips/{ip}/flag")
    async def ip_flag(request: Request, ip: str):
        """Set a device flag, e.g. {"flag": "bridge", "value": true} for a Wi-Fi extender that answers ARP for many IPs."""
        rt = _rt(request)
        ip = _valid_ip(ip)
        data = await _body(request)
        flag = _text(data, "flag", 40)
        value = data.get("value", True)
        if not isinstance(value, bool):
            raise HTTPException(400, "value must be true or false")
        try:
            asset = await _call(rt.engine.set_asset_flag, ip, flag, value)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        await _after_ip_action(rt, "flag", ip, asset)
        return {"ok": True, "asset": asset}

    @api.post("/api/inventory/relearn")
    async def inventory_relearn(request: Request):
        """Start a new learning period: devices seen during it are treated as expected."""
        rt = _rt(request)
        data = await _body(request)
        seconds = data.get("seconds")
        if seconds is not None and (isinstance(seconds, bool) or not isinstance(seconds, (int, float))
                                    or not 10 <= seconds <= 86400):
            raise HTTPException(400, "seconds must be between 10 and 86400")
        out = await _call(rt.engine.relearn, seconds)
        return {"ok": True, **(out or {})}

    @api.get("/api/router/leases")
    async def leases(request: Request):
        rows = await _call(_rt(request).engine.get_router_leases)
        return {"leases": rows, "count": len(rows)}

    # alerts
    @api.get("/api/alerts")
    async def alerts(request: Request, limit: int = Query(50, ge=1, le=500), severity: Optional[str] = None):
        sev = _tokens(severity, ALERT_SEVERITIES, "severity", upper=True)
        rows = await _call(_rt(request).engine.get_recent_alerts, limit, sev)
        return {"alerts": rows, "count": len(rows)}

    @api.get("/api/alerts/{alert_id}")
    async def alert_detail(request: Request, alert_id: int):
        _row_id(alert_id, "alert")
        a = await _call(_rt(request).engine.get_alert, alert_id)
        if a is None:
            raise HTTPException(404, f"alert {alert_id} not found")
        return a

    # incidents
    @api.get("/api/incidents")
    async def incidents(request: Request, status: Optional[str] = None, limit: int = Query(100, ge=1, le=500)):
        st = _tokens(status, INCIDENT_STATUSES, "status", upper=False)
        rows = await _call(_rt(request).engine.get_incidents, st.split(",") if st and "," in st else st, limit)
        return {"incidents": rows, "count": len(rows)}

    @api.get("/api/incidents/{incident_id}")
    async def incident_detail(request: Request, incident_id: int):
        _row_id(incident_id, "incident")
        inc = await _call(_rt(request).engine.get_incident, incident_id)
        if inc is None:
            raise HTTPException(404, f"incident {incident_id} not found")
        return inc

    @api.post("/api/incidents/{incident_id}")
    async def incident_update(request: Request, incident_id: int):
        rt = _rt(request)
        _row_id(incident_id, "incident")
        data = await _body(request)
        status = _text(data, "status", 20).lower() or None
        note = _text(data, "note", 2000) or None
        if status is None and note is None:
            raise HTTPException(400, "send 'status' and/or 'note'")
        if status is not None and status not in INCIDENT_STATUSES:
            raise HTTPException(400, f"invalid status; use one of {', '.join(INCIDENT_STATUSES)}")
        if await _call(rt.engine.get_incident, incident_id) is None:
            raise HTTPException(404, f"incident {incident_id} not found")
        try:
            inc = await _call(rt.engine.update_incident, incident_id, status, note)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        if inc is None:
            raise HTTPException(404, f"incident {incident_id} not found")
        rt.hub.publish("response", {"action": "incident", "incident_id": incident_id, "status": inc.get("status"),
                                    "ts": time.time()})
        return {"ok": True, "incident": inc}

    # SIEM
    @api.get("/api/events")
    async def events(request: Request, q: str = "", source: Optional[str] = None, category: Optional[str] = None,
                     severity: Optional[str] = None, from_ts: Optional[float] = None, to_ts: Optional[float] = None,
                     limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0, le=1_000_000)):
        f = _event_filters(q, source, category, severity, from_ts, to_ts)
        res = await _call(_rt(request).engine.search_events, limit=limit, offset=offset, **f)
        res.setdefault("limit", limit)
        res.setdefault("offset", offset)
        return res

    @api.get("/api/events/export")
    async def events_export(request: Request, format: str = Query("csv", pattern="^(csv|json)$"), q: str = "",
                            source: Optional[str] = None, category: Optional[str] = None,
                            severity: Optional[str] = None, from_ts: Optional[float] = None,
                            to_ts: Optional[float] = None, limit: int = Query(10000, ge=1, le=100_000)):
        rt = _rt(request)
        f = _event_filters(q, source, category, severity, from_ts, to_ts if to_ts is not None else time.time())
        first = await _call(rt.engine.search_events, limit=min(1000, limit), offset=0, **f)
        stamp = time.strftime("%Y%m%d-%H%M%S")

        async def pages():
            batch, offset = first.get("events", []), 0
            sent = 0
            while batch and sent < limit:
                batch = batch[: limit - sent]
                yield batch
                sent += len(batch)
                offset += len(batch)
                if len(batch) < 1000 or sent >= limit:
                    break
                batch = (await _call(rt.engine.search_events, limit=min(1000, limit - sent), offset=offset, **f)
                         ).get("events", [])

        cols = ["id", "ts", "time", "source", "category", "severity", "action", "src_ip", "src_port", "dst_ip",
                "dst_port", "protocol", "message", "tags", "data"]
        if format == "json":
            async def gen_json():
                yield '{"generated_at":%s,"total":%d,"events":[' % (time.time(), int(first.get("total") or 0))
                n = 0
                async for page in pages():
                    for ev in page:
                        yield ("," if n else "") + _json_dumps(ev)
                        n += 1
                yield "]}"
            media, gen, ext = "application/json", gen_json(), "json"
        else:
            async def gen_csv():
                buf = io.StringIO()
                w = csv.writer(buf)
                w.writerow(cols)
                yield buf.getvalue()
                async for page in pages():
                    buf.seek(0)
                    buf.truncate()
                    for ev in page:
                        row = dict(ev)
                        row["time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ev.get("ts") or 0)))
                        w.writerow([_csv_cell(row.get(c)) for c in cols])
                    yield buf.getvalue()
            media, gen, ext = "text/csv; charset=utf-8", gen_csv(), "csv"
        return StreamingResponse(gen, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="homeguard-events-{stamp}.{ext}"',
            "X-Total-Count": str(int(first.get("total") or 0))})

    # MITRE / rules / topology
    @api.get("/api/mitre")
    async def mitre(request: Request):
        return {"mitre": await _call(_rt(request).engine.get_mitre_coverage)}

    @api.get("/api/rules")
    async def rules(request: Request):
        rows = await _call(_rt(request).engine.get_rules)
        return {"rules": rows, "count": len(rows)}

    @api.post("/api/rules/reload")
    async def rules_reload(request: Request):
        return await _call(_rt(request).engine.reload_rules)

    @api.get("/api/topology")
    async def topology(request: Request):
        return await _call(_rt(request).topology)

    # simulation
    def _sim(rt: Runtime):
        if rt.sim is None:
            raise HTTPException(409, "the attack simulator is disabled in live mode "
                                     "(set simulation.allow_in_live: true to enable it)")
        return rt.sim

    @api.get("/api/sim/status")
    async def sim_status(request: Request):
        rt = _rt(request)
        st = await _call(rt.sim_status)
        return st if st is not None else {"baseline": {"enabled": False}, "scenario": None, "last_run": None,
                                          "available": False}

    @api.get("/api/sim/scenarios")
    async def sim_scenarios(request: Request):
        rt = _rt(request)
        rows = rt.sim.list_scenarios() if rt.sim else []
        return {"scenarios": rows, "count": len(rows)}

    @api.post("/api/sim/scenarios/{scenario_id}/run")
    async def sim_run(request: Request, scenario_id: str):
        rt = _rt(request)
        sim = _sim(rt)
        data = await _body(request)
        if not _SCENARIO_RX.match(scenario_id) or sim.get_scenario(scenario_id) is None:
            raise HTTPException(404, f"unknown scenario '{scenario_id[:64]}'")
        try:
            speed = float(data.get("speed", 1.0) if data.get("speed") is not None else 1.0)
        except (TypeError, ValueError):
            raise HTTPException(400, "'speed' must be a number") from None
        if speed != speed:  # NaN
            raise HTTPException(400, "'speed' must be a number")
        speed = max(0.25, min(speed, 50.0))
        try:
            res = await _call(sim.run_scenario, scenario_id, speed)
        except ValueError as exc:
            msg = str(exc)
            raise HTTPException(404 if "unknown" in msg else 409, msg) from None
        rt.hub.publish("sim", {"status": await _call(rt.sim_status), "narration": None})
        return res

    @api.post("/api/sim/stop")
    async def sim_stop(request: Request):
        rt = _rt(request)
        st = await _call(_sim(rt).stop_scenario)
        rt.hub.publish("sim", {"status": st, "narration": None})
        return st

    @api.post("/api/sim/baseline")
    async def sim_baseline(request: Request):
        rt = _rt(request)
        sim = _sim(rt)
        data = await _body(request)
        if "enabled" not in data:  # an empty body must not silently switch the baseline on
            raise HTTPException(400, "send 'enabled': true or false (and optionally 'rate')")
        enabled = data["enabled"]
        if not isinstance(enabled, bool):
            raise HTTPException(400, "'enabled' must be true or false")
        rate = data.get("rate")
        if rate is not None:
            if isinstance(rate, bool) or not isinstance(rate, (int, float, str)):
                raise HTTPException(400, "'rate' must be a positive number")
            try:
                rate = float(rate)
            except (TypeError, ValueError):
                raise HTTPException(400, "'rate' must be a positive number") from None
            if rate != rate or rate in (float("inf"), float("-inf")) or rate <= 0:  # NaN / ±inf / ≤ 0
                raise HTTPException(400, "'rate' must be a positive number")
            rate = max(0.5, min(rate, 500.0))
        if enabled:
            res = await _call(sim.start_baseline, rate if rate is not None else sim.status()["baseline"]["rate"])
        else:
            res = await _call(sim.stop_baseline)
        return {"ok": True, "baseline": res}

    @api.post("/api/system/reset")
    async def system_reset(request: Request):
        rt = _rt(request)
        if not rt.simulate:  # R-10: reset wipes the database; never on a live monitor
            raise HTTPException(409, "reset is only available in simulation mode (it would erase live data)")

        def do_reset() -> dict:
            baseline_on = False
            rate = None
            if rt.sim is not None:
                st = rt.sim.status()
                baseline_on = bool(st["baseline"]["enabled"])
                rate = st["baseline"]["rate"]
                rt.sim.stop_scenario()
                rt.sim.stop_baseline()
            rt.engine.reset()
            rt._last_pkt_count = 0
            if rt.sim is not None and baseline_on:
                rt.sim.start_baseline(rate)
            return {"ok": True, "baseline_restarted": baseline_on, "epoch": getattr(rt.engine, "epoch", None)}

        res = await _call(do_reset)
        snap = await _call(_snapshot_msg, rt)
        rt.hub.publish("reset", {"ts": time.time()})
        rt.hub.publish_text(snap)
        return res

    # report
    @api.get("/api/report")
    async def report(request: Request, format: str = Query("html", pattern="^(html|json)$"), download: bool = False):
        from dashboard.report import build_report, render_html
        rt = _rt(request)
        data = await _call(build_report, rt.engine, rt.sim, rt.config,
                           rt.capture.status() if rt.capture else None)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        if format == "json":
            headers = {"Content-Disposition": f'attachment; filename="homeguard-report-{stamp}.json"'} if download else {}
            return JSONResponse(json.loads(_json_dumps(data)), headers=headers)
        headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                                              "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}
        if download:
            headers["Content-Disposition"] = f'attachment; filename="homeguard-report-{stamp}.html"'
        return HTMLResponse(render_html(data), headers=headers)

    # pcap
    async def _pcap_import(request: Request):
        from agent.pcap_handler import import_pcap_file, sniff_format
        rt = _rt(request)
        max_bytes = int(float(cfg_get(rt.config, "pcap.max_upload_mb", 50)) * 1024 * 1024)
        max_pkts = int(cfg_get(rt.config, "pcap.max_import_packets", 200_000))
        clen = request.headers.get("content-length")
        if clen and clen.isdigit() and int(clen) > max_bytes + 64 * 1024:
            raise HTTPException(413, f"capture larger than {max_bytes // (1024 * 1024)} MB")
        fd, tmp = tempfile.mkstemp(prefix="homeguard-import-", suffix=".cap")
        size = 0
        name = "upload"
        try:
            with os.fdopen(fd, "wb") as out:
                ctype = request.headers.get("content-type", "")
                if ctype.startswith("multipart/form-data"):
                    form = await request.form(max_files=1, max_fields=5)
                    up = form.get("file")
                    if up is None or not hasattr(up, "read"):
                        raise HTTPException(400, "send the capture as multipart field 'file'")
                    name = getattr(up, "filename", None) or name
                    while True:
                        chunk = await up.read(1 << 20)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > max_bytes:
                            raise HTTPException(413, f"capture larger than {max_bytes // (1024 * 1024)} MB")
                        out.write(chunk)
                else:
                    async for chunk in request.stream():
                        size += len(chunk)
                        if size > max_bytes:
                            raise HTTPException(413, f"capture larger than {max_bytes // (1024 * 1024)} MB")
                        out.write(chunk)
            if size == 0:
                raise HTTPException(400, "empty upload")
            with open(tmp, "rb") as fh:
                fmt = sniff_format(fh.read(4))
            if fmt is None:
                raise HTTPException(400, "not a pcap or pcapng file")
            try:
                res = await _call(import_pcap_file, tmp, rt.engine, max_pkts)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from None
            except Exception as exc:  # noqa: BLE001 - corrupt capture
                logger.warning("PCAP import failed: %s", exc)
                raise HTTPException(400, f"could not read capture: {str(exc)[:200]}") from None
            res.update(format=fmt, bytes=size, filename=str(name)[:200])
            await _call(rt.engine.ingest_event, {
                "source": "system", "category": "system", "action": "pcap_import", "severity": "info",
                "message": f"Imported {fmt} capture '{str(name)[:80]}': {res['packets_processed']} packets, "
                           f"{res['alerts_triggered']} alerts", "data": {k: res[k] for k in res if k != "filename"}})
            return res
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    async def _pcap_export(request: Request, from_ts: Optional[float] = None, to_ts: Optional[float] = None,
                           limit: int = Query(5000, ge=1, le=50_000), save: bool = False):
        from agent.pcap_handler import export_pcap, export_pcap_bytes
        rt = _rt(request)
        now = time.time()
        to_ts = to_ts if to_ts is not None else now
        from_ts = from_ts if from_ts is not None else to_ts - 3600
        if from_ts > to_ts:
            raise HTTPException(400, "from_ts must be <= to_ts")
        if save:  # keep a copy on this machine, in pcap.export_dir, instead of downloading it
            out_dir = Path(str(cfg_get(rt.config, "pcap.export_dir", "data/pcap_exports")))
            out_dir = out_dir if out_dir.is_absolute() else ROOT / out_dir
            try:
                path = await _call(export_pcap, rt.engine, from_ts, to_ts, str(out_dir), limit)
            except ValueError as exc:
                raise HTTPException(404, str(exc)) from None
            except RuntimeError as exc:
                raise HTTPException(501, str(exc)) from None
            except OSError as exc:
                raise HTTPException(500, f"could not write to pcap.export_dir ({type(exc).__name__})") from None
            return {"ok": True, "path": path, "bytes": os.path.getsize(path)}
        try:
            data, n = await _call(export_pcap_bytes, rt.engine, from_ts, to_ts, limit)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from None
        except RuntimeError as exc:
            raise HTTPException(501, str(exc)) from None
        return Response(data, media_type="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": f'attachment; filename="homeguard_{int(from_ts)}_{int(to_ts)}.pcap"',
            "X-Packet-Count": str(n)})

    for path in ("/pcap/import", "/api/pcap/import"):
        api.add_api_route(path, _pcap_import, methods=["POST"], include_in_schema=path.startswith("/api"))
    for path in ("/pcap/export", "/api/pcap/export"):
        api.add_api_route(path, _pcap_export, methods=["GET"], include_in_schema=path.startswith("/api"))

    # ------------------------------------------------------------------ legacy (v1/v2 UI)
    @api.get("/alerts", include_in_schema=False)
    async def legacy_alerts(request: Request):
        rt = _rt(request)
        rows = await _call(rt.engine.get_recent_alerts, int(cfg_get(rt.config, "dashboard.max_alerts_returned", 50)))
        return {"alerts": rows, "count": len(rows)}

    @api.get("/traffic", include_in_schema=False)
    async def legacy_traffic(request: Request):
        return await _call(_rt(request).engine.get_live_stats)

    @api.get("/threats", include_in_schema=False)
    async def legacy_threats(request: Request):
        rows = await _call(_rt(request).engine.get_top_threats, 20)
        return {"threats": rows, "count": len(rows)}

    @api.get("/devices", include_in_schema=False)
    async def legacy_devices(request: Request):
        rows = await _call(_rt(request).engine.get_devices)
        return {"devices": rows, "count": len(rows)}

    @api.get("/behavioral", include_in_schema=False)
    async def legacy_behavioral(request: Request):
        rows = await _call(_rt(request).engine.get_behavioral_profiles)
        return {"profiles": rows, "count": len(rows)}

    @api.get("/breakdown", include_in_schema=False)
    async def legacy_breakdown(request: Request):
        return {"breakdown": await _call(_rt(request).engine.get_threat_type_breakdown)}

    @api.get("/history", include_in_schema=False)
    async def legacy_history(request: Request, from_ts: Optional[float] = None, to_ts: Optional[float] = None,
                             limit: int = Query(200, ge=1, le=5000)):
        now = time.time()
        from_ts = from_ts if from_ts is not None else now - 3600
        to_ts = to_ts if to_ts is not None else now
        rows = await _call(_rt(request).engine.get_alerts_in_range, from_ts, to_ts, limit)
        return {"alerts": rows, "from": from_ts, "to": to_ts}

    app.include_router(api)

    # ------------------------------------------------------------------ WebSocket
    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket):
        rt: Optional[Runtime] = getattr(ws.app.state, "rt", None)
        host = ws.headers.get("host", "")
        await ws.accept()
        if rt is None or rt.engine is None:
            await ws.close(code=1013)
            return
        if not _local_access_ok(ws) or not _host_ok(ws.app, host) or \
                not _origin_ok(ws.app, ws.headers.get("origin"), host):
            await ws.close(code=4403)
            return
        token = ws.cookies.get(COOKIE_NAME)
        if rt.auth.enabled and not rt.auth.verify(token):
            await ws.close(code=4401)
            return
        client = WSClient(ws, rt.hub.queue_size, token if rt.auth.enabled else None)
        try:
            snap = await _call(_snapshot_msg, rt)
        except Exception:  # noqa: BLE001
            logger.exception("snapshot failed")
            await ws.close(code=1011)
            return
        client.put(snap)
        rt.hub.add(client)
        try:
            while True:
                msg = await ws.receive()
                if msg.get("type") == "websocket.disconnect":
                    break
                text = msg.get("text")
                if not text or len(text) > 4096:
                    continue
                try:
                    data = json.loads(text)
                except ValueError:
                    continue
                if not isinstance(data, dict):
                    continue
                kind = data.get("type")
                if kind == "ping":
                    client.put(_json_dumps({"type": "pong", "data": {"ts": time.time()}}))
                elif kind == "snapshot":  # client asks for a full refresh (e.g. after a tab was hidden)
                    client.put(await _call(_snapshot_msg, rt))
                if rt.auth.enabled and not rt.auth.verify(token):  # logged out / expired meanwhile
                    await ws.close(code=4401)
                    break
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            rt.hub.remove(client)


# ===========================================================================
# Module-level app (uvicorn dashboard.server:app) and entry point
# ===========================================================================

app = create_app()


def main() -> None:  # python -m dashboard.server
    import uvicorn
    cfg = load_config()
    dash = cfg.get("dashboard", {}) or {}
    uvicorn.run(create_app(cfg), host=str(dash.get("host", "127.0.0.1")), port=int(dash.get("port", 8000)),
                log_level="info")


if __name__ == "__main__":
    main()
