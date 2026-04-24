"""
HomeGuard Dashboard Server — FastAPI on port 8000.

Endpoints:
  GET  /                  — dashboard UI
  GET  /login             — login page (when auth enabled)
  POST /login             — authenticate
  POST /logout            — clear session
  GET  /alerts            — last N alerts
  GET  /traffic           — live traffic stats
  GET  /threats           — top threat sources
  GET  /devices           — tracked network devices
  GET  /behavioral        — per-IP behavioral profiles
  GET  /history           — alerts/packets in time range
  GET  /breakdown         — threat type breakdown
  POST /pcap/import       — upload .pcap for analysis
  GET  /pcap/export       — download .pcap of stored packets
  WS   /ws                — real-time alert + stats stream
"""

import json
import logging
import asyncio
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

import yaml
import uvicorn
from fastapi import (
    Depends, FastAPI, Request, UploadFile, File, WebSocket,
    WebSocketDisconnect, HTTPException,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, RedirectResponse

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from engine.threat_engine import ThreatEngine
from alerts.notifier import Notifier
from agent.packet_capture import run_capture_daemon
from agent.pcap_handler import export_pcap, import_pcap
from dashboard.auth import init_auth, require_auth, auth_enabled, check_password, create_session_token

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Config & logging
# ---------------------------------------------------------------------------

def load_config() -> dict:
    with open(ROOT / "config.yaml") as fh:
        return yaml.safe_load(fh)


def setup_logging(config: dict) -> None:
    import logging.handlers
    log_cfg = config.get("logging", {})
    level = getattr(logging, log_cfg.get("level", "INFO"), logging.INFO)
    log_file = ROOT / log_cfg.get("log_file", "homeguard.log")
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    handlers.append(logging.handlers.RotatingFileHandler(
        log_file,
        maxBytes=log_cfg.get("max_bytes", 10_485_760),
        backupCount=log_cfg.get("backup_count", 3),
    ))
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
    )


# ---------------------------------------------------------------------------
# WebSocket manager
# ---------------------------------------------------------------------------

class ConnectionManager:
    def __init__(self):
        self._active: list[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._active.append(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._active = [c for c in self._active if c is not ws]

    async def broadcast(self, message: dict) -> None:
        payload = json.dumps(message)
        dead: list[WebSocket] = []
        async with self._lock:
            targets = list(self._active)
        for ws in targets:
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            await self.disconnect(ws)


# ---------------------------------------------------------------------------
# Global state
# ---------------------------------------------------------------------------

_config: dict = {}
_engine: Any = None
_notifier: Any = None
_ws_manager = ConnectionManager()
_capture_agent: Any = None


def _alert_callback(alert: dict) -> None:
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.run_coroutine_threadsafe(
                _ws_manager.broadcast({"type": "alert", "data": alert}),
                loop,
            )
    except Exception as exc:
        logger.debug("WS broadcast error: %s", exc)
    _notifier.handle_alert(alert)


# ---------------------------------------------------------------------------
# App lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _config, _engine, _notifier, _capture_agent

    _config = load_config()
    setup_logging(_config)
    init_auth(_config)
    logger.info("HomeGuard starting up…")

    _notifier = Notifier(_config)
    _engine = ThreatEngine(_config, alert_callback=_alert_callback)
    _capture_agent = run_capture_daemon(_config, _engine)

    async def _stats_broadcaster():
        while True:
            await asyncio.sleep(2)
            try:
                stats = _engine.get_live_stats()
                await _ws_manager.broadcast({"type": "stats", "data": stats})
            except Exception as exc:
                logger.debug("Stats broadcast error: %s", exc)

    asyncio.create_task(_stats_broadcaster())
    logger.info("HomeGuard is live. Dashboard: http://localhost:%d",
                _config.get("dashboard", {}).get("port", 8000))

    yield

    logger.info("HomeGuard shutting down…")
    if _capture_agent:
        _capture_agent.stop()


app = FastAPI(title="HomeGuard", version="2.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

DASHBOARD_DIR = Path(__file__).parent


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.get("/login", include_in_schema=False)
async def login_page():
    return FileResponse(DASHBOARD_DIR / "login.html")


@app.post("/login", include_in_schema=False)
async def login(request: Request):
    form = await request.form()
    password = form.get("password", "")
    if not auth_enabled() or check_password(str(password)):
        token = create_session_token()
        resp = RedirectResponse(url="/", status_code=302)
        ttl = int(_config.get("auth", {}).get("session_ttl_hours", 24)) * 3600
        resp.set_cookie("homeguard_session", token, max_age=ttl, httponly=True, samesite="lax")
        return resp
    return RedirectResponse(url="/login?error=1", status_code=302)


@app.post("/logout", include_in_schema=False)
async def logout():
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie("homeguard_session")
    return resp


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
async def root(auth=Depends(require_auth)):
    return FileResponse(DASHBOARD_DIR / "index.html")


# ---------------------------------------------------------------------------
# REST endpoints
# ---------------------------------------------------------------------------

@app.get("/alerts")
async def get_alerts(auth=Depends(require_auth)):
    limit = _config.get("dashboard", {}).get("max_alerts_returned", 50)
    try:
        alerts = _engine.get_recent_alerts(limit)
        return JSONResponse({"alerts": alerts, "count": len(alerts)})
    except Exception as exc:
        return JSONResponse({"alerts": [], "count": 0, "error": str(exc)})


@app.get("/traffic")
async def get_traffic(auth=Depends(require_auth)):
    try:
        return JSONResponse(_engine.get_live_stats())
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


@app.get("/threats")
async def get_threats(auth=Depends(require_auth)):
    try:
        threats = _engine.get_top_threats(20)
        return JSONResponse({"threats": threats, "count": len(threats)})
    except Exception as exc:
        return JSONResponse({"threats": [], "count": 0, "error": str(exc)})


@app.get("/devices")
async def get_devices(auth=Depends(require_auth)):
    try:
        devices = _engine._device_tracker.get_devices()
        return JSONResponse({"devices": devices, "count": len(devices)})
    except Exception as exc:
        return JSONResponse({"devices": [], "count": 0, "error": str(exc)})


@app.get("/behavioral")
async def get_behavioral(auth=Depends(require_auth)):
    try:
        profiles = _engine._behavioral.get_profiles()
        return JSONResponse({"profiles": profiles, "count": len(profiles)})
    except Exception as exc:
        return JSONResponse({"profiles": [], "count": 0, "error": str(exc)})


@app.get("/breakdown")
async def get_breakdown(auth=Depends(require_auth)):
    try:
        breakdown = _engine.get_threat_type_breakdown()
        return JSONResponse({"breakdown": breakdown})
    except Exception as exc:
        return JSONResponse({"breakdown": [], "error": str(exc)})


@app.get("/history")
async def get_history(
    from_ts: Optional[float] = None,
    to_ts: Optional[float] = None,
    limit: int = 200,
    auth=Depends(require_auth),
):
    now = time.time()
    from_ts = from_ts or (now - 3600)
    to_ts = to_ts or now
    try:
        alerts = _engine.get_alerts_in_range(from_ts, to_ts, limit)
        return JSONResponse({"alerts": alerts, "from": from_ts, "to": to_ts})
    except Exception as exc:
        return JSONResponse({"alerts": [], "error": str(exc)}, status_code=500)


# ---------------------------------------------------------------------------
# PCAP
# ---------------------------------------------------------------------------

@app.post("/pcap/import")
async def pcap_import(file: UploadFile = File(...), auth=Depends(require_auth)):
    try:
        data = await file.read()
        result = import_pcap(data, _engine)
        return JSONResponse(result)
    except Exception as exc:
        logger.error("PCAP import error: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=400)


@app.get("/pcap/export")
async def pcap_export(
    from_ts: Optional[float] = None,
    to_ts: Optional[float] = None,
    auth=Depends(require_auth),
):
    now = time.time()
    from_ts = from_ts or (now - 3600)
    to_ts = to_ts or now
    try:
        export_dir = _config.get("pcap", {}).get("export_dir", "data/pcap_exports")
        out_path = export_pcap(_engine, from_ts, to_ts, export_dir)
        return FileResponse(
            out_path,
            media_type="application/vnd.tcpdump.pcap",
            filename=Path(out_path).name,
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    except Exception as exc:
        logger.error("PCAP export error: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=500)


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await _ws_manager.connect(ws)
    try:
        if _engine:
            snapshot = {
                "type": "snapshot",
                "data": {
                    "stats": _engine.get_live_stats(),
                    "alerts": _engine.get_recent_alerts(20),
                    "threats": _engine.get_top_threats(10),
                    "devices": _engine._device_tracker.get_devices(),
                    "breakdown": _engine.get_threat_type_breakdown(),
                },
            }
            await ws.send_text(json.dumps(snapshot))

        while True:
            await asyncio.wait_for(ws.receive_text(), timeout=30)
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    except Exception as exc:
        logger.debug("WS error: %s", exc)
    finally:
        await _ws_manager.disconnect(ws)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    cfg = load_config()
    dash_cfg = cfg.get("dashboard", {})
    uvicorn.run(
        "dashboard.server:app",
        host=dash_cfg.get("host", "0.0.0.0"),
        port=dash_cfg.get("port", 8000),
        reload=False,
        log_level="info",
    )
