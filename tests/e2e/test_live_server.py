"""End-to-end: real uvicorn in a subprocess (127.0.0.1, free port, temp config), real WebSocket client."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import time

import pytest
import yaml

from tests.conftest import REPO, build_config

httpx = pytest.importorskip("httpx")
websockets = pytest.importorskip("websockets")


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def live_server(tmp_path):
    cfg = build_config(tmp_path, simulation={"autostart_baseline": True, "baseline_rate": 20})
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg))
    port = _free_port()
    env = dict(os.environ, HOMEGUARD_CONFIG=str(cfg_path), PYTHONUNBUFFERED="1")
    log = open(tmp_path / "server.log", "wb")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "dashboard.server:app", "--host", "127.0.0.1",
                             "--port", str(port), "--log-level", "warning"],
                            cwd=str(REPO), env=env, stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                if httpx.get(base + "/api/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            pytest.fail("server did not start")
        if proc.poll() is not None:
            log.flush()
            pytest.fail("server exited: " + (tmp_path / "server.log").read_text()[-2000:])
        yield base, port
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)
        log.close()
    assert proc.returncode is not None


@pytest.mark.e2e
def test_alerts_arrive_over_websocket(live_server):
    base, port = live_server

    async def main():
        counts = {}
        first = {}
        async with websockets.connect(f"ws://127.0.0.1:{port}/ws", open_timeout=10) as ws:
            m = json.loads(await asyncio.wait_for(ws.recv(), 10))
            assert m["type"] == "snapshot"
            async with httpx.AsyncClient(base_url=base) as c:
                r = await c.post("/api/sim/scenarios/port_scan/run", json={"speed": 20})
                assert r.status_code == 200, r.text
            t0 = time.time()
            while time.time() - t0 < 30 and not ({"alert", "incident", "sim", "stats"} <= set(counts) and counts.get("alert", 0) >= 2):
                try:
                    raw = await asyncio.wait_for(ws.recv(), 2)
                except asyncio.TimeoutError:
                    continue
                msg = json.loads(raw)
                counts[msg["type"]] = counts.get(msg["type"], 0) + 1
                first.setdefault(msg["type"], msg["data"])
            await ws.send(json.dumps({"type": "ping"}))
            for _ in range(200):
                msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
                if msg["type"] == "pong":
                    counts["pong"] = 1
                    break
        return counts, first

    counts, first = asyncio.run(main())
    assert counts.get("alert", 0) >= 2, counts
    assert counts.get("incident", 0) >= 1 and counts.get("sim", 0) >= 1 and counts.get("stats", 0) >= 1
    assert counts.get("pong") == 1
    assert first["alert"]["threat_type"] in ("PORT_SCAN", "RISKY_SERVICE_PORT", "TELNET_ACCESS", "SMB_EXPOSURE",
                                            "RDP_EXPOSURE", "DATABASE_PORT_EXPOSED")
    # the REST view agrees with what was pushed
    al = httpx.get(base + "/api/alerts?limit=100").json()["alerts"]
    assert len(al) >= counts["alert"] - 1
    html = httpx.get(base + "/").text
    assert "<html" in html.lower()
