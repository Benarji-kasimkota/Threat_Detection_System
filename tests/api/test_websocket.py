import time

import pytest


def _recv_until(ws, want: set, max_msgs=2000, timeout=20.0):
    """Collect messages until every type in `want` has been seen."""
    got = {}
    deadline = time.time() + timeout
    n = 0
    while time.time() < deadline and n < max_msgs and not want <= set(got):
        m = ws.receive_json()
        n += 1
        assert set(m) == {"type", "data"}, m
        got.setdefault(m["type"], []).append(m["data"])
    return got


def test_snapshot_fields(client):
    with client.websocket_connect("/ws") as ws:
        m = ws.receive_json()
        assert m["type"] == "snapshot"
        snap = m["data"]
        assert set(snap) >= {"stats", "risk", "alerts", "incidents", "ips", "events", "sim", "topology"}
        assert len(snap["alerts"]) <= 30 and len(snap["incidents"]) <= 20 and len(snap["events"]) <= 50
        assert "total_packets" in snap["stats"] and set(snap["risk"]) >= {"score", "level"}


def test_ping_pong(client):
    with client.websocket_connect("/ws") as ws:
        ws.receive_json()
        ws.send_json({"type": "ping"})
        got = _recv_until(ws, {"pong"}, timeout=5)
        assert "pong" in got


def test_garbage_from_client_does_not_kill_socket(client):
    with client.websocket_connect("/ws") as ws:
        ws.receive_json()
        ws.send_text("not json at all {")
        ws.send_json({"type": "nonsense"})
        ws.send_json({"type": "ping"})
        assert "pong" in _recv_until(ws, {"pong"}, timeout=5)


def test_stats_tick(client):
    with client.websocket_connect("/ws") as ws:
        ws.receive_json()
        got = _recv_until(ws, {"stats"}, timeout=5)
        st = got["stats"][0]
        assert set(st) >= {"stats", "risk"}


def test_alert_incident_sim_messages_after_scenario(client):
    rt = client.app.state.rt
    with client.websocket_connect("/ws") as ws:
        assert ws.receive_json()["type"] == "snapshot"
        r = client.post("/api/sim/scenarios/port_scan/run", json={"speed": 50})
        assert r.status_code == 200
        got = _recv_until(ws, {"alert", "incident", "sim", "event"}, timeout=25)
    assert {"alert", "incident", "sim", "event"} <= set(got), set(got)
    a = got["alert"][0]
    assert {"id", "threat_type", "severity", "title", "incident_id", "mitre", "signals"} <= set(a)
    inc = got["incident"][0]
    assert {"id", "title", "status", "tactics", "timeline"} <= set(inc)
    s = got["sim"][0]
    assert set(s) >= {"status", "narration"}
    narr = [x["narration"] for x in got["sim"] if x["narration"]]
    assert narr and narr[0]["scenario_id"] == "port_scan" and narr[0]["kind"] == "start"


def test_packets_batches(make_client):
    c = make_client(simulation={"autostart_baseline": True, "baseline_rate": 200})
    with c.websocket_connect("/ws") as ws:
        ws.receive_json()
        got = _recv_until(ws, {"packets"}, timeout=8)
    batches = got["packets"]
    assert batches and all(isinstance(b, list) and 0 < len(b) <= 60 for b in batches)
    ts = [p["timestamp"] for p in batches[0]]
    assert ts == sorted(ts), "packets arrive newest last"


def test_ip_action_pushes_response(client):
    with client.websocket_connect("/ws") as ws:
        ws.receive_json()
        client.post("/api/ips/198.51.100.201/block", json={"reason": "x"})
        got = _recv_until(ws, {"response", "ips"}, timeout=8)
    assert got["response"][0]["action"] == "block"
    assert any(a["ip"] == "198.51.100.201" for a in got["ips"][-1])


def test_cross_origin_ws_rejected(client):
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"origin": "http://evil.example"}) as ws:
            ws.receive_json()
