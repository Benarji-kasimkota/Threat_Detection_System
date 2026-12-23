"""HTTP-level regression tests for the back-end fix round 2 (reviewer R-n / QA ids in comments)."""
import time

import pytest
import yaml

from tests.conftest import PASSWORD, build_config


def _chunks(total, size=8192):
    sent = 0
    while sent < total:
        n = min(size, total - sent)
        sent += n
        yield b"{" + b" " * (n - 1) if sent == n else b" " * n


# ------------------------------------------------------------------ R-7 body limits
def test_declared_oversize_body_refused_before_reading(client):
    # Content-Length says 400 MB; nothing that large is sent or allocated.
    r = client.post("/api/ips/192.168.1.20/block", content=b"{}",
                    headers={"content-type": "application/json", "content-length": str(400 * 1024 * 1024)})
    assert r.status_code == 413 and "too large" in r.json()["error"]


def test_declared_oversize_login_refused(auth_client):
    r = auth_client.post("/login", content=b"{}", headers={"content-type": "application/json",
                                                             "content-length": "5000"})
    assert r.status_code == 413


def test_streamed_oversize_body_is_cut_off(client):
    r = client.post("/api/ips/192.168.1.20/block", content=_chunks(70_000),
                    headers={"content-type": "application/json"})
    assert r.status_code == 413


def test_streamed_oversize_login_is_cut_off(auth_client):
    r = auth_client.post("/login", content=_chunks(6000, 1000), headers={"content-type": "application/json"})
    assert r.status_code == 413
    r = auth_client.post("/login", content=_chunks(6000, 1000),
                         headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


def test_normal_bodies_and_logins_still_work(auth_client):
    r = auth_client.post("/login", data={"password": PASSWORD}, headers={"accept": "text/html"},
                         follow_redirects=False)
    assert r.status_code == 303
    r = auth_client.post("/api/ips/192.168.1.20/block", json={"reason": "x" * 400})
    assert r.status_code == 200 and r.json()["ok"]


def test_bad_content_length_is_400(client):
    r = client.post("/api/sim/stop", content=b"", headers={"content-length": "abc"})
    assert r.status_code in (400, 413)


# ------------------------------------------------------------------ R-10 reset only in simulate mode
def test_reset_refused_in_live_mode(make_client):
    c = make_client(network={"simulate": False, "interface": "hgnonexist0"})
    r = c.post("/api/system/reset")
    assert r.status_code == 409 and "simulation" in r.json()["error"]


def test_reset_still_works_in_simulate_mode(client):
    assert client.post("/api/system/reset").status_code == 200


# ------------------------------------------------------------------ item 15 baseline contract
def test_baseline_requires_explicit_enabled(client):
    before = client.get("/api/sim/status").json()["baseline"]["enabled"]
    r = client.post("/api/sim/baseline", json={})
    assert r.status_code == 400
    assert client.get("/api/sim/status").json()["baseline"]["enabled"] == before


@pytest.mark.parametrize("rate", ["NaN", "-1", "0", "Infinity", "true", "\"fast\""])
def test_baseline_bad_rate_is_400(client, rate):
    r = client.post("/api/sim/baseline", content='{"enabled": true, "rate": %s}' % rate,
                    headers={"content-type": "application/json"})
    assert r.status_code == 400, rate
    client.post("/api/sim/baseline", json={"enabled": False})


# ------------------------------------------------------------------ R-18 / R-19 startup policy
def test_lifespan_refuses_lan_bind_without_auth(tmp_path):
    from fastapi.testclient import TestClient
    from dashboard.server import create_app
    cfg = build_config(tmp_path, dashboard={"host": "0.0.0.0"})
    with pytest.raises(RuntimeError, match="auth disabled"):
        with TestClient(create_app(cfg)):
            pass
    cfg = build_config(tmp_path / "b", dashboard={"host": "0.0.0.0", "insecure_no_auth": True})
    (tmp_path / "b").mkdir()
    with TestClient(create_app(cfg)) as c:
        assert c.get("/api/health").status_code == 200


def test_auth_off_refuses_non_loopback_connections():
    from dashboard.server import _local_access_ok

    class State:
        auth = type("A", (), {"enabled": False})()
        insecure_no_auth = False

    class Conn:
        def __init__(self, server):
            self.app = type("App", (), {"state": State})()
            self.scope = {"server": server}

    assert _local_access_ok(Conn(("127.0.0.1", 8000))) and _local_access_ok(Conn(("::1", 8000)))
    assert not _local_access_ok(Conn(("192.168.1.5", 8000))), "uvicorn --host 0.0.0.0 with auth off"
    assert _local_access_ok(Conn(("testserver", 80)))
    State.insecure_no_auth = True
    assert _local_access_ok(Conn(("192.168.1.5", 8000)))
    State.insecure_no_auth = False
    State.auth.enabled = True
    assert _local_access_ok(Conn(("192.168.1.5", 8000)))


def test_cors_wildcard_is_dropped(make_client):
    c = make_client(dashboard={"cors_origins": ["*", "http://ok.example:3000/", "null"]})
    assert c.app.state.cors_origins == {"http://ok.example:3000"}
    r = c.get("/api/health", headers={"origin": "https://evil.example"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}
    r = c.post("/api/sim/stop", headers={"origin": "https://evil.example"})
    assert r.status_code == 403


# ------------------------------------------------------------------ R-2 separate databases per mode
def test_run_picks_database_per_mode(tmp_path):
    import run
    cfg = build_config(tmp_path, database={"path": "logs.db"})
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(cfg))
    sim = run.build_config(run.parse_args(["--config", str(p)]))
    live = run.build_config(run.parse_args(["--config", str(p), "--live"]))
    forced = run.build_config(run.parse_args(["--config", str(p), "--db", "logs.db"]))
    assert sim["database"]["path"] == "logs-sim.db"
    assert live["database"]["path"] == "logs.db"
    assert forced["database"]["path"] == "logs.db", "--db is an explicit choice"


def test_resolve_db_path_rules():
    from dashboard.server import resolve_db_path
    assert resolve_db_path({"network": {"simulate": True}, "database": {"path": "logs.db"}}) == "logs-sim.db"
    assert resolve_db_path({"network": {"simulate": True}}) == "logs-sim.db"
    assert resolve_db_path({"network": {"simulate": False}, "database": {"path": "logs.db"}}) == "logs.db"
    assert resolve_db_path({"network": {"simulate": True}, "database": {"path": "/tmp/x/hg.db"}}) == "/tmp/x/hg.db"
    assert resolve_db_path({"network": {"simulate": True},
                            "database": {"path": "logs.db", "sim_path": "/tmp/demo.db"}}) == "/tmp/demo.db"
    cfg = {"network": {"simulate": True}, "database": {"path": "logs.db"}}
    resolve_db_path(cfg)
    assert resolve_db_path(cfg) == "logs-sim.db", "idempotent"


# ------------------------------------------------------------------ item 16 pcap export_dir
def test_pcap_export_save_writes_to_export_dir(client, tmp_path):
    rt = client.app.state.rt
    rt.sim.run_scenario_fast("port_scan")
    rt.engine.flush()
    r = client.get("/api/pcap/export?save=1")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] and body["bytes"] > 24
    assert body["path"].startswith(str(rt.config["pcap"]["export_dir"]))


# ------------------------------------------------------------------ R-22 WS still delivers big payloads
def test_ws_snapshot_and_ip_table_after_action(client):
    with client.websocket_connect("/ws") as ws:
        assert ws.receive_json()["type"] == "snapshot"
        client.post("/api/ips/192.0.2.99/block", json={"reason": "t"})
        seen = set()
        deadline = time.time() + 5
        while time.time() < deadline and not {"response", "ips"} <= seen:
            seen.add(ws.receive_json()["type"])
        assert {"response", "ips"} <= seen


def test_ip_flag_and_relearn_routes(client):
    """Manager integration: expose engine.set_asset_flag and engine.relearn."""
    r = client.post("/api/ips/192.168.1.77/flag", json={"flag": "bridge", "value": True})
    assert r.status_code == 200, r.text
    assert "bridge" in (r.json()["asset"].get("flags") or [])
    assert client.post("/api/ips/192.168.1.77/flag", json={"flag": "nope"}).status_code == 400
    assert client.post("/api/ips/192.168.1.77/flag", json={"flag": "bridge", "value": "yes"}).status_code == 400
    assert client.post("/api/ips/not-an-ip/flag", json={"flag": "bridge"}).status_code == 400
    r = client.post("/api/inventory/relearn", json={"seconds": 60})
    assert r.status_code == 200 and r.json()["learning"] is True
    assert client.post("/api/inventory/relearn", json={"seconds": 1}).status_code == 400
