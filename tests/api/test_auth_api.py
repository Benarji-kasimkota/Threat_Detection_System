import time

import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import PASSWORD


def test_unauthenticated_access(auth_client):
    c = auth_client
    for path in ("/api/stats", "/api/health", "/api/alerts", "/alerts", "/devices", "/api/events/export"):
        r = c.get(path)
        assert r.status_code == 401 and r.json() == {"error": "Authentication required"}, path
    assert c.post("/api/system/reset").status_code == 401
    r = c.get("/", follow_redirects=False, headers={"accept": "text/html"})
    assert r.status_code == 302 and r.headers["location"] == "/login"
    assert c.get("/login").status_code == 200
    assert c.get("/static/css/app.css").status_code == 200, "static stays public"
    assert c.get("/api/auth/status").json() == {"auth_enabled": True, "authenticated": False}
    assert c.get("/api/docs").status_code == 401


def test_ws_rejected_without_cookie(auth_client):
    with pytest.raises(WebSocketDisconnect) as ei:
        with auth_client.websocket_connect("/ws") as ws:
            ws.receive_json()
    assert ei.value.code == 4401


def test_form_login_cookie_and_logout_revokes(auth_client):
    c = auth_client
    r = c.post("/login", data={"password": "nope"}, headers={"accept": "text/html"}, follow_redirects=False)
    assert r.status_code == 303 and "error=1" in r.headers["location"]
    r = c.post("/login", data={"password": PASSWORD, "next": "//evil.example/x"}, headers={"accept": "text/html"},
               follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/", "open redirect via next must be refused"
    sc = r.headers["set-cookie"]
    assert "homeguard_session=" in sc and "HttpOnly" in sc and "samesite=strict" in sc.lower()
    assert "secure" not in sc.lower().replace("samesite", ""), "no Secure flag over plain http"
    tok = c.cookies.get("homeguard_session")
    assert c.get("/api/stats").status_code == 200
    with c.websocket_connect("/ws") as ws:
        assert ws.receive_json()["type"] == "snapshot"
    assert c.post("/logout", headers={"accept": "application/json"}).json() == {"ok": True}
    c.cookies.set("homeguard_session", tok)
    assert c.get("/api/stats").status_code == 401, "logout must revoke the token server-side"
    with pytest.raises(WebSocketDisconnect) as ei:
        with c.websocket_connect("/ws") as ws:
            ws.receive_json()
    assert ei.value.code == 4401
    c.cookies.clear()
    c.cookies.set("homeguard_session", tok[:-3] + "abc")
    assert c.get("/api/stats").status_code == 401
    c.cookies.clear()


def test_json_login_and_lockout(auth_client):
    c = auth_client
    codes = [c.post("/login", json={"password": f"wrong{i}"}).status_code for i in range(6)]
    assert codes == [401] * 5 + [429], codes
    r = c.post("/login", json={"password": PASSWORD})
    assert r.status_code == 429 and "retry-after" in {k.lower() for k in r.headers}, "locked even with the right password"
    body = c.post("/login", json={"password": "x"}).json()
    assert "error" in body and int(body.get("retry_after", 0)) >= 1


def test_lockout_is_per_ip_and_success_works(make_client, password_hash):
    a = make_client(client_addr=("198.51.100.5", 1), auth={"enabled": True, "password_hash": password_hash})
    r = a.post("/login", json={"password": PASSWORD})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert a.get("/api/stats").status_code == 200


def test_dashboard_brute_force_becomes_an_alert(auth_client):
    c = auth_client
    for i in range(6):
        c.post("/login", json={"password": f"bad{i}"})
    rt = c.app.state.rt
    rt.engine.flush()
    ev = rt.engine.search_events(q="category:auth", limit=50)["events"]
    acts = {e["action"] for e in ev}
    assert {"login_failed", "login_blocked"} <= acts
    assert all(e["src_ip"] == "203.0.113.9" for e in ev if e["action"] == "login_failed")
    al = [a for a in rt.engine.get_recent_alerts(50) if a["threat_type"] == "BRUTE_FORCE"]
    assert al and al[0]["src_ip"] == "203.0.113.9"


def test_open_socket_is_closed_on_logout(auth_client):
    c = auth_client
    assert c.post("/login", json={"password": PASSWORD}).status_code == 200
    with c.websocket_connect("/ws") as ws:
        assert ws.receive_json()["type"] == "snapshot"
        c.post("/logout", headers={"accept": "application/json"})
        code = None
        try:
            for _ in range(200):
                ws.receive_json()
        except WebSocketDisconnect as e:
            code = e.code
    assert code == 4401
