import json
import threading
import time

import pytest

from alerts.notifier import Notifier, sev_rank


@pytest.fixture
def posts(monkeypatch):
    import requests
    calls = []
    lock = threading.Lock()

    class R:
        def raise_for_status(self):
            pass

    def fake_post(url, json=None, timeout=None, **kw):
        with lock:
            calls.append((url, json))
        return R()

    monkeypatch.setattr(requests, "post", fake_post)
    return calls


def _cfg(**hooks):
    return {"notifications": {"desktop_enabled": False},
            "webhooks": {"enabled": True, "endpoints": [
                {"name": "d", "url": "https://hooks.example.test/discord", "type": "discord", "min_severity": "HIGH"},
                {"name": "g", "url": "https://hooks.example.test/generic", "type": "generic",
                 "min_severity": "CRITICAL"},
                {"name": "s", "url": "https://hooks.example.test/slack", "type": "slack", "min_severity": "MEDIUM"},
                {"name": "t", "url": "https://hooks.example.test/teams", "type": "teams", "min_severity": "MEDIUM"},
                {"name": "placeholder", "url": "https://hooks.slack.com/services/YOUR/SLACK/WEBHOOK"},
            ]}}


def _alert(sev, sim=False, **kw):
    a = {"id": 1, "severity": sev, "score": 90, "threat_type": "PORT_SCAN", "title": "Port scan",
         "src_ip": "203.0.113.5", "dst_ip": "192.168.1.20", "timestamp": time.time(),
         "details": json.dumps({"sim": sim}), "mitre": {"id": "T1046", "tactic": "Discovery"}}
    a.update(kw)
    return a


def _drain(n):
    n._pool.shutdown(wait=True)


def test_severity_order():
    assert sev_rank("MEDIUM") < sev_rank("HIGH") < sev_rank("CRITICAL")
    assert sev_rank("high") == sev_rank("HIGH") and sev_rank("bogus") == 0


def test_min_severity_gating(posts):
    n = Notifier(_cfg())
    assert [e["name"] for e in n.status()["webhooks"]["endpoints"]] == ["d", "g", "s", "t"], "placeholder URL dropped"
    for sev in ("MEDIUM", "HIGH", "CRITICAL"):
        n.handle_alert(_alert(sev))
    _drain(n)
    by = {}
    for url, payload in posts:
        by.setdefault(url.rsplit("/", 1)[1], 0)
        by[url.rsplit("/", 1)[1]] += 1
    assert by == {"slack": 3, "teams": 3, "discord": 2, "generic": 1}
    assert n.stats["webhook"] == 9


def test_simulated_alerts_skip_webhooks_unless_enabled(posts):
    n = Notifier(_cfg())
    n.handle_alert(_alert("CRITICAL", sim=True))
    _drain(n)
    assert posts == [] and n.stats["skipped_sim"] == 1
    cfg = _cfg()
    cfg["notifications"]["notify_simulated"] = True
    n2 = Notifier(cfg)
    n2.handle_alert(_alert("CRITICAL", sim=True))
    _drain(n2)
    assert len(posts) == 4


def test_handle_alert_is_non_blocking(monkeypatch):
    import requests

    class R:
        def raise_for_status(self):
            pass

    def slow(*a, **k):
        time.sleep(0.5)
        return R()

    monkeypatch.setattr(requests, "post", slow)
    n = Notifier(_cfg())
    t0 = time.time()
    for _ in range(5):
        n.handle_alert(_alert("CRITICAL"))
    assert time.time() - t0 < 0.2
    n.close()
    n._pool.shutdown(wait=True)


def test_placeholders_disable_channels():
    n = Notifier({"notifications": {"desktop_enabled": True},
                  "email": {"enabled": True, "sender": "your-email@gmail.com", "recipient": "admin@example.com"},
                  "webhooks": {"enabled": True, "endpoints": [{"url": "https://hooks.slack.com/services/YOUR/X"}]}})
    st = n.status()
    assert st["email"]["enabled"] is False and st["webhooks"]["enabled"] is False
    n.close()


def test_payload_shapes(posts):
    n = Notifier(_cfg())
    n.handle_alert(_alert("CRITICAL", description="desc", recommendation="do x"))
    _drain(n)
    pay = {u.rsplit("/", 1)[1]: p for u, p in posts}
    assert pay["discord"]["embeds"][0]["timestamp"].endswith("+00:00")
    assert pay["slack"]["attachments"][0]["text"] == "do x"
    assert pay["generic"]["threat_type"] == "PORT_SCAN" and pay["generic"]["source"] == "homeguard"
    assert pay["teams"]["@type"] == "MessageCard"


def test_email_hourly_cap(monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def ehlo(self): pass
        def starttls(self): pass
        def login(self, *a): pass
        def send_message(self, m): sent.append(m)

    import smtplib
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    n = Notifier({"notifications": {"desktop_enabled": False},
                  "email": {"enabled": True, "sender": "hg@example.test", "recipient": "me@example.test",
                            "password": "x", "min_severity": "HIGH", "max_per_hour": 3}})
    for sev in ("MEDIUM",) + ("HIGH",) * 5:
        n.handle_alert(_alert(sev))
    _drain(n)
    assert len(sent) == 3 and n.stats["rate_limited"] == 2
    assert "Port scan" in sent[0]["Subject"]
