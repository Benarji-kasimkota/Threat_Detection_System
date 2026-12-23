"""Regression tests for the back-end fix round 2 (reviewer R-n / QA BUG-n ids in each test name or comment)."""
import logging
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import pytest

from dashboard.auth import AuthManager


def _am(**over):
    cfg = {"enabled": True, "password_hash": "", "session_secret": "unit-test-secret-0123456789",
           "max_failures": 5, "lockout_window_seconds": 60}
    cfg.update(over)
    return AuthManager({"auth": cfg})


# ------------------------------------------------------------------ R-8 login rate limiting
def test_concurrent_attempts_cannot_overrun_lockout():
    am = _am()
    barrier = threading.Barrier(40)

    def one(_):
        barrier.wait()
        wait, _n = am.begin_attempt("203.0.113.9")
        return "locked" if wait else "evaluated"

    with ThreadPoolExecutor(40) as ex:
        res = Counter(ex.map(one, range(40)))
    assert res == {"evaluated": 5, "locked": 35}


def test_ipv6_clients_are_keyed_by_slash_64():
    am = _am(max_failures=3)
    for i in range(3):
        am.begin_attempt(f"2001:db8:1:2::{i + 1:x}")
    assert am.locked_out("2001:db8:1:2:ffff::9") > 0, "same /64 shares one budget"
    assert am.locked_out("2001:db8:1:3::1") == 0, "another /64 is separate"
    assert AuthManager.client_key("::ffff:198.51.100.4") == "198.51.100.4"


def test_global_failed_login_cap():
    am = _am(max_failures=5, global_max_failures=10)
    for i in range(10):
        wait, _ = am.begin_attempt(f"198.51.100.{i}")
        assert wait == 0
    assert am.begin_attempt("192.0.2.200")[0] > 0, "a spray from many addresses hits the global cap"


def test_success_clears_provisional_failure():
    am = _am(max_failures=2, global_max_failures=2)
    am.begin_attempt("192.0.2.1")
    am.clear_failures("192.0.2.1")  # the password was right
    assert am.locked_out("192.0.2.1") == 0
    am.begin_attempt("192.0.2.2")
    assert am.locked_out("192.0.2.3") == 0, "the cleared attempt does not count toward the global cap"


def test_failure_table_evicts_oldest_instead_of_clearing():
    am = _am(max_failures=2, global_max_failures=10**9)
    am.max_tracked_clients = 100
    am.begin_attempt("192.0.2.250")
    am.begin_attempt("192.0.2.250")  # locked
    for i in range(98):
        am.begin_attempt(f"10.0.{i // 250}.{i % 250}")
    assert am.locked_out("192.0.2.250") > 0, "a recent lockout survives while the table is not full"
    for i in range(98, 400):
        am.begin_attempt(f"10.0.{i // 250}.{i % 250}")
    assert len(am._failures) <= 100
    assert "10.0.1.149" in am._failures, "newest entries are kept"
    assert "10.0.0.0" not in am._failures, "oldest entries are evicted first"


def test_password_check_uses_dedicated_pool():
    am = _am()
    ex = am.executor
    assert ex is am.executor and ex._max_workers == 2
    am.close()


# ------------------------------------------------------------------ R-13 / R-14 notifier
def _hook_cfg(**ep):
    e = {"name": "g", "url": "https://hooks.example.test/T0KEN-SECRET", "type": "generic", "min_severity": "HIGH"}
    e.update(ep)
    return {"notifications": {"desktop_enabled": False}, "webhooks": {"enabled": True, "endpoints": [e]}}


def _alert(i=1):
    import time
    return {"id": i, "severity": "CRITICAL", "score": 96, "threat_type": "PORT_SCAN", "src_ip": "203.0.113.5",
            "dst_ip": "192.168.1.20", "timestamp": time.time(), "details": "{}"}


@pytest.mark.parametrize("kind", ["http", "conn"])
def test_webhook_failure_never_logs_url(monkeypatch, caplog, kind):
    import requests
    from alerts.notifier import Notifier

    class Resp:
        status_code = 403

        def raise_for_status(self):
            raise requests.HTTPError("403 Client Error: Forbidden for url: https://hooks.example.test/T0KEN-SECRET",
                                     response=self)

    def post(url, **kw):
        if kind == "conn":
            raise requests.ConnectionError(f"HTTPSConnectionPool(host='hooks.example.test'): Max retries with url: {url}")
        return Resp()

    monkeypatch.setattr(requests, "post", post)
    n = Notifier(_hook_cfg())
    with caplog.at_level(logging.DEBUG):
        n.handle_alert(_alert())
        n._pool.shutdown(wait=True)
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert n.stats["failed"] == 1
    assert "T0KEN-SECRET" not in text and "hooks.example.test" not in text
    assert "'g'" in text and ("403" in text if kind == "http" else "ConnectionError" in text)


def test_notifier_queue_is_bounded(monkeypatch):
    import requests
    from alerts.notifier import Notifier
    gate = threading.Event()

    class R:
        def raise_for_status(self):
            pass

    def slow(url, **kw):
        gate.wait(5)
        return R()

    monkeypatch.setattr(requests, "post", slow)
    cfg = _hook_cfg(max_per_hour=10_000)
    cfg["notifications"]["max_queue"] = 3
    n = Notifier(cfg)
    for i in range(20):
        n.handle_alert(_alert(i))
    assert n.status()["pending"] <= 3 and n.stats["dropped"] == 17
    gate.set()
    n._pool.shutdown(wait=True)
    assert n.stats["webhook"] == 3


def test_webhook_per_endpoint_hourly_cap(monkeypatch):
    import requests
    from alerts.notifier import Notifier
    delivered = []

    class R:
        def raise_for_status(self):
            pass

    monkeypatch.setattr(requests, "post", lambda url, **kw: R())
    n = Notifier(_hook_cfg(max_per_hour=2), on_delivered=delivered.append)
    for i in range(5):
        n.handle_alert(_alert(i))
    n._pool.shutdown(wait=True)
    assert n.stats["webhook"] == 2 and n.stats["rate_limited"] == 3
    assert sorted(delivered) == [0, 1], "on_delivered (engine.mark_notified hook) gets each delivered alert id"
    assert n.status()["webhooks"]["endpoints"][0]["max_per_hour"] == 2


def test_default_webhook_cap_is_60():
    from alerts.notifier import Notifier
    n = Notifier(_hook_cfg())
    assert n.status()["webhooks"]["endpoints"][0]["max_per_hour"] == 60
    n.close()


# ------------------------------------------------------------------ item 16 pcap packets are tagged
def test_pcap_import_tags_packets_source_pcap(tmp_path):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import ARP, Ether
    from scapy.utils import wrpcap
    from agent.pcap_handler import import_pcap_file

    path = tmp_path / "t.pcap"
    wrpcap(str(path), [Ether() / IP(src="192.168.1.10", dst="192.0.2.80") / TCP(dport=443, flags="S"),
                       Ether(src="aa:bb:cc:dd:ee:01") / ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:01")])

    class Eng:
        seen = []

        def get_live_stats(self):
            return {"alerts_total": 0}

        def process_packet(self, p):
            self.seen.append(p)
            return {"threat_score": 0}

    e = Eng()
    res = import_pcap_file(str(path), e)
    assert res["packets_processed"] == 2
    assert [p.get("source") for p in e.seen] == ["pcap", "pcap"]
