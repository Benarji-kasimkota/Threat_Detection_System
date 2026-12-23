"""Shared fixtures for the HomeGuard SOC v3 test suite.

Everything here is synthetic and offline:
* config.yaml is loaded and then overridden: temp DB per test, blocklist feeds off,
  notifications / email / webhooks / desktop off, GeoIP off, no log file, syslog off.
* Engines, simulators and TestClients are always shut down after the test.
"""
from __future__ import annotations

import copy
import os
import sys
import time
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

HOME_NET = "192.168.1.0/24"
GATEWAY = "192.168.1.1"


def deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _load_repo_config() -> dict:
    with open(REPO / "config.yaml", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def build_config(tmp_path: Path, **over) -> dict:
    """config.yaml + safe test overrides + caller overrides (deep-merged)."""
    cfg = _load_repo_config()
    safe = {
        "network": {"simulate": True, "home_networks": [HOME_NET], "gateway": GATEWAY},
        "database": {"path": str(tmp_path / "hg.db")},
        "blocklist": {"auto_update": False},
        "notifications": {"desktop_enabled": False, "notify_simulated": False},
        "email": {"enabled": False},
        "webhooks": {"enabled": False},
        "virustotal": {"enabled": False},
        "urlhaus": {"lookup_enabled": False},
        "geoip": {"enabled": False},
        "syslog": {"enabled": False},
        "inventory": {"learning_period_seconds": 0},
        "simulation": {"autostart_baseline": False, "seed": 7},
        "pcap": {"export_dir": str(tmp_path / "pcap")},
        "logging": {"level": "WARNING", "log_file": None},
    }
    cfg = deep_merge(cfg, safe)
    cfg["logging"].pop("log_file", None)
    return deep_merge(cfg, over)


@pytest.fixture
def config(tmp_path):
    return build_config(tmp_path)


@pytest.fixture
def make_engine(tmp_path):
    """Factory: make_engine(**config_overrides) -> ThreatEngine (shut down after the test)."""
    from engine.threat_engine import ThreatEngine
    made = []

    def _make(cfg=None, **over):
        cfg = cfg or build_config(tmp_path / f"e{len(made)}", **over)
        Path(cfg["database"]["path"]).parent.mkdir(parents=True, exist_ok=True)
        eng = ThreatEngine(cfg)
        made.append(eng)
        return eng

    yield _make
    for e in made:
        try:
            e.shutdown()
        except Exception:
            pass


@pytest.fixture
def engine(make_engine):
    eng = make_engine()
    eng.end_learning()
    return eng


@pytest.fixture
def make_sim(tmp_path):
    from engine.threat_engine import ThreatEngine
    from simulation import SimulationController
    made = []

    def _make(**over):
        cfg = build_config(tmp_path / f"s{len(made)}", **over)
        Path(cfg["database"]["path"]).parent.mkdir(parents=True, exist_ok=True)
        eng = ThreatEngine(cfg)
        sim = SimulationController(eng, cfg)
        made.append((sim, eng))
        return sim, eng

    yield _make
    for sim, eng in made:
        for fn in (sim.shutdown, eng.shutdown):
            try:
                fn()
            except Exception:
                pass


@pytest.fixture
def sim_engine(make_sim):
    return make_sim()


@pytest.fixture
def make_client(tmp_path):
    """Factory: make_client(client_addr=None, **config_overrides) -> entered TestClient."""
    from fastapi.testclient import TestClient
    from dashboard.server import create_app
    clients = []

    def _make(client_addr=None, **over):
        cfg = build_config(tmp_path / f"c{len(clients)}", **over)
        Path(cfg["database"]["path"]).parent.mkdir(parents=True, exist_ok=True)
        app = create_app(cfg)
        kw = {"client": client_addr} if client_addr else {}
        c = TestClient(app, **kw)
        c.__enter__()
        clients.append(c)
        wait_ready(c)
        return c

    yield _make
    for c in clients:
        try:
            c.__exit__(None, None, None)
        except Exception:
            pass


def wait_ready(c, timeout=10.0):
    rt = getattr(c.app.state, "rt", None)
    deadline = time.time() + timeout
    while time.time() < deadline:
        rt = getattr(c.app.state, "rt", None)
        if rt is not None and getattr(rt, "engine", None) is not None:
            return rt
        time.sleep(0.05)
    return rt


@pytest.fixture
def client(make_client):
    return make_client()


PASSWORD = "correct horse battery"


@pytest.fixture(scope="session")
def password_hash():
    from passlib.hash import pbkdf2_sha256
    return pbkdf2_sha256.hash(PASSWORD)


@pytest.fixture
def auth_client(make_client, password_hash):
    return make_client(client_addr=("203.0.113.9", 50000),
                       auth={"enabled": True, "password_hash": password_hash,
                             "session_secret": "test-secret-0123456789abcdef"})


# --------------------------------------------------------------- packet helpers
def pkt(src, dst, sport=40000, dport=80, proto="TCP", size=60, flags="S", ts=None, **kw):
    d = {"timestamp": ts if ts is not None else time.time(), "src_ip": src, "dst_ip": dst,
         "src_port": sport, "dst_port": dport, "protocol": proto, "pkt_size": size,
         "dns_query": None, "tcp_flags": flags if proto == "TCP" else None,
         "src_mac": None, "dst_mac": None, "arp_op": None}
    d.update(kw)
    return d


def alerts_of(engine, limit=2000):
    engine.flush()
    return engine.get_alerts_in_range(0, time.time() + 10_000, limit)


def detected_types(alerts) -> set:
    out = set()
    for a in alerts:
        out.add(a.get("threat_type"))
        for s in a.get("signals") or []:
            out.add(s.get("type"))
    return out
