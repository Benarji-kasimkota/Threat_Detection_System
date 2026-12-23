"""Signal → alert pipeline: thresholds, severity bands, dedup cooldown, signals list, SIEM detection event."""
import time

import pytest

from tests.conftest import alerts_of, pkt


def test_severity_bands(engine):
    assert engine._severity(70) == "MEDIUM" and engine._severity(84.99) == "MEDIUM"
    assert engine._severity(85) == "HIGH" and engine._severity(94.99) == "HIGH"
    assert engine._severity(95) == "CRITICAL" and engine._severity(100) == "CRITICAL"


def _scan(engine, t0, base_port=1000, n=20, src="203.0.113.5"):
    for i in range(n):
        engine.process_packet(pkt(src, "192.168.1.20", dport=base_port + i, ts=t0 + i * 0.05))


def test_dedup_cooldown_on_packet_time(engine):
    t0 = time.time() - 600
    _scan(engine, t0)
    _scan(engine, t0 + 10, base_port=2000)          # within 60 s: same alert suppressed
    n1 = len([a for a in alerts_of(engine) if a["threat_type"] == "PORT_SCAN"])
    _scan(engine, t0 + 120, base_port=3000)         # after the cooldown: alerts again
    n2 = len([a for a in alerts_of(engine) if a["threat_type"] == "PORT_SCAN"])
    assert n1 == 1 and n2 == 2


def test_no_alert_storm_from_one_attack(engine):
    t0 = time.time() - 60
    for i in range(2000):
        engine.process_packet(pkt("203.0.113.5", "192.168.1.20", dport=1 + (i % 1000), ts=t0 + i * 0.01))
    al = alerts_of(engine)
    assert len(al) <= 15, f"{len(al)} alerts for one 20-second scan"


def test_alert_carries_all_signals_and_detection_event(engine):
    t0 = time.time() - 30
    for i in range(20):  # scan of a risky port set from a blocklisted IP → several signal types at once
        engine.process_packet(pkt("185.220.101.1", "192.168.1.20", dport=[23, 445, 3389, 21][i % 4] + 10000 * (i // 4),
                                  ts=t0 + i * 0.05))
    al = alerts_of(engine)
    assert al
    top = al[0]
    assert top["signals"] and top["signals"] == sorted(top["signals"], key=lambda s: -s["score"])
    ev = engine.search_events(q="source:detection category:alert", limit=50)
    assert ev["total"] >= len(al)
    assert all(e["data"].get("alert_id") for e in ev["events"])


def test_weak_signal_alone_never_alerts(engine):
    # one high-entropy DNS lookup = supporting signal only (score 60)
    engine.process_packet(pkt("192.168.1.30", "192.168.1.1", dport=53, proto="UDP",
                              dns_query="x7k2p9q4m1z8w3v6b5n0c4d2f8g1.tunnel.example"))
    engine.end_learning()
    assert [a["threat_type"] for a in alerts_of(engine)] in ([], ["NEW_DEVICE"])


def test_callbacks_fire(make_engine):
    from engine.threat_engine import ThreatEngine
    from tests.conftest import build_config
    import tempfile
    from pathlib import Path
    got = {"alert": [], "event": [], "incident": []}
    d = Path(tempfile.mkdtemp())
    eng = ThreatEngine(build_config(d), alert_callback=got["alert"].append, event_callback=got["event"].append,
                       incident_callback=got["incident"].append)
    try:
        eng.end_learning()
        eng.process_packet(pkt("192.168.1.20", "185.220.101.1", dport=443))
        eng.flush()
        assert got["alert"] and got["incident"] and got["event"]
        assert got["alert"][0]["incident_id"] == got["incident"][0]["id"]
    finally:
        eng.shutdown()
