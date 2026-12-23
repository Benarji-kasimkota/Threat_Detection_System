import itertools
import time

import pytest

from engine import mitre
from engine.incidents import IncidentManager
from engine.storage import Storage
from tests.conftest import alerts_of, pkt

_ids = itertools.count(1)


@pytest.fixture
def im(tmp_path):
    st = Storage(str(tmp_path / "inc.db"))
    yield IncidentManager(st, window_seconds=900)
    st.close()


def A(ttype, tactic, sev="MEDIUM", src="203.0.113.50", dst="192.168.1.20"):
    return {"id": next(_ids), "threat_type": ttype, "severity": sev, "title": ttype.title(), "src_ip": src,
            "dst_ip": dst, "timestamp": time.time(), "mitre": {"tactic": tactic}}


def test_same_attacker_in_window_joins_one_incident(im):
    t = 1_000_000.0
    i1, _ = im.on_alert(A("PORT_SCAN", "Reconnaissance"), {"203.0.113.50"}, set(), now=t)
    i2, _ = im.on_alert(A("BRUTE_FORCE", "Credential Access", "HIGH"), {"203.0.113.50"}, set(), now=t + 300)
    assert i1["id"] == i2["id"] and i2["alert_count"] == 2
    assert i2["severity"] == "HIGH"
    assert set(i2) >= {"id", "title", "status", "severity", "created_at", "updated_at", "primary_ip", "ips",
                       "alert_ids", "alert_count", "threat_types", "tactics", "timeline", "notes", "summary"}


def test_outside_window_starts_new_incident(im):
    t = 1_000_000.0
    i1, _ = im.on_alert(A("PORT_SCAN", "Reconnaissance"), {"203.0.113.50"}, set(), now=t)
    i2, _ = im.on_alert(A("PORT_SCAN", "Reconnaissance"), {"203.0.113.50"}, set(), now=t + 901)
    assert i1["id"] != i2["id"]


def test_different_attackers_are_separate(im):
    t = 1_000_000.0
    i1, _ = im.on_alert(A("PORT_SCAN", "Reconnaissance", src="203.0.113.50"), {"203.0.113.50"}, set(), now=t)
    i2, _ = im.on_alert(A("PORT_SCAN", "Reconnaissance", src="203.0.113.51"), {"203.0.113.51"}, set(), now=t + 1)
    assert i1["id"] != i2["id"]


def test_merge_when_alert_links_two_incidents(im):
    t = 1_000_000.0
    i1, _ = im.on_alert(A("PORT_SCAN", "Reconnaissance", src="203.0.113.50"), {"203.0.113.50"}, set(), now=t)
    i2, _ = im.on_alert(A("C2_BEACONING", "Command and Control", src="192.168.1.40", dst="198.51.100.66"),
                        {"192.168.1.40"}, set(), now=t + 10)
    assert i1["id"] != i2["id"]
    i3, merged = im.on_alert(A("BRUTE_FORCE_SUCCESS", "Initial Access", "CRITICAL", src="203.0.113.50",
                               dst="192.168.1.40"), {"203.0.113.50"}, {"192.168.1.40"}, now=t + 20)
    assert i3["id"] == i1["id"], "oldest incident survives"
    assert [m["id"] for m in merged] == [i2["id"]]
    assert merged[0]["status"] == "resolved" and merged[0].get("merged_into") == i1["id"]
    assert set(i3["threat_types"]) == {"PORT_SCAN", "C2_BEACONING", "BRUTE_FORCE_SUCCESS"}
    assert i3["severity"] == "CRITICAL"


def test_tactics_in_kill_chain_order(im):
    t = 1_000_000.0
    for i, (tt, tac) in enumerate([("DATA_EXFILTRATION", "Exfiltration"), ("PORT_SCAN", "Reconnaissance"),
                                   ("C2_BEACONING", "Command and Control"), ("BRUTE_FORCE", "Credential Access"),
                                   ("BRUTE_FORCE_SUCCESS", "Initial Access")]):
        inc, _ = im.on_alert(A(tt, tac), {"203.0.113.50"}, set(), now=t + i)
    assert inc["tactics"] == ["Reconnaissance", "Initial Access", "Credential Access", "Command and Control",
                              "Exfiltration"]
    assert inc["severity"] == "CRITICAL" and inc["title"].startswith("Multi-stage attack")
    assert inc["tactics"] == mitre.order_tactics(inc["tactics"])


def test_update_status_note_and_validation(im):
    inc, _ = im.on_alert(A("PORT_SCAN", "Reconnaissance"), {"203.0.113.50"}, set(), now=1_000_000.0)
    out = im.update(inc["id"], status="investigating", note="looking into it")
    assert out["status"] == "investigating" and out["notes"][-1]["text"] == "looking into it"
    assert {t["kind"] for t in out["timeline"]} >= {"alert", "status", "note"}
    with pytest.raises(ValueError):
        im.update(inc["id"], status="bogus")
    assert im.update(99999, status="resolved") is None


def test_incidents_survive_restart(tmp_path):
    st = Storage(str(tmp_path / "p.db"))
    im = IncidentManager(st)
    inc, _ = im.on_alert(A("PORT_SCAN", "Reconnaissance"), {"203.0.113.50"}, set())
    st.close()
    st2 = Storage(str(tmp_path / "p.db"))
    try:
        assert IncidentManager(st2).get(inc["id"])["alert_count"] == 1
    finally:
        st2.close()


@pytest.mark.xfail(strict=True, reason="BUG-3: incident correlation window is measured on wall-clock time, not on "
                                       "alert (packet) time, so a PCAP replay of attacks hours apart becomes one incident")
def test_engine_window_uses_alert_time(engine):
    t0 = time.time() - 7200
    for i in range(20):
        engine.process_packet(pkt("203.0.113.50", "192.168.1.20", dport=1000 + i, ts=t0 + i * 0.1))
    for i in range(20):
        engine.process_packet(pkt("203.0.113.50", "192.168.1.20", dport=2000 + i, ts=t0 + 3600 + i * 0.1))
    scans = [a for a in alerts_of(engine) if a["threat_type"] == "PORT_SCAN"]
    assert len(scans) == 2
    assert scans[0]["incident_id"] != scans[1]["incident_id"]


# ------------------------------------------------------------------ MITRE catalogue
def _engine_threat_types():
    """Every threat type the engine code can emit (parsed from the source)."""
    import pathlib
    import re
    types = set()
    for f in pathlib.Path("engine").glob("*.py"):
        types |= set(re.findall(r'Signal\(\s*"([A-Z_]+)"', f.read_text()))
    return types


def test_catalogue_covers_every_emitted_type():
    emitted = _engine_threat_types()
    assert len(emitted) >= 18, emitted
    missing = sorted(t for t in emitted if t not in mitre.THREATS)
    assert not missing, f"no MITRE/title/recommendation entry for: {missing}"
    for t in emitted:
        info = mitre.THREATS[t]
        assert info.get("title"), t
        assert info.get("recommendation"), t
        assert (info.get("mitre") or {}).get("tactic") in mitre.TACTIC_ORDER, t
        assert (info.get("mitre") or {}).get("id", "").startswith("T"), t


def test_describe_fills_templates_safely():
    d = mitre.describe("PORT_SCAN", {"src": "203.0.113.5", "dst": "192.168.1.20", "src_label": "203.0.113.5",
                                     "dst_label": "nas (192.168.1.20)", "dst_port": 22, "detail": "30 ports"})
    assert d["title"] and d["recommendation"] and "{" not in d["description"]
    assert set(d["mitre"]) >= {"tactic", "technique", "id"}
    # unknown type / missing keys never raise
    d = mitre.describe("SOMETHING_NEW", {})
    assert d["title"]


def test_rule_types_and_coverage(engine):
    cov = engine.get_mitre_coverage()
    assert cov and all(set(c) >= {"tactic", "techniques"} for c in cov)
    tactics = [c["tactic"] for c in cov]
    assert tactics == mitre.order_tactics(tactics)
    covered = {t for c in cov for tech in c["techniques"] for t in tech["threat_types"]}
    assert _engine_threat_types() - {"ML_ANOMALY"} <= covered | {"ML_ANOMALY"}
    for r in engine.get_rules():
        assert r["type"] in covered, f"custom rule {r['type']} missing from MITRE coverage"
