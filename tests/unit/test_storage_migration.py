"""Opening a v2 logs.db (schema from commit 5213f09 engine/threat_engine.py init_db) with the v3 engine."""
import json
import sqlite3
import time

from tests.conftest import build_config

OLD_SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    REAL    NOT NULL,
    src_ip       TEXT, dst_ip TEXT, dst_port INTEGER, protocol TEXT, dns_query TEXT,
    pkt_size     INTEGER, threat_score REAL, threat_type TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    REAL    NOT NULL,
    threat_type  TEXT    NOT NULL,
    src_ip TEXT, dst_ip TEXT,
    severity     TEXT    NOT NULL,
    score REAL, details TEXT, geo_country TEXT, geo_city TEXT,
    notified     INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts  ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(timestamp);
"""


def _make_old_db(path, n_alerts=7, n_packets=20):
    con = sqlite3.connect(path)
    con.executescript(OLD_SCHEMA)
    now = time.time()
    for i in range(n_alerts):
        con.execute("INSERT INTO alerts (timestamp, threat_type, src_ip, dst_ip, severity, score, details, geo_country,"
                    " geo_city, notified) VALUES (?,?,?,?,?,?,?,?,?,0)",
                    (now - 3600 + i, "PORT_SCAN" if i % 2 else "BLOCKLIST_IP_MATCH", "203.0.113.5", "192.168.1.20",
                     "HIGH", 88.0, json.dumps({"dst_port": 22}), "", ""))
    for i in range(n_packets):
        con.execute("INSERT INTO packets (timestamp, src_ip, dst_ip, dst_port, protocol, dns_query, pkt_size, "
                    "threat_score, threat_type) VALUES (?,?,?,?,?,?,?,?,?)",
                    (now - 1800 + i, "192.168.1.20", "198.51.100.1", 443, "TCP", None, 60, 0.0, "CLEAN"))
    con.commit()
    con.close()


def test_old_db_migrates_and_reads(make_engine, tmp_path):
    db = tmp_path / "old" / "logs.db"
    db.parent.mkdir()
    _make_old_db(str(db))
    cfg = build_config(tmp_path / "old")
    cfg["database"]["path"] = str(db)
    eng = make_engine(cfg=cfg)

    con = sqlite3.connect(str(db))
    cols = {r[1] for r in con.execute("PRAGMA table_info(alerts)")}
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    pcols = {r[1] for r in con.execute("PRAGMA table_info(packets)")}
    con.close()
    assert {"title", "mitre", "signals", "incident_id", "direction", "recommendation", "created_at"} <= cols
    assert {"events", "incidents", "assets", "state"} <= tables
    assert {"tcp_flags", "src_mac", "direction", "action", "sim"} <= pcols

    al = eng.get_recent_alerts(50)
    assert len(al) == 7
    for a in al:
        assert a["severity"] == "HIGH" and a["threat_type"] in ("PORT_SCAN", "BLOCKLIST_IP_MATCH")
        assert isinstance(a.get("mitre"), dict)
        assert isinstance(a.get("signals"), list)
    assert eng.get_alert(al[0]["id"])["id"] == al[0]["id"]
    assert eng.get_live_stats()["alerts_total"] == 7
    assert eng.get_top_threats(10) is not None
    assert eng.get_threat_type_breakdown()
    assert len(eng.get_alerts_in_range(0, time.time() + 1, 100)) == 7


def test_new_rows_after_migration(make_engine, tmp_path):
    from tests.conftest import pkt, alerts_of
    db = tmp_path / "old2" / "logs.db"
    db.parent.mkdir()
    _make_old_db(str(db), n_alerts=1)
    cfg = build_config(tmp_path / "old2")
    cfg["database"]["path"] = str(db)
    eng = make_engine(cfg=cfg)
    eng.end_learning()
    eng.process_packet(pkt("192.168.1.20", "185.220.101.1", dport=443))
    al = alerts_of(eng)
    assert len(al) >= 2 and any(a["threat_type"] == "BLOCKLIST_IP_MATCH" and a["title"] for a in al)


def test_reopen_is_idempotent(make_engine, tmp_path):
    db = tmp_path / "old3" / "logs.db"
    db.parent.mkdir()
    _make_old_db(str(db))
    cfg = build_config(tmp_path / "old3")
    cfg["database"]["path"] = str(db)
    make_engine(cfg=cfg).shutdown()
    eng = make_engine(cfg=cfg)
    assert len(eng.get_recent_alerts(50)) == 7
