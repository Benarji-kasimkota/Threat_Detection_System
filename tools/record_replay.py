#!/usr/bin/env python3
"""
Record an offline replay of the HomeGuard console from the REAL engine.

Drives ThreatEngine + SimulationController directly (no web server needed),
captures exactly the WebSocket messages the server would broadcast
(snapshot / stats / packets / alert / incident / event / ips / sim) with their
timing, plus the JSON bodies of the main GET endpoints, and writes a replay
file the front-end can play with `?replay=/static/replay.json` or by defining
`window.HG_REPLAY` before the app scripts load.

Everything is synthetic (the simulator never touches a real network) and the
database is a temp file, so the repo's logs.db is not modified.

    python tools/record_replay.py --scenario apt_kill_chain --speed 2 \
        --out dashboard/static/replay/demo.json
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from engine.threat_engine import ThreatEngine  # noqa: E402
from simulation import SimulationController  # noqa: E402

PACKET_NOISE_CATEGORIES = {"traffic"}


def build_config(db_path: str, learning: int) -> dict:
    with open(ROOT / "config.yaml") as fh:
        cfg = yaml.safe_load(fh) or {}
    cfg = copy.deepcopy(cfg)
    cfg.setdefault("database", {})["path"] = db_path
    cfg.setdefault("blocklist", {})["auto_update"] = False
    cfg.setdefault("network", {})["simulate"] = True
    cfg.setdefault("inventory", {})["learning_period_seconds"] = learning
    cfg.setdefault("email", {})["enabled"] = False
    cfg.setdefault("webhooks", {})["enabled"] = False
    cfg.setdefault("virustotal", {})["enabled"] = False
    cfg.setdefault("logging", {})["log_file"] = os.path.join(os.path.dirname(db_path), "hg.log")
    return cfg


class Recorder:
    def __init__(self):
        self.t0 = time.time()
        self.stream: list[dict] = []
        self.lock = threading.Lock()
        self.armed = False

    def arm(self) -> None:
        """Start recording now (t=0). Messages before this are covered by the snapshot."""
        with self.lock:
            self.t0 = time.time()
            self.armed = True

    def push(self, mtype: str, data) -> None:
        with self.lock:
            if not self.armed:
                return
            self.stream.append({"t": int((time.time() - self.t0) * 1000), "msg": {"type": mtype, "data": data}})


def jsonable(obj):
    return json.loads(json.dumps(obj, default=str))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", default="apt_kill_chain", help="scenario id(s), comma separated")
    ap.add_argument("--speed", type=float, default=2.0)
    ap.add_argument("--baseline-rate", type=float, default=10.0)
    ap.add_argument("--warmup", type=float, default=8.0, help="seconds of baseline before the attack")
    ap.add_argument("--cooldown", type=float, default=6.0, help="seconds recorded after the last scenario")
    ap.add_argument("--max-packets", type=int, default=20, help="packets kept per 1 s batch (server sends <=60)")
    ap.add_argument("--out", default=str(ROOT / "dashboard" / "static" / "replay" / "demo.json"))
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="hg-replay-")
    cfg = build_config(os.path.join(tmp, "replay.db"), learning=3)
    rec = Recorder()

    def on_alert(a):
        rec.push("alert", jsonable(a))

    def on_event(e):
        if e.get("category") in PACKET_NOISE_CATEGORIES and e.get("source") == "sensor":
            return
        rec.push("event", jsonable(e))

    def on_incident(i):
        rec.push("incident", jsonable(i))

    engine = ThreatEngine(cfg, alert_callback=on_alert, event_callback=on_event, incident_callback=on_incident)
    sim_holder: dict = {}

    def on_narrate(n):
        sim = sim_holder.get("sim")
        status = n.get("status") if n.get("kind") == "state" else (sim.status() if sim else None)
        rec.push("sim", jsonable({"status": status, "narration": None if n.get("kind") == "state" else n}))

    sim = SimulationController(engine, cfg, narrate_callback=on_narrate)
    sim_holder["sim"] = sim

    def snapshot():
        return jsonable({
            "stats": engine.get_live_stats(), "risk": engine.get_risk_summary(),
            "alerts": engine.get_recent_alerts(30), "incidents": engine.get_incidents(limit=20),
            "ips": engine.get_ip_table(), "events": engine.search_events(limit=50)["events"],
            "sim": sim.status(), "topology": sim.topology(),
        })

    stop = threading.Event()
    last_pkt_ts = [time.time()]

    def ticker():
        n = 0
        while not stop.wait(1.0):
            n += 1
            rec.push("stats", jsonable({"stats": engine.get_live_stats(), "risk": engine.get_risk_summary()}))
            pk = [p for p in engine.get_recent_packets(400) if (p.get("timestamp") or 0) > last_pkt_ts[0]]
            if pk:
                last_pkt_ts[0] = max(p.get("timestamp") or 0 for p in pk)
                pk.reverse()            # newest last
                keep = [p for p in pk if p.get("threat_type") not in (None, "CLEAN")][-args.max_packets:]
                rest = [p for p in pk if p.get("threat_type") in (None, "CLEAN")]
                step = max(1, len(rest) // max(1, args.max_packets - len(keep)))
                sample = sorted(keep + rest[::step][: max(0, args.max_packets - len(keep))], key=lambda p: p.get("timestamp") or 0)
                rec.push("packets", [{k: v for k, v in p.items() if v is not None} for p in jsonable(sample)])
            if n % 6 == 0:
                rec.push("ips", jsonable(engine.get_ip_table()))

    # Start: snapshot, baseline, ticker
    sim.start_baseline(rate=args.baseline_rate)
    time.sleep(0.5)
    rec.arm()
    rec.push("snapshot", snapshot())
    th = threading.Thread(target=ticker, daemon=True)
    th.start()
    time.sleep(args.warmup)

    for sid in [s.strip() for s in args.scenario.split(",") if s.strip()]:
        print(f"running {sid} at {args.speed}x …", flush=True)
        sim.run_scenario(sid, speed=args.speed)
        t_start = time.time()
        while time.time() - t_start < 600:
            st = sim.status()
            if not st.get("scenario"):
                break
            time.sleep(0.25)
        time.sleep(2.0)
    time.sleep(args.cooldown)
    stop.set()
    th.join(2)
    engine.flush(3.0)

    # GET bodies (end state; the player derives most list views from the stream)
    responses = {
        "/api/health": {"status": "ok", "version": engine.get_live_stats().get("version"), "mode": engine.mode},
        "/api/stats": engine.get_live_stats(),
        "/api/risk": engine.get_risk_summary(),
        "/api/traffic/series": {"series": engine.get_traffic_series(300, 5)},
        "/api/traffic/protocols": {"protocols": engine.get_protocol_breakdown(300)},
        "/api/traffic/talkers": {"talkers": engine.get_top_talkers(300, 10)},
        "/api/router/leases": {"leases": engine.get_router_leases()},
        "/api/mitre": {"tactics": engine.get_mitre_coverage()},
        "/api/rules": {"rules": engine.get_rules()},
        "/api/topology": sim.topology(),
        "/api/sim/scenarios": {"scenarios": sim.list_scenarios()},
        "/api/sim/status": sim.status(),
    }
    # Alert / incident / IP detail bodies are composed by the player from the stream state,
    # so only the incident details (small, include notes) are stored.
    for inc in engine.get_incidents(limit=100):
        responses[f"/api/incidents/{inc['id']}"] = engine.get_incident(inc["id"])

    out = {"meta": {"recorded_at": time.time(), "scenarios": args.scenario, "speed": args.speed,
                    "duration_ms": rec.stream[-1]["t"] if rec.stream else 0,
                    "note": "Synthetic HomeGuard simulation recorded from the real engine (tools/record_replay.py)."},
           "loop": True, "responses": jsonable(responses), "stream": rec.stream}
    sim.shutdown()
    engine.shutdown()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(out, fh, separators=(",", ":"))
    kinds: dict[str, int] = {}
    for m in rec.stream:
        kinds[m["msg"]["type"]] = kinds.get(m["msg"]["type"], 0) + 1
    print(f"wrote {args.out}: {os.path.getsize(args.out) // 1024} KB, {len(rec.stream)} messages {kinds}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
