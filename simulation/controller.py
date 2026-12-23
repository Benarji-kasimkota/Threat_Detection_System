"""
SimulationController (contract §7) — drives the virtual home network.

* start_baseline(rate) / stop_baseline(): benign traffic + router events in a thread.
* run_scenario(id, speed): one attack at a time in a thread, narrated
  (start → stage… → done/stopped) to narrate_callback and stored as SIEM
  events (source "simulation", category "scenario"). After the run the
  controller checks the engine's alerts for the scenario's expected detections.
* run_scenario_fast(id) / run_baseline_burst(n): synchronous, virtual-clock
  variants for tests (no sleeping; timestamps end at "now").

Nothing here touches a real network: packets are dicts handed to
engine.process_packet().
"""

from __future__ import annotations

import itertools
import logging
import threading
import time
import uuid
from typing import Callable, Optional

from engine.netutil import cfg_get
from simulation import topology as T
from simulation.baseline import BaselineGenerator
from simulation.scenarios import Scenario, Wait, build_all

logger = logging.getLogger(__name__)


class _Clock:
    """Real-time pacing with a speed multiplier (deadline based, stoppable)."""

    def __init__(self, speed: float, stop: threading.Event):
        self.speed = speed
        self.stop = stop
        self.start = time.time()
        self.virtual = 0.0

    def now(self) -> float:
        return time.time()

    def wait(self, seconds: float, min_real: float = 0.0) -> bool:
        self.virtual += max(seconds, min_real * self.speed)
        target = self.start + self.virtual / self.speed
        delay = target - time.time()
        if delay > 0.002:
            return not self.stop.wait(delay)
        return not self.stop.is_set()


class _VirtualClock:
    def __init__(self, start: float):
        self.t = start

    def now(self) -> float:
        return self.t

    def wait(self, seconds: float, min_real: float = 0.0) -> bool:
        self.t += seconds
        return True


class SimulationController:
    def __init__(self, engine, config: Optional[dict] = None, narrate_callback: Optional[Callable] = None):
        self.engine = engine
        self._cfg = config or {}
        self._narrate_cb = narrate_callback
        self._scenarios: dict[str, Scenario] = build_all()
        self._lock = threading.RLock()
        self._topology_epoch: Optional[int] = None
        self._seed = cfg_get(self._cfg, "simulation.seed", None)
        self._seq = itertools.count(1)
        # baseline
        self._bl_gen = BaselineGenerator(self._seed)
        self._bl_thread: Optional[threading.Thread] = None
        self._bl_stop = threading.Event()
        self._bl_rate = float(cfg_get(self._cfg, "simulation.baseline_rate", 8.0))
        self._bl_sent = 0
        self._bl_events = 0
        # scenario
        self._sc_thread: Optional[threading.Thread] = None
        self._sc_stop = threading.Event()
        self._current: Optional[dict] = None
        self._last_run: Optional[dict] = None
        self._closed = False

    # ================================================================ topology
    def topology(self) -> dict:
        return T.topology_dict()

    def _ensure_topology(self, clock_now: Optional[float] = None) -> None:
        """Announce the virtual network to the engine once per engine epoch."""
        epoch = getattr(self.engine, "epoch", 0)
        with self._lock:
            if self._topology_epoch == epoch:
                return
            self._topology_epoch = epoch
        ts = clock_now or time.time()
        if hasattr(self.engine, "register_device"):
            try:
                self.engine.register_device(T.ROUTER.ip, T.ROUTER.mac, T.ROUTER.name, "router", role="gateway",
                                            trusted=True, source="simulation")
            except TypeError:   # an engine without the source parameter
                self.engine.register_device(T.ROUTER.ip, T.ROUTER.mac, T.ROUTER.name, "router", role="gateway",
                                            trusted=True)
        self.engine.ingest_event({"ts": ts, "source": "simulation", "category": "system", "action": "topology",
                                  "message": f"Virtual home network online: router {T.ROUTER.ip} + "
                                             f"{len(T.DEVICES)} devices (synthetic traffic only)",
                                  "tags": ["simulation"], "data": self.topology()})
        for d in T.DEVICES:
            ev = T.lease_event(d)
            ev["ts"] = ts
            self.engine.ingest_event(ev)
            if d.wireless:
                self.engine.ingest_event({"ts": ts, **T.router_event(
                    "wifi", "assoc", f"Wi-Fi: {d.name} ({d.mac}) associated on 5 GHz", dst_ip=d.ip,
                    data={"mac": d.mac, "ssid": "HomeNet"})})
        if hasattr(self.engine, "end_learning"):
            self.engine.end_learning()

    def _set_active(self) -> None:
        active = bool((self._bl_thread and self._bl_thread.is_alive()) or
                      (self._sc_thread and self._sc_thread.is_alive()))
        if hasattr(self.engine, "set_simulation_active"):
            self.engine.set_simulation_active(active)

    # ================================================================ baseline
    def start_baseline(self, rate: float = 8.0) -> dict:
        rate = max(0.5, min(float(rate or 8.0), 2000.0))
        with self._lock:
            self._bl_rate = rate
            if self._bl_thread and self._bl_thread.is_alive():
                self._notify_state()
                return self.status()["baseline"]
            self._ensure_topology()
            self._bl_stop.clear()
            self._bl_thread = threading.Thread(target=self._baseline_loop, daemon=True, name="HGSimBaseline")
            self._bl_thread.start()
        self.engine.set_simulation_active(True) if hasattr(self.engine, "set_simulation_active") else None
        self._notify_state()
        return self.status()["baseline"]

    def stop_baseline(self) -> dict:
        self._bl_stop.set()
        t = self._bl_thread
        if t and t is not threading.current_thread():
            t.join(timeout=3)
        self._set_active()
        self._notify_state()
        return self.status()["baseline"]

    def _baseline_loop(self) -> None:
        tick = 0.1
        budget = 0.0
        last = time.time()
        while not self._bl_stop.is_set():
            try:
                self._ensure_topology()
                now = time.time()
                budget += (now - last) * self._bl_rate
                last = now
                for item in self._bl_gen.due_periodic(now):
                    self._emit(item, now)
                n = int(budget)
                budget -= n
                for _ in range(min(n, int(self._bl_rate * 2) + 1)):
                    self._emit(self._bl_gen.next_packet(), time.time())
            except Exception:  # noqa: BLE001
                logger.exception("baseline tick failed")
            self._bl_stop.wait(tick)

    def _emit(self, item: dict, ts: float, from_baseline: bool = True) -> None:
        if "category" in item and "source" in item and "src_mac" not in item:
            ev = dict(item)
            ev["ts"] = ts
            self.engine.ingest_event(ev)
            if from_baseline:
                self._bl_events += 1
        else:
            p = dict(item)
            p["timestamp"] = ts
            self.engine.process_packet(p)
            if from_baseline:
                self._bl_sent += 1

    def run_baseline_burst(self, n_packets: int = 2000, rate: float = 8.0, end_ts: Optional[float] = None) -> dict:
        """Synchronously feed n benign packets on a virtual clock spanning n/rate seconds (ending now)."""
        rate = max(0.5, float(rate))
        end = end_ts or time.time()
        clock = _VirtualClock(end - n_packets / rate)
        self._ensure_topology(clock.now())
        gen = BaselineGenerator(self._seed)
        sent = events = 0
        step = 1.0 / rate
        while sent < n_packets:
            for item in gen.due_periodic(clock.now()):
                is_event = "category" in item and "src_mac" not in item
                self._emit(item, clock.now(), from_baseline=False)
                if is_event:
                    events += 1
                else:
                    sent += 1
            self._emit(gen.next_packet(), clock.now(), from_baseline=False)
            sent += 1
            clock.wait(step)
        return {"packets": sent, "events": events, "virtual_seconds": round(n_packets / rate, 1)}

    # ================================================================ scenarios
    def list_scenarios(self) -> list[dict]:
        return [s.meta() for s in self._scenarios.values()]

    def get_scenario(self, scenario_id: str) -> Optional[dict]:
        s = self._scenarios.get(scenario_id)
        return s.meta() if s else None

    def run_scenario(self, scenario_id: str, speed: float = 1.0) -> dict:
        scn = self._scenarios.get(scenario_id)
        if scn is None:
            raise ValueError(f"unknown scenario '{scenario_id}'")
        speed = max(0.1, min(float(speed or 1.0), 50.0))
        with self._lock:
            if self._sc_thread and self._sc_thread.is_alive():
                raise ValueError(f"scenario '{self._current['id'] if self._current else '?'}' is already running")
            self._ensure_topology()
            self._sc_stop.clear()
            run = self._new_run(scn, speed, time.time())
            self._current = run
            self._sc_thread = threading.Thread(target=self._scenario_thread, args=(scn, run), daemon=True,
                                               name=f"HGSim-{scn.id}")
            self._sc_thread.start()
        if hasattr(self.engine, "set_simulation_active"):
            self.engine.set_simulation_active(True)
        return {"run_id": run["run_id"], "scenario_id": scn.id, "name": scn.name, "speed": speed,
                "started_at": run["started_at"], "stages_total": len(scn.stages),
                "duration_s": round(scn.duration_s / speed, 1), "expected_detections": list(scn.expected)}

    def run_scenario_fast(self, scenario_id: str, end_ts: Optional[float] = None) -> dict:
        """Synchronous virtual-clock run (tests). Returns the run record incl. detected/missing."""
        scn = self._scenarios.get(scenario_id)
        if scn is None:
            raise ValueError(f"unknown scenario '{scenario_id}'")
        end = end_ts or time.time()
        clock = _VirtualClock(end - scn.duration_s)
        self._ensure_topology(clock.now())
        run = self._new_run(scn, 0.0, clock.now())
        run["fast"] = True
        self._execute(scn, run, clock, threading.Event())
        return run

    def stop_scenario(self) -> dict:
        self._sc_stop.set()
        t = self._sc_thread
        if t and t is not threading.current_thread():
            t.join(timeout=5)
        self._set_active()
        return self.status()

    def _new_run(self, scn: Scenario, speed: float, started: float) -> dict:
        return {"run_id": f"{scn.id}-{next(self._seq)}-{uuid.uuid4().hex[:6]}", "id": scn.id, "name": scn.name,
                "speed": speed, "started_at": started, "ended_at": None, "running": True, "stage_index": -1,
                "stages_total": len(scn.stages), "title": "", "progress": 0.0, "result": None,
                "expected_detections": list(scn.expected), "detected": [], "missing": [], "alert_ids": [],
                "incident_ids": []}

    def _scenario_thread(self, scn: Scenario, run: dict) -> None:
        try:
            self._execute(scn, run, _Clock(run["speed"], self._sc_stop), self._sc_stop)
        except Exception as exc:  # noqa: BLE001
            logger.exception("scenario %s failed", scn.id)
            run["result"] = "error"
            run["error"] = str(exc)
            run["running"] = False
            run["ended_at"] = time.time()
            self._last_run = dict(run)
            self._current = None
        finally:
            self._set_active()
            self._notify_state()

    def _execute(self, scn: Scenario, run: dict, clock, stop: threading.Event) -> None:
        import random
        rng = random.Random(self._seed if self._seed is not None else None)
        epoch = getattr(self.engine, "epoch", 0)
        total = scn.duration_s or 1.0
        elapsed_decl = 0.0
        self._narrate(scn, run, "start", -1, scn.name, scn.description, clock.now())
        stopped = False
        for idx, stage in enumerate(scn.stages):
            if stop.is_set() or getattr(self.engine, "epoch", 0) != epoch:
                stopped = True
                break
            run["stage_index"] = idx
            run["title"] = stage.title
            run["progress"] = round(elapsed_decl / total, 3)
            self._narrate(scn, run, "stage", idx, stage.title, stage.detail, clock.now())
            for item in stage.run(rng):
                if isinstance(item, Wait):
                    if not clock.wait(item.seconds, item.min_real):
                        stopped = True
                        break
                    continue
                if stop.is_set():
                    stopped = True
                    break
                self._emit(item, clock.now(), from_baseline=False)
            if stopped:
                break
            elapsed_decl += stage.duration
        if hasattr(self.engine, "flush"):
            self.engine.flush(3.0)
        self._validate(run, clock.now())
        run["running"] = False
        run["ended_at"] = clock.now()
        run["progress"] = 1.0 if not stopped else run["progress"]
        run["result"] = "stopped" if stopped else "completed"
        if stopped:
            self._narrate(scn, run, "stopped", run["stage_index"], "Scenario stopped",
                          "Stopped before all stages completed.", clock.now())
        else:
            found = ", ".join(run["detected"]) or "none"
            miss = (" Missing: " + ", ".join(run["missing"]) + ".") if run["missing"] else ""
            self._narrate(scn, run, "done", len(scn.stages) - 1, "Scenario complete",
                          f"HomeGuard raised {len(run['alert_ids'])} alert(s); expected detections found: "
                          f"{found}.{miss}", clock.now())
        self._last_run = {k: (list(v) if isinstance(v, list) else v) for k, v in run.items()}
        if self._current is run:
            self._current = None

    def _validate(self, run: dict, now: float) -> None:
        try:
            alerts = self.engine.get_alerts_in_range(run["started_at"] - 1, now + 5, 5000)
        except Exception:  # noqa: BLE001
            alerts = []
        seen: set = set()
        for a in alerts:
            seen.add(a.get("threat_type"))
            for s in a.get("signals") or []:
                seen.add(s.get("type"))
        run["alert_ids"] = sorted(a["id"] for a in alerts)
        run["incident_ids"] = sorted({a.get("incident_id") for a in alerts if a.get("incident_id")})
        run["detected"] = [t for t in run["expected_detections"] if t in seen]
        run["missing"] = [t for t in run["expected_detections"] if t not in seen]
        run["all_detections"] = sorted(t for t in seen if t)

    # ================================================================ narration / status
    def _narrate(self, scn: Scenario, run: dict, kind: str, idx: int, title: str, detail: str, ts: float) -> None:
        n = {"scenario_id": scn.id, "run_id": run["run_id"], "kind": kind, "stage_index": idx,
             "stages_total": len(scn.stages), "title": title, "detail": detail, "ts": ts,
             "expected_detections": list(scn.expected)}
        if kind == "done":
            n["result"] = {"detected": list(run["detected"]), "missing": list(run["missing"]),
                           "alert_ids": list(run["alert_ids"]), "incident_ids": list(run["incident_ids"])}
        sev = "medium" if kind == "stage" else "info"
        label = {"start": "started", "stage": f"stage {idx + 1}/{len(scn.stages)}", "done": "completed",
                 "stopped": "stopped"}[kind]
        try:
            self.engine.ingest_event({"ts": ts, "source": "simulation", "category": "scenario",
                                      "severity": sev, "action": kind,
                                      "message": f"Simulation '{scn.name}' {label}: {title} — {detail}",
                                      "tags": ["simulation", scn.id], "data": n})
        except Exception:  # noqa: BLE001
            logger.debug("narration event failed", exc_info=True)
        if self._narrate_cb:
            try:
                self._narrate_cb(n)
            except Exception:  # noqa: BLE001
                logger.debug("narrate callback failed", exc_info=True)

    def _notify_state(self) -> None:
        if self._narrate_cb:
            try:
                self._narrate_cb({"kind": "state", "status": self.status()})
            except Exception:  # noqa: BLE001
                logger.debug("narrate callback failed", exc_info=True)

    def status(self) -> dict:
        cur = self._current
        sc = None
        if cur:
            sc = {k: cur[k] for k in ("id", "name", "running", "stage_index", "stages_total", "title", "progress",
                                       "started_at")}
            sc["run_id"] = cur["run_id"]
            sc["speed"] = cur["speed"]
            sc["expected_detections"] = list(cur["expected_detections"])
        return {
            "baseline": {"enabled": bool(self._bl_thread and self._bl_thread.is_alive() and not self._bl_stop.is_set()),
                         "rate": self._bl_rate, "packets_sent": self._bl_sent, "events_sent": self._bl_events},
            "scenario": sc,
            "last_run": dict(self._last_run) if self._last_run else None,
        }

    def shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._sc_stop.set()
        self._bl_stop.set()
        for t in (self._sc_thread, self._bl_thread):
            if t and t is not threading.current_thread():
                t.join(timeout=5)
        if hasattr(self.engine, "set_simulation_active"):
            self.engine.set_simulation_active(False)
