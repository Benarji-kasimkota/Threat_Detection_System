"""
Incident correlation (contract §5).

Each alert carries correlation keys (computed by the engine):
  * attacker keys    — the external/attacking IP, or the internal host that is
                       itself behaving maliciously (beaconing, exfil, scanning)
  * compromised keys — a host an attacker just got into (BRUTE_FORCE_SUCCESS ...)
An alert joins the most recently updated open/investigating incident whose
key set intersects its keys and that was updated within `window_seconds`;
otherwise it opens a new incident. Tactics are kept in MITRE kill-chain order.

The window is measured on *alert (packet) time* (`ts`), so a replayed capture keeps
its own timeline; `created_at` / `updated_at` are wall clock (retention, sorting).
Active incidents are indexed by correlation key (dict key -> incident ids), so an
alert costs O(keys) instead of a scan of every incident. Closed incidents are
evicted from memory beyond the newest `max_closed` (default 500) or after 24 h;
they stay in the DB and `get()` still finds them there.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Optional

from engine.mitre import order_tactics

VALID_STATUSES = ("open", "investigating", "contained", "resolved")
_ACTIVE = ("open", "investigating")
_SEV_RANK = {"MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_INT64_MAX = 2 ** 63 - 1
EXPORT = ("id", "title", "status", "severity", "created_at", "updated_at", "primary_ip", "ips", "alert_ids",
          "alert_count", "threat_types", "tactics", "timeline", "notes", "summary", "merged_into")


class IncidentManager:
    def __init__(self, storage, window_seconds: float = 900, label=None, max_closed: int = 500,
                 closed_ttl: float = 86400):
        self._db = storage
        self.window = float(window_seconds)
        self._label = label or (lambda ip: ip)
        self._lock = threading.RLock()
        self._incidents: dict[int, dict] = {}
        self._by_key: dict[str, set] = {}      # correlation key -> ids of *active* incidents
        self.max_closed = int(max_closed)
        self.closed_ttl = float(closed_ttl)
        self._load()

    # ------------------------------------------------------------------ index
    def _index(self, inc: dict) -> None:
        if inc["status"] in _ACTIVE and inc.get("id") is not None:
            for k in inc["_keys"]:
                self._by_key.setdefault(k, set()).add(inc["id"])

    def _unindex(self, inc: dict) -> None:
        for k in inc.get("_keys", ()):
            ids = self._by_key.get(k)
            if ids is not None:
                ids.discard(inc["id"])
                if not ids:
                    del self._by_key[k]

    def _sync_index(self, inc: dict) -> None:
        if inc["status"] in _ACTIVE:
            self._index(inc)
        else:
            self._unindex(inc)

    def evict(self, now: Optional[float] = None) -> int:
        """Drop closed incidents from memory beyond the newest max_closed / older than closed_ttl."""
        now = now or time.time()
        with self._lock:
            closed = [i for i in self._incidents.values() if i["status"] not in _ACTIVE]
            if not closed:
                return 0
            closed.sort(key=lambda i: i["updated_at"], reverse=True)
            drop = [i for n, i in enumerate(closed) if n >= self.max_closed or now - i["updated_at"] > self.closed_ttl]
            for i in drop:
                self._unindex(i)
                self._incidents.pop(i["id"], None)
            return len(drop)

    def _load(self) -> None:
        cutoff = time.time() - 7 * 86400
        for r in self._db.query("SELECT id, data FROM incidents WHERE status IN ('open','investigating') "
                                "OR updated_at >= ? ORDER BY id DESC LIMIT 500", (cutoff,)):
            try:
                inc = json.loads(r["data"])
                inc["id"] = r["id"]
                inc.setdefault("_keys", [])
                self._incidents[r["id"]] = inc
                self._index(inc)
            except (TypeError, ValueError):
                continue

    def reset(self) -> None:
        with self._lock:
            self._incidents.clear()
            self._by_key.clear()

    # ------------------------------------------------------------------
    def on_alert(self, alert: dict, attacker: set, compromised: set, now: Optional[float] = None,
                 primary: Optional[str] = None, link: Optional[set] = None, ts: Optional[float] = None):
        """Attach an alert to an incident. Returns (incident, merged) where `merged` lists
        incidents that this alert proved to be the same attack and were folded into it
        (they are marked resolved with a pointer to the surviving incident).
        `link` keys only match existing incidents; they are not stored on the incident.
        `now` is the wall clock (created_at / updated_at); `ts` is the alert's packet / event
        time, used for the correlation window (defaults to `now`)."""
        now = now or time.time()
        ts = now if ts is None else float(ts)
        keys = set(attacker) | set(compromised)
        match_keys = keys | set(link or ())
        merged_out: list[dict] = []
        with self._lock:
            cand_ids: set = set()
            for k in match_keys:
                ids = self._by_key.get(k)
                if ids:
                    cand_ids |= ids
            matches = []
            for cid in cand_ids:
                cand = self._incidents.get(cid)
                if cand is None or cand["status"] not in _ACTIVE:
                    continue
                last = cand.get("_last_ts", cand["updated_at"])
                if abs(ts - last) <= self.window:
                    matches.append(cand)
            inc = None
            if matches:
                matches.sort(key=lambda c: c["created_at"])
                inc = matches[0]                      # oldest incident survives
                for other in matches[1:]:
                    self._merge(inc, other, now)
                    self._unindex(other)
                    merged_out.append(self.export(other))
            created = inc is None
            if created:
                primary = primary or (sorted(attacker)[0] if attacker else (alert.get("src_ip") or alert.get("dst_ip")))
                inc = {
                    "id": None, "title": "", "status": "open", "severity": alert["severity"],
                    "created_at": now, "updated_at": now, "primary_ip": primary,
                    "ips": [], "alert_ids": [], "alert_count": 0, "threat_types": [], "tactics": [],
                    "timeline": [], "notes": [], "summary": "", "_keys": [], "_first_title": alert["title"],
                    "_last_ts": ts,
                }
            inc["updated_at"] = now
            inc["_last_ts"] = max(ts, inc.get("_last_ts", ts))
            for k in keys:
                if k not in inc["_keys"]:
                    inc["_keys"].append(k)
            for ip in (alert.get("src_ip"), alert.get("dst_ip")):
                if ip and ip not in inc["ips"]:
                    inc["ips"].append(ip)
            inc["alert_ids"].append(alert["id"])
            inc["alert_count"] = len(inc["alert_ids"])
            if alert["threat_type"] not in inc["threat_types"]:
                inc["threat_types"].append(alert["threat_type"])
            tactic = (alert.get("mitre") or {}).get("tactic")
            inc["tactics"] = order_tactics(inc["tactics"] + ([tactic] if tactic else []))
            if _SEV_RANK.get(alert["severity"], 0) > _SEV_RANK.get(inc["severity"], 0):
                inc["severity"] = alert["severity"]
            stage_tactics = set(inc["tactics"])
            if len(stage_tactics) >= 3 and stage_tactics & {"Initial Access", "Command and Control", "Exfiltration"}:
                inc["severity"] = "CRITICAL"
            inc["timeline"].append({
                "ts": alert.get("timestamp") or now, "kind": "alert",
                "text": f"{alert['title']}: {alert.get('src_ip') or '?'} → {alert.get('dst_ip') or '?'}",
                "alert_id": alert["id"], "severity": alert["severity"], "tactic": tactic,
                "threat_type": alert["threat_type"],
            })
            if len(inc["timeline"]) > 300:
                inc["timeline"] = inc["timeline"][-300:]
            self._retitle(inc)
            self._save(inc, created)
            self._index(inc)
            return self.export(inc), merged_out

    def _merge(self, into: dict, other: dict, now: float) -> None:
        for field in ("_keys", "ips", "alert_ids", "threat_types"):
            for v in other[field]:
                if v not in into[field]:
                    into[field].append(v)
        into["alert_count"] = len(into["alert_ids"])
        into["tactics"] = order_tactics(into["tactics"] + other["tactics"])
        if _SEV_RANK.get(other["severity"], 0) > _SEV_RANK.get(into["severity"], 0):
            into["severity"] = other["severity"]
        into["timeline"] = sorted(into["timeline"] + other["timeline"], key=lambda t: t.get("ts") or 0)[-300:]
        into["timeline"].append({"ts": now, "kind": "merge",
                                 "text": f"Merged incident #{other['id']} (same attacker activity)"})
        other["status"] = "resolved"
        other["timeline"].append({"ts": now, "kind": "merge",
                                  "text": f"Merged into incident #{into['id']}"})
        other["notes"].append({"ts": now, "text": f"Merged into incident #{into['id']}"})
        other["merged_into"] = into["id"]
        other["updated_at"] = now
        self._save(other, False)

    def _retitle(self, inc: dict) -> None:
        primary = self._label(inc["primary_ip"]) if inc["primary_ip"] else "unknown host"
        n_tac = len(inc["tactics"])
        if n_tac >= 3:
            inc["title"] = f"Multi-stage attack ({n_tac} ATT&CK tactics) — {primary}"
        elif len(inc["threat_types"]) > 1:
            inc["title"] = f"{inc['_first_title']} and {len(inc['threat_types']) - 1} related detection" \
                           f"{'s' if len(inc['threat_types']) > 2 else ''} — {primary}"
        else:
            inc["title"] = f"{inc['_first_title']} — {primary}"
        latest = next((t["text"] for t in reversed(inc["timeline"]) if t["kind"] == "alert"), "")
        hosts = ", ".join(self._label(ip) for ip in inc["ips"][:4]) + (" …" if len(inc["ips"]) > 4 else "")
        chain = " → ".join(inc["tactics"]) if inc["tactics"] else "n/a"
        inc["summary"] = (f"{inc['alert_count']} alert{'s' if inc['alert_count'] != 1 else ''} "
                          f"({', '.join(inc['threat_types'])}) involving {hosts}. Kill chain: {chain}. "
                          f"Latest: {latest}.")

    def _save(self, inc: dict, created: bool) -> None:
        data = json.dumps({k: v for k, v in inc.items() if k != "id"}, default=str)
        if created:
            inc["id"] = self._db.insert("incidents", {
                "created_at": inc["created_at"], "updated_at": inc["updated_at"], "status": inc["status"],
                "severity": inc["severity"], "primary_ip": inc["primary_ip"], "title": inc["title"], "data": data})
            self._incidents[inc["id"]] = inc
        else:
            self._db.execute("UPDATE incidents SET updated_at=?, status=?, severity=?, title=?, data=? WHERE id=?",
                             (inc["updated_at"], inc["status"], inc["severity"], inc["title"], data, inc["id"]))

    # ------------------------------------------------------------------
    def export(self, inc: dict) -> dict:
        out = {k: inc.get(k) for k in EXPORT}
        out["ips"] = list(inc["ips"])
        out["alert_ids"] = list(inc["alert_ids"])
        out["threat_types"] = list(inc["threat_types"])
        out["tactics"] = list(inc["tactics"])
        out["timeline"] = [dict(t) for t in inc["timeline"]]
        out["notes"] = [dict(n) for n in inc["notes"]]
        return out

    def get(self, incident_id: int) -> Optional[dict]:
        try:
            incident_id = int(incident_id)
        except (TypeError, ValueError):
            return None
        if not 0 <= incident_id <= _INT64_MAX:
            return None
        with self._lock:
            inc = self._incidents.get(incident_id)
            if inc:
                return self.export(inc)
        rows = self._db.query("SELECT id, data FROM incidents WHERE id=?", (incident_id,))
        if not rows:
            return None
        try:
            inc = json.loads(rows[0]["data"])
            inc["id"] = rows[0]["id"]
            return self.export(inc)
        except (TypeError, ValueError):
            return None

    def list(self, status=None, limit: int = 100) -> list[dict]:
        statuses = None
        if status:
            statuses = {s.strip().lower() for s in (status if isinstance(status, (list, tuple)) else str(status).split(","))}
        with self._lock:
            items = [i for i in self._incidents.values() if not statuses or i["status"] in statuses]
            items.sort(key=lambda i: i["updated_at"], reverse=True)
            return [self.export(i) for i in items[: max(1, int(limit or 100))]]

    def update(self, incident_id: int, status: Optional[str] = None, note: Optional[str] = None,
               now: Optional[float] = None) -> Optional[dict]:
        now = now or time.time()
        try:
            incident_id = int(incident_id)
        except (TypeError, ValueError):
            return None
        with self._lock:
            inc = self._incidents.get(incident_id)
            if inc is None:
                return None
            if status:
                status = status.lower()
                if status not in VALID_STATUSES:
                    raise ValueError(f"invalid status '{status}' (valid: {', '.join(VALID_STATUSES)})")
                if status != inc["status"]:
                    inc["timeline"].append({"ts": now, "kind": "status",
                                            "text": f"Status changed {inc['status']} → {status}"})
                    inc["status"] = status
                    self._sync_index(inc)
            if note:
                note = str(note)[:2000]
                inc["notes"].append({"ts": now, "text": note})
                inc["timeline"].append({"ts": now, "kind": "note", "text": note})
            inc["updated_at"] = now
            self._save(inc, False)
            return self.export(inc)

    def add_timeline(self, ip: str, text: str, kind: str = "response", now: Optional[float] = None) -> list[dict]:
        """Append a response entry to every active incident involving ip; returns changed incidents."""
        now = now or time.time()
        changed = []
        with self._lock:
            for inc in list(self._incidents.values()):
                if inc["status"] in _ACTIVE and (ip in inc["ips"] or ip in inc["_keys"]):
                    inc["timeline"].append({"ts": now, "kind": kind, "text": text})
                    inc["updated_at"] = now
                    self._save(inc, False)
                    changed.append(self.export(inc))
        return changed

    def open_counts(self) -> dict:
        with self._lock:
            out = {"total": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
            for inc in self._incidents.values():
                if inc["status"] in _ACTIVE:
                    out["total"] += 1
                    out[inc["severity"]] = out.get(inc["severity"], 0) + 1
            return out

    def active(self) -> list[dict]:
        with self._lock:
            return [self.export(i) for i in self._incidents.values() if i["status"] in _ACTIVE]
