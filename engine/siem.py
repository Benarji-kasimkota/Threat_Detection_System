"""
SIEM event store + search query parser.

Query syntax (contract §6), combined with AND:
  free text                 message or tags contain (case-insensitive)
  "quoted phrase"           message contains the phrase
  field:value               src_ip, dst_ip, ip (either side), source, category,
                            action, severity, protocol, port (either side), tag
  value with *              wildcard (e.g. src_ip:192.168.1.*)
  severity>=high            also > < <= ; ranks info<low<medium<high<critical
  port>=1024                numeric comparison for port fields
  -term / -field:value      negation
Unknown "field:" prefixes are treated as free text.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Optional

from engine.storage import SEVERITY_RANK

VALID_SOURCES = {"sensor", "router", "system", "detection", "response", "simulation", "syslog"}
VALID_SEVERITIES = list(SEVERITY_RANK.keys())

_TOKEN_RE = re.compile(r'(-?)(?:([A-Za-z_]+)(:|>=|<=|>|<|=))?("(?:[^"\\]|\\.)*"|\S+)')
_FIELD_COLS = {
    "src_ip": ["src_ip"], "src": ["src_ip"],
    "dst_ip": ["dst_ip"], "dst": ["dst_ip"],
    "ip": ["src_ip", "dst_ip"],
    "source": ["source"], "category": ["category"], "cat": ["category"],
    "action": ["action"], "protocol": ["protocol"], "proto": ["protocol"],
    "port": ["src_port", "dst_port"], "src_port": ["src_port"], "dst_port": ["dst_port"],
    "severity": ["sev_rank"], "sev": ["sev_rank"],
    "tag": ["tags"], "tags": ["tags"],
    "message": ["message"], "msg": ["message"],
}
_CASE_INSENSITIVE = {"source", "category", "action", "protocol"}
_NUMERIC = {"src_port", "dst_port", "sev_rank"}


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1].replace('\\"', '"')
    return v


def _like_escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def parse_query(q: str) -> tuple[list[str], list[Any]]:
    """Translate a q string into SQL WHERE clauses + params."""
    clauses: list[str] = []
    params: list[Any] = []
    if not q:
        return clauses, params
    for m in _TOKEN_RE.finditer(q.strip()):
        neg, field, op, raw = m.group(1), m.group(2), m.group(3), m.group(4)
        value = _unquote(raw)
        if field and field.lower() not in _FIELD_COLS:
            # not a known field → literal text including the prefix
            value = f"{field}{op}{value}"
            field = None
        if not field:
            if value in ("", "-"):
                continue
            lv = f"%{_like_escape(value)}%"
            clause = "(message LIKE ? ESCAPE '\\' OR tags LIKE ? ESCAPE '\\')"
            p = [lv, lv]
        else:
            f = field.lower()
            cols = _FIELD_COLS[f]
            clause_parts: list[str] = []
            p = []
            for col in cols:
                c, cp = _field_clause(col, op, value)
                if c:
                    clause_parts.append(c)
                    p.extend(cp)
            if not clause_parts:
                continue
            clause = "(" + " OR ".join(clause_parts) + ")"
        if neg:
            # NULL-safe: "-ip:X" keeps rows whose ip columns are NULL (they don't involve X)
            clause = f"NOT COALESCE({clause}, 0)"
        clauses.append(clause)
        params.extend(p)
    return clauses, params


def _field_clause(col: str, op: str, value: str) -> tuple[Optional[str], list[Any]]:
    if col == "sev_rank":
        rank = SEVERITY_RANK.get(value.lower())
        if rank is None:
            return "1=0", []
        sql_op = {":": "=", "=": "="}.get(op, op)
        return f"sev_rank {sql_op} ?", [rank]
    if col in _NUMERIC:
        try:
            num = int(value)
        except ValueError:
            return "1=0", []
        sql_op = {":": "=", "=": "="}.get(op, op)
        return f"{col} {sql_op} ?", [num]
    if op not in (":", "="):
        return None, []
    if col == "tags":
        return "tags LIKE ? ESCAPE '\\'", [f'%"{_like_escape(value)}"%']
    if col == "message":
        return "message LIKE ? ESCAPE '\\'", [f"%{_like_escape(value)}%"]
    if "*" in value:
        pattern = _like_escape(value).replace("*", "%")
        return f"{col} LIKE ? ESCAPE '\\'", [pattern]
    if col in _CASE_INSENSITIVE:
        return f"LOWER({col}) = ?", [value.lower()]
    return f"{col} = ?", [value]


def _as_list(v) -> Optional[list[str]]:
    if v is None or v == "":
        return None
    if isinstance(v, (list, tuple, set)):
        return [str(x) for x in v if x not in (None, "")]
    return [s.strip() for s in str(v).split(",") if s.strip()]


class SIEM:
    def __init__(self, storage):
        self._db = storage

    def normalize(self, event: dict) -> dict:
        ev = dict(event or {})
        ev["ts"] = float(ev.get("ts") or time.time())
        ev["source"] = str(ev.get("source") or "system").lower()
        ev["category"] = str(ev.get("category") or "system").lower()
        sev = str(ev.get("severity") or "info").lower()
        if sev not in SEVERITY_RANK:
            sev = {"warning": "medium", "warn": "medium", "error": "high", "crit": "critical"}.get(sev, "info")
        ev["severity"] = sev
        ev["action"] = str(ev.get("action") or "log")
        ev["message"] = " ".join(str(ev.get("message") or f"{ev['source']} {ev['category']} {ev['action']}").split())[:2000]
        for k in ("src_ip", "dst_ip", "protocol"):
            ev[k] = (str(ev[k]) if ev.get(k) not in (None, "") else None)
        for k in ("src_port", "dst_port"):
            try:
                ev[k] = int(ev[k]) if ev.get(k) not in (None, "") else None
            except (TypeError, ValueError):
                ev[k] = None
        tags = ev.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        ev["tags"] = [str(t) for t in tags]
        data = ev.get("data") or {}
        ev["data"] = data if isinstance(data, dict) else {"value": data}
        return ev

    def store(self, event: dict) -> dict:
        ev = self.normalize(event)
        ev.pop("id", None)
        try:
            data_json = json.dumps(ev["data"], default=str)
        except (TypeError, ValueError):
            data_json = "{}"
        ev["id"] = self._db.insert("events", {
            "ts": ev["ts"], "source": ev["source"], "category": ev["category"],
            "severity": ev["severity"], "sev_rank": SEVERITY_RANK[ev["severity"]],
            "action": ev["action"], "src_ip": ev["src_ip"], "dst_ip": ev["dst_ip"],
            "src_port": ev["src_port"], "dst_port": ev["dst_port"], "protocol": ev["protocol"],
            "message": ev["message"], "tags": json.dumps(ev["tags"]), "data": data_json,
            "created_at": time.time(),
        })
        return {k: ev[k] for k in ("id", "ts", "source", "category", "severity", "action", "src_ip",
                                    "dst_ip", "src_port", "dst_port", "protocol", "message", "tags", "data")}

    @staticmethod
    def row_to_event(r: dict) -> dict:
        r = dict(r)
        r.pop("sev_rank", None)
        r.pop("created_at", None)
        for k, default in (("tags", []), ("data", {})):
            try:
                r[k] = json.loads(r.get(k) or ("[]" if k == "tags" else "{}"))
            except (TypeError, ValueError):
                r[k] = default
        return r

    def search(self, q: str = "", source=None, category=None, severity=None,
               from_ts: Optional[float] = None, to_ts: Optional[float] = None,
               limit: int = 200, offset: int = 0, ip: Optional[str] = None) -> dict:
        clauses, params = parse_query(q or "")
        for col, val in (("source", source), ("category", category)):
            vals = _as_list(val)
            if vals:
                clauses.append(f"LOWER({col}) IN ({','.join('?' * len(vals))})")
                params.extend(v.lower() for v in vals)
        sevs = _as_list(severity)
        if sevs:
            ranks = []
            for s in sevs:
                s = s.lower()
                if s.endswith("+") and s[:-1] in SEVERITY_RANK:
                    clauses.append("sev_rank >= ?")
                    params.append(SEVERITY_RANK[s[:-1]])
                elif s in SEVERITY_RANK:
                    ranks.append(SEVERITY_RANK[s])
            if ranks:
                clauses.append(f"sev_rank IN ({','.join('?' * len(ranks))})")
                params.extend(ranks)
        if ip:
            clauses.append("(src_ip = ? OR dst_ip = ?)")
            params.extend([ip, ip])
        if from_ts is not None:
            clauses.append("ts >= ?")
            params.append(float(from_ts))
        if to_ts is not None:
            clauses.append("ts <= ?")
            params.append(float(to_ts))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        limit = max(1, min(int(limit or 200), 10_000))
        offset = max(0, int(offset or 0))
        total = int(self._db.scalar(f"SELECT COUNT(*) FROM events{where}", params))
        rows = self._db.query(f"SELECT * FROM events{where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                              params + [limit, offset])
        return {"events": [self.row_to_event(r) for r in rows], "total": total}
