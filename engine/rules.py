"""
Custom YAML Rule Engine — user-defined detection rules from rules.yaml.

Rule format:
  - name: "Minecraft scan"
    conditions:
      - {field: dst_port, op: "==", value: 25565}
      - {field: direction, op: "==", value: inbound}
    logic: AND            # or OR
    score: 75             # 70–84 MEDIUM, 85–94 HIGH, ≥95 CRITICAL; <70 = supporting signal only
    type: GAME_PORT_PROBE
    enabled: true
    # optional:
    title: "Minecraft port probed from the internet"
    description: "..."    # may use {src_label} {dst_label} {dst_port}
    recommendation: "..."
    mitre: {tactic: "Reconnaissance", technique: "Active Scanning", id: "T1595"}
    dedup: src            # src | dst | pair (default src)

Fields: src_ip dst_ip src_port dst_port protocol pkt_size dns_query tcp_flags app
        auth_result direction src_zone dst_zone src_mac timestamp
Operators: == != > >= < <= in not_in contains startswith endswith regex cidr
"""

from __future__ import annotations

import ipaddress
import logging
import operator
import re
from typing import Optional

import yaml

from engine.signals import Signal

logger = logging.getLogger(__name__)


def _cidr(a, b) -> bool:
    nets = b if isinstance(b, (list, tuple)) else [b]
    try:
        addr = ipaddress.ip_address(str(a))
    except ValueError:
        return False
    for n in nets:
        try:
            if addr in ipaddress.ip_network(str(n), strict=False):
                return True
        except ValueError:
            continue
    return False


_RE_CACHE: dict[str, re.Pattern] = {}


def _regex(a, b) -> bool:
    pat = _RE_CACHE.get(b)
    if pat is None:
        pat = _RE_CACHE[b] = re.compile(str(b), re.IGNORECASE)
    return bool(pat.search(str(a)))


_OPS = {
    "==": operator.eq, "!=": operator.ne, ">": operator.gt, ">=": operator.ge,
    "<": operator.lt, "<=": operator.le,
    "in": lambda a, b: a in b, "not_in": lambda a, b: a not in b,
    "contains": lambda a, b: str(b).lower() in str(a).lower(),
    "startswith": lambda a, b: str(a).lower().startswith(str(b).lower()),
    "endswith": lambda a, b: str(a).lower().endswith(str(b).lower()),
    "regex": _regex, "cidr": _cidr,
}
_STRING_FIELDS = {"protocol", "direction", "src_zone", "dst_zone", "app", "auth_result", "tcp_flags"}


class RuleEngine:
    def __init__(self, rules_path: str = "rules.yaml"):
        self._path = rules_path
        self._rules: list[dict] = []
        self.errors: list[str] = []
        self._load(rules_path)

    def reload(self, rules_path: Optional[str] = None) -> int:
        if rules_path:
            self._path = rules_path
        self._load(self._path)
        return len(self._rules)

    @property
    def rules(self) -> list[dict]:
        return list(self._rules)

    def evaluate(self, pkt: dict) -> list[Signal]:
        """Return a Signal for every matching enabled rule."""
        out: list[Signal] = []
        for rule in self._rules:
            if not rule["enabled"]:
                continue
            try:
                if self._match(rule, pkt):
                    src, dst = pkt.get("src_ip"), pkt.get("dst_ip")
                    d = rule["dedup"]
                    ent = src if d == "src" else (dst if d == "dst" else f"{src}:{dst}")
                    out.append(Signal(rule["type"], rule["score"], key=f"rule:{rule['type']}:{ent}",
                                      detail=rule["name"], meta=rule["meta"]))
            except Exception as exc:  # noqa: BLE001
                logger.debug("Rule '%s' eval error: %s", rule.get("name"), exc)
        return out

    def meta_for(self, threat_type: str) -> Optional[dict]:
        for r in self._rules:
            if r["type"] == threat_type:
                return r["meta"]
        return None

    # ------------------------------------------------------------------
    def _load(self, path: str) -> None:
        rules: list[dict] = []
        self.errors = []
        try:
            with open(path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            for i, raw in enumerate(data.get("rules", []) or []):
                try:
                    rules.append(self._compile(raw))
                except (ValueError, TypeError, KeyError) as exc:
                    self.errors.append(f"rule #{i + 1}: {exc}")
            logger.info("Custom rules loaded: %d rules from %s", len(rules), path)
        except FileNotFoundError:
            logger.info("No custom rules file at %s", path)
        except Exception as exc:  # noqa: BLE001
            self.errors.append(str(exc))
            logger.error("Error loading rules from %s: %s", path, exc)
            return  # keep previous rules on a broken file
        self._rules = rules

    @staticmethod
    def _compile(raw: dict) -> dict:
        if not isinstance(raw, dict):
            raise ValueError("rule must be a mapping")
        name = str(raw.get("name") or raw.get("type") or "Custom rule")
        rtype = str(raw.get("type") or name).upper().replace(" ", "_").replace("-", "_")
        conds = raw.get("conditions") or []
        if not conds:
            raise ValueError(f"'{name}' has no conditions")
        for c in conds:
            if str(c.get("op", "==")) not in _OPS:
                raise ValueError(f"'{name}': unknown operator {c.get('op')}")
        meta = {k: raw[k] for k in ("title", "description", "recommendation", "mitre") if raw.get(k)}
        return {
            "name": name, "type": rtype, "score": float(raw.get("score", 50)),
            "enabled": bool(raw.get("enabled", True)),
            "logic": str(raw.get("logic", "AND")).upper(),
            "conditions": [dict(c) for c in conds],
            "dedup": str(raw.get("dedup", "src")).lower(),
            "meta": meta,
        }

    def _match(self, rule: dict, pkt: dict) -> bool:
        if rule["logic"] == "OR":
            return any(self._eval_cond(c, pkt) for c in rule["conditions"])
        return all(self._eval_cond(c, pkt) for c in rule["conditions"])

    @staticmethod
    def _eval_cond(cond: dict, pkt: dict) -> bool:
        field = cond.get("field", "")
        op_fn = _OPS.get(str(cond.get("op", "==")))
        value = cond.get("value")
        pkt_val = pkt.get(field)
        if op_fn is None or pkt_val is None:
            return False
        if field in _STRING_FIELDS and isinstance(value, str) and isinstance(pkt_val, str):
            pkt_val, value = pkt_val.lower(), value.lower()
        try:
            return bool(op_fn(pkt_val, value))
        except Exception:  # noqa: BLE001
            return False
