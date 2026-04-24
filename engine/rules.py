"""
Custom YAML Rule Engine — evaluates user-defined detection rules from rules.yaml.
Rules use simple field/operator/value conditions with AND/OR logic.

Example rule:
  - name: "Minecraft scan"
    conditions:
      - {field: dst_port, op: "==", value: 25565}
      - {field: protocol, op: "==", value: "TCP"}
    logic: AND
    score: 45
    type: GAME_PORT_PROBE
    enabled: true
"""

import logging
import operator
from pathlib import Path
from typing import Optional

import yaml

logger = logging.getLogger(__name__)

_OPS = {
    "==":     operator.eq,
    "!=":     operator.ne,
    ">":      operator.gt,
    ">=":     operator.ge,
    "<":      operator.lt,
    "<=":     operator.le,
    "in":     lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
}


class RuleEngine:
    def __init__(self, rules_path: str = "rules.yaml"):
        self._rules: list[dict] = []
        self._load(rules_path)

    def reload(self, rules_path: str = "rules.yaml") -> None:
        self._rules = []
        self._load(rules_path)

    def evaluate(self, pkt: dict) -> Optional[tuple[float, str]]:
        """Return (score, type) for the highest-scoring matching rule, or None."""
        best: Optional[tuple[float, str]] = None
        for rule in self._rules:
            if not rule.get("enabled", True):
                continue
            try:
                if self._match(rule, pkt):
                    score = float(rule.get("score", 50))
                    rtype = str(rule.get("type", rule.get("name", "CUSTOM"))).upper().replace(" ", "_")
                    if best is None or score > best[0]:
                        best = (score, rtype)
            except Exception as exc:
                logger.debug("Rule '%s' eval error: %s", rule.get("name"), exc)
        return best

    # ------------------------------------------------------------------

    def _load(self, path: str) -> None:
        try:
            with open(path) as fh:
                data = yaml.safe_load(fh) or {}
            self._rules = data.get("rules", [])
            logger.info("Custom rules loaded: %d rules from %s", len(self._rules), path)
        except FileNotFoundError:
            logger.info("No custom rules file at %s", path)
        except Exception as exc:
            logger.error("Error loading rules from %s: %s", path, exc)

    def _match(self, rule: dict, pkt: dict) -> bool:
        conditions = rule.get("conditions", [])
        logic = rule.get("logic", "AND").upper()
        results = [self._eval_cond(c, pkt) for c in conditions]
        return any(results) if logic == "OR" else all(results)

    def _eval_cond(self, cond: dict, pkt: dict) -> bool:
        field = cond.get("field", "")
        op_fn = _OPS.get(str(cond.get("op", "==")))
        value = cond.get("value")
        pkt_val = pkt.get(field)
        if op_fn is None or pkt_val is None:
            return False
        try:
            return bool(op_fn(pkt_val, value))
        except Exception:
            return False
