import textwrap

import pytest

from engine.rules import RuleEngine


def _engine(tmp_path, body):
    p = tmp_path / "rules.yaml"
    p.write_text(textwrap.dedent(body))
    return RuleEngine(str(p)), p


BASE_PKT = {"src_ip": "203.0.113.5", "dst_ip": "192.168.1.20", "src_port": 51000, "dst_port": 3389,
            "protocol": "TCP", "pkt_size": 60, "dns_query": "Login.Example.COM", "tcp_flags": "S",
            "direction": "inbound", "app": "rdp", "src_zone": "wan", "dst_zone": "lan"}


@pytest.mark.parametrize("op,field,value,expect", [
    ("==", "dst_port", 3389, True), ("==", "dst_port", 22, False),
    ("!=", "dst_port", 22, True), (">", "pkt_size", 59, True), (">", "pkt_size", 60, False),
    (">=", "pkt_size", 60, True), ("<", "pkt_size", 61, True), ("<=", "pkt_size", 59, False),
    ("in", "dst_port", [22, 3389], True), ("not_in", "dst_port", [22, 23], True),
    ("contains", "dns_query", "example", True), ("startswith", "dns_query", "login.", True),
    ("endswith", "dns_query", ".com", True), ("regex", "dns_query", r"^log[i]n\.", True),
    ("cidr", "src_ip", "203.0.113.0/24", True), ("cidr", "src_ip", ["10.0.0.0/8"], False),
    ("==", "protocol", "tcp", True),          # string fields are case-insensitive
    ("==", "direction", "INBOUND", True),
    ("==", "missing_field", 1, False),        # absent field never matches
])
def test_operators(tmp_path, op, field, value, expect):
    import json
    re_, _ = _engine(tmp_path, f"""
        rules:
          - name: t
            type: T_RULE
            score: 75
            conditions:
              - {{field: {field}, op: "{op}", value: {json.dumps(value)}}}
    """)
    assert not re_.errors
    sigs = re_.evaluate(dict(BASE_PKT))
    assert bool(sigs) is expect
    if expect:
        assert sigs[0].type == "T_RULE" and sigs[0].score == 75


def test_and_or_logic_and_disabled(tmp_path):
    re_, _ = _engine(tmp_path, """
        rules:
          - name: and-rule
            type: AND_RULE
            conditions:
              - {field: dst_port, op: "==", value: 3389}
              - {field: protocol, op: "==", value: UDP}
          - name: or-rule
            type: OR_RULE
            logic: OR
            conditions:
              - {field: dst_port, op: "==", value: 1}
              - {field: protocol, op: "==", value: TCP}
          - name: off
            type: OFF_RULE
            enabled: false
            conditions:
              - {field: dst_port, op: "==", value: 3389}
    """)
    types = {s.type for s in re_.evaluate(dict(BASE_PKT))}
    assert types == {"OR_RULE"}


def test_bad_operator_reported_and_broken_file_keeps_rules(tmp_path):
    re_, p = _engine(tmp_path, """
        rules:
          - name: good
            type: GOOD
            conditions: [{field: dst_port, op: "==", value: 3389}]
          - name: bad
            conditions: [{field: dst_port, op: "~~", value: 1}]
    """)
    assert len(re_.rules) == 1 and re_.errors
    p.write_text("rules: [this is: : not yaml")
    re_.reload()
    assert len(re_.rules) == 1, "a broken file must keep the previous rules"
    assert re_.errors


def test_repo_rules_file_loads_cleanly():
    re_ = RuleEngine("rules.yaml")
    assert not re_.errors
    assert len(re_.rules) >= 8
    types = {r["type"] for r in re_.rules}
    assert {"TELNET_ACCESS", "RDP_EXPOSURE", "SMB_EXPOSURE"} <= types


def test_engine_reload_rules_returns_count(engine):
    r = engine.reload_rules()
    assert set(r) >= {"count", "errors"} and r["count"] > 0
    assert isinstance(engine.get_rules(), list) and engine.get_rules()
