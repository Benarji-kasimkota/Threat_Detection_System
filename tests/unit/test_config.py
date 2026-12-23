"""config.yaml is the user's control panel: every documented key should do something."""
import pathlib
import re

import pytest
import yaml

from tests.conftest import REPO

CODE = "\n".join(p.read_text(encoding="utf-8") for d in ("engine", "agent", "alerts", "dashboard", "simulation")
                 for p in (REPO / d).rglob("*.py"))


def _keys(section):
    cfg = yaml.safe_load((REPO / "config.yaml").read_text())
    return sorted((cfg.get(section) or {}).keys())


@pytest.mark.parametrize("section", ["behavioral", "inventory", "incidents", "threat_detection", "alert_dedup",
                                     "simulation", "syslog", "auth", "notifications", "email"])
def test_config_keys_are_read_somewhere(section):
    dead = [k for k in _keys(section) if not re.search(rf"['\"]{re.escape(k)}['\"]|\.{re.escape(k)}\b", CODE)]
    assert not dead, f"{section}: keys in config.yaml that no code reads: {dead}"


@pytest.mark.xfail(strict=True, reason="BUG-6: config.yaml dpi.exfil_size_threshold / dpi.exfil_port_whitelist are "
                                       "read by nothing (the engine uses exfil_bytes_threshold / exfil_allowlist), so "
                                       "editing them silently has no effect (also pcap.export_dir)")
def test_dpi_and_pcap_config_keys_are_read():
    dead = [f"{sec}.{k}" for sec in ("dpi", "pcap") for k in _keys(sec)
            if not re.search(rf"['\"]{re.escape(k)}['\"]|\.{re.escape(k)}\b", CODE)]
    assert not dead, dead


def test_no_real_secrets_in_config():
    cfg = yaml.safe_load((REPO / "config.yaml").read_text())
    assert cfg["auth"]["enabled"] is False and cfg["auth"]["password_hash"] == ""
    assert "YOUR" in cfg["virustotal"]["api_key"]
    assert cfg["email"]["password"] in ("your-app-password", "")
    assert cfg["dashboard"]["host"] == "127.0.0.1"
    for ep in cfg["webhooks"]["endpoints"]:
        assert "YOUR" in ep["url"]
