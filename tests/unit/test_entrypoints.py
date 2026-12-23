import subprocess
import sys

import yaml

from tests.conftest import REPO, build_config


def _cfg_file(tmp_path, **over):
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(build_config(tmp_path, **over)))
    return str(p)


def test_run_refuses_lan_bind_without_auth(tmp_path, capsys):
    import run
    assert run.main(["--config", _cfg_file(tmp_path), "--host", "0.0.0.0"]) == 2
    assert "Refusing" in capsys.readouterr().err


def test_run_scenario_needs_simulate(tmp_path):
    import run
    assert run.main(["--config", _cfg_file(tmp_path), "--live", "--scenario", "port_scan"]) == 2


def test_run_lists_scenarios(capsys):
    import run
    assert run.main(["--list-scenarios"]) == 0
    out = capsys.readouterr().out
    for sid in ("port_scan", "apt_kill_chain", "iot_botnet"):
        assert sid in out


def test_importing_server_starts_no_threads(tmp_path):
    code = ("import threading, sys; before = threading.active_count(); import dashboard.server as s; "
            "assert hasattr(s, 'app') and hasattr(s, 'create_app'); print(threading.active_count() - before)")
    env = {"HOMEGUARD_CONFIG": _cfg_file(tmp_path), "PATH": "/usr/bin:/bin"}
    r = subprocess.run([sys.executable, "-c", code], cwd=str(REPO), capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode == 0, r.stderr[-1500:]
    assert r.stdout.strip().splitlines()[-1] == "0"
