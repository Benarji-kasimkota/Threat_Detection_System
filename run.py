#!/usr/bin/env python3
"""
HomeGuard SOC launcher.

  python run.py                              # safe demo: virtual home network + attack simulator
  python run.py --scenario apt_kill_chain    # demo, and launch a multi-stage attack ~5 s after start
  python run.py --live --iface eth0          # monitor real traffic (needs root or CAP_NET_RAW)
  python run.py --port 9000 --db /tmp/hg.db  # other port / database
                                             # (default: logs-sim.db for the demo, logs.db for --live)
  python run.py --list-scenarios

Open the printed URL in a browser. Ctrl+C stops everything.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

BANNER = r"""
  _   _                       ____                     _
 | | | | ___  _ __ ___   ___ / ___|_   _  __ _ _ __ __| |
 | |_| |/ _ \| '_ ` _ \ / _ \ |  _| | | |/ _` | '__/ _` |   SOC v{version}
 |  _  | (_) | | | | | |  __/ |_| | |_| | (_| | | | (_| |   home-network threat detection
 |_| |_|\___/|_| |_| |_|\___|\____|\__,_|\__,_|_|  \__,_|
"""

SCENARIOS = ["port_scan", "ssh_brute_force", "c2_beacon", "dns_tunnel", "arp_spoof", "ddos_flood", "data_exfil",
             "rogue_device", "iot_botnet", "apt_kill_chain", "router_takeover"]


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="Start the HomeGuard SOC dashboard",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--config", help="config file (default: config.yaml)")
    ap.add_argument("--live", action="store_true", help="capture real traffic instead of the simulator")
    ap.add_argument("--iface", help="capture interface for --live (e.g. eth0, wlan0, en0)")
    ap.add_argument("--host", help="bind address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, help="port (default 8000)")
    ap.add_argument("--db", help="SQLite database path (default: logs.db for --live, logs-sim.db for the demo)")
    ap.add_argument("--scenario", help="simulate mode: run this attack scenario after the baseline warms up")
    ap.add_argument("--speed", type=float, default=1.0, help="scenario speed multiplier (0.25–50, default 1)")
    ap.add_argument("--delay", type=float, default=5.0, help="seconds before --scenario starts (default 5)")
    ap.add_argument("--rate", type=float, help="baseline packets/second in simulate mode (default 8)")
    ap.add_argument("--no-baseline", action="store_true", help="do not start benign baseline traffic")
    ap.add_argument("--syslog", action="store_true", help="enable the UDP syslog receiver")
    ap.add_argument("--insecure-no-auth", action="store_true",
                    help="allow a non-loopback --host with dashboard auth disabled (not recommended)")
    ap.add_argument("--log-level", default=None, help="DEBUG, INFO, WARNING …")
    ap.add_argument("--list-scenarios", action="store_true", help="print the scenario ids and exit")
    return ap.parse_args(argv)


def build_config(args) -> dict:
    from dashboard.server import load_config

    cfg = load_config(args.config)
    for sect in ("network", "dashboard", "simulation", "database", "syslog", "logging"):
        if not isinstance(cfg.get(sect), dict):
            cfg[sect] = {}
    if args.live:
        cfg["network"]["simulate"] = False
    if args.iface:
        cfg["network"]["interface"] = args.iface
    if args.host:
        cfg["dashboard"]["host"] = args.host
    if args.port:
        cfg["dashboard"]["port"] = args.port
    if args.db:
        cfg["database"]["path"] = args.db
        cfg["database"]["_explicit"] = True
    if args.insecure_no_auth:
        cfg["dashboard"]["insecure_no_auth"] = True
    if args.rate:
        cfg["simulation"]["baseline_rate"] = args.rate
    if args.no_baseline:
        cfg["simulation"]["autostart_baseline"] = False
    if args.syslog:
        cfg["syslog"]["enabled"] = True
    if args.log_level:
        cfg["logging"]["level"] = args.log_level.upper()
    if args.scenario:
        cfg["simulation"]["autorun_scenario"] = args.scenario
        cfg["simulation"]["autorun_speed"] = max(0.25, min(float(args.speed), 50.0))
        cfg["simulation"]["autorun_delay_seconds"] = max(0.0, float(args.delay))
    from dashboard.server import resolve_db_path
    resolve_db_path(cfg)  # simulate → logs-sim.db, live → logs.db (unless --db / a custom database.path)
    return cfg


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.list_scenarios:
        from simulation import SimulationController

        class _Null:  # list_scenarios needs no engine
            pass
        for s in SimulationController(_Null(), {}).list_scenarios():
            print(f"  {s['id']:<18} {s.get('severity', ''):<9} {s['name']}")
        return 0

    cfg = build_config(args)
    simulate = bool(cfg["network"].get("simulate", True))
    host = str(cfg["dashboard"].get("host", "127.0.0.1"))
    port = int(cfg["dashboard"].get("port", 8000))
    auth_on = bool((cfg.get("auth") or {}).get("enabled", False))

    if args.scenario:
        if not simulate:
            print("error: --scenario needs simulate mode (drop --live)", file=sys.stderr)
            return 2
        if args.scenario not in SCENARIOS:
            print(f"warning: '{args.scenario}' is not a known scenario id ({', '.join(SCENARIOS)})", file=sys.stderr)
    if not _is_loopback(host) and not auth_on and not cfg["dashboard"].get("insecure_no_auth"):
        print(f"Refusing to listen on {host} with dashboard auth disabled: anyone on your network could control "
              f"HomeGuard.\nEnable auth in config.yaml (python -m dashboard.auth prints a password hash), or pass "
              f"--insecure-no-auth if you really mean it.", file=sys.stderr)
        return 2
    if not simulate and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("note: live capture usually needs root or CAP_NET_RAW; HomeGuard will report it if capture fails.")

    from dashboard.server import VERSION, create_app

    shown = "localhost" if host in ("0.0.0.0", "::", "127.0.0.1") else host
    print(BANNER.format(version=VERSION))
    print(f"  Mode      : {'SIMULATION (synthetic traffic only — nothing touches your network)' if simulate else 'LIVE capture on ' + str(cfg['network'].get('interface'))}")
    print(f"  Dashboard : http://{shown}:{port}/" + ("   (login required)" if auth_on else ""))
    print(f"  API docs  : http://{shown}:{port}/api/docs")
    print(f"  Database  : {cfg['database'].get('path', 'logs.db')}")
    if args.scenario:
        print(f"  Scenario  : {args.scenario} starts in {cfg['simulation']['autorun_delay_seconds']:.0f} s "
              f"at speed {cfg['simulation']['autorun_speed']}")
    if cfg["syslog"].get("enabled"):
        print(f"  Syslog    : udp://{cfg['syslog'].get('host', '127.0.0.1')}:{cfg['syslog'].get('port', 5514)}")
    print("  Stop      : Ctrl+C\n")

    import uvicorn

    uvicorn.run(create_app(cfg), host=host, port=port, log_level=str(cfg["logging"].get("level", "info")).lower(),
                ws_ping_interval=20, ws_ping_timeout=30)
    return 0


if __name__ == "__main__":
    sys.exit(main())
