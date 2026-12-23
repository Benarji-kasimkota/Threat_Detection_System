#!/usr/bin/env python3
"""
Dev helper: run the real HomeGuard server on 127.0.0.1 with a throw-away config.

  python tools/serve_temp.py [--port 8765] [--rate 8]

Simulate mode only (synthetic traffic, nothing is sent or captured), database
and logs in a fresh temp dir, blocklist download / email / webhooks / desktop
notifications off. Used by `node tools/fe_harness.js --live URL`.
Prints "READY <url> <tmpdir>" once the server answers.
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--rate", type=float, default=8.0)
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="hg-fe-serve-")
    cfg = {
        "network": {"simulate": True, "home_networks": ["192.168.1.0/24"], "gateway": "192.168.1.1"},
        "database": {"path": os.path.join(tmp, "hg.db")},
        "blocklist": {"auto_update": False},
        "notifications": {"desktop_enabled": False, "email_enabled": False, "webhooks_enabled": False},
        "simulation": {"baseline_rate": a.rate, "autostart_baseline": True, "seed": 7},
        "logging": {"level": "WARNING"},
        "geoip": {"enabled": False},
        "virustotal": {"enabled": False},
        "dashboard": {"host": "127.0.0.1", "port": a.port},
        "auth": {"enabled": False},
    }
    import uvicorn
    from dashboard.server import create_app

    print(f"READY http://127.0.0.1:{a.port}/ {tmp}", flush=True)
    uvicorn.run(create_app(cfg), host="127.0.0.1", port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
