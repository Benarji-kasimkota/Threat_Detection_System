#!/usr/bin/env python3
"""
Build a single-file, offline HomeGuard SOC demo.

  python tools/build_demo.py --out /tmp/homeguard-demo.html [--replay dashboard/static/replay/demo.json]

Inlines dashboard/static/css/app.css, every script between the
<!-- HG:SCRIPTS --> markers of dashboard/index.html, and the recorded replay
(window.HG_REPLAY). The result opens straight from disk (file://) in any modern
browser, with no server and no network: the console plays the recorded
simulation in a loop, and "Run attack" restarts it.

Text inlined into <script>/<style> has "</" written as "<\\/" so recorded
attacker-controlled strings (DNS names, hostnames) can never close the tag.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASH = ROOT / "dashboard"


def _safe_script(text: str) -> str:
    return text.replace("</", "<\\/").replace("<!--", "<\\!--")


def build(replay_path: Path) -> str:
    html = (DASH / "index.html").read_text(encoding="utf-8")
    css = (DASH / "static" / "css" / "app.css").read_text(encoding="utf-8").replace("</", "<\\/")
    html, n = re.subn(r'<link rel="stylesheet" href="static/css/app\.css"\s*/?>', lambda _m: "<style>\n" + css + "\n</style>", html)
    if n != 1:
        sys.exit("stylesheet link not found in index.html")

    m = re.search(r"<!-- HG:SCRIPTS.*?-->(.*?)<!-- /HG:SCRIPTS -->", html, re.S)
    if not m:
        sys.exit("HG:SCRIPTS markers not found in index.html")
    srcs = re.findall(r'<script src="(static/[\w\-./]+\.js)"></script>', m.group(1))
    if not srcs:
        sys.exit("no scripts between the markers")

    replay = json.loads(replay_path.read_text(encoding="utf-8"))
    replay["loop"] = True
    replay.setdefault("meta", {})["standalone"] = True
    parts = ["<script>window.HG_REPLAY = " + _safe_script(json.dumps(replay, separators=(",", ":"))) + ";</script>"]
    for src in srcs:
        f = (DASH / src).resolve()
        if DASH not in f.parents:
            sys.exit(f"script outside dashboard/: {src}")
        parts.append(f"<script>/* {src} */\n" + _safe_script(f.read_text(encoding="utf-8")) + "\n</script>")
    return html[: m.start()] + "\n".join(parts) + html[m.end():]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="output .html path")
    ap.add_argument("--replay", default=str(DASH / "static" / "replay" / "demo.json"))
    a = ap.parse_args()
    out = Path(a.out)
    out.write_text(build(Path(a.replay)), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size // 1024} KB) — open it in a browser, no server needed")


if __name__ == "__main__":
    main()
