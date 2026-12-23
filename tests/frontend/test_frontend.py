"""Front-end static checks + the front-end team's jsdom harness (skipped when node / jsdom are missing)."""
import os
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from tests.conftest import REPO

DASH = REPO / "dashboard"
JS_FILES = sorted((DASH / "static" / "js").rglob("*.js"))


def _node():
    for cand in (os.environ.get("HG_NODE"), shutil.which("node"), "/opt/node22/bin/node"):
        if cand and Path(cand).exists():
            return cand
    return None


def _jsdom_path():
    for cand in (os.environ.get("HG_JSDOM_PATH"), "/tmp/fe-test/node_modules", str(REPO / "node_modules")):
        if cand and (Path(cand) / "jsdom").is_dir():
            return cand
    return None


NODE = _node()


def test_js_files_present():
    names = {p.name for p in JS_FILES}
    assert {"api.js", "app.js", "store.js", "util.js", "charts.js", "netmap.js"} <= names
    assert len([p for p in JS_FILES if p.parent.name == "views"]) >= 9


@pytest.mark.frontend
@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("js", JS_FILES, ids=lambda p: str(p.relative_to(DASH)))
def test_node_check(js):
    r = subprocess.run([NODE, "--check", str(js)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


class _Refs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs = []
        self.inline_handlers = []

    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k in ("src", "href", "action", "data", "poster", "srcset") and v:
                self.refs.append((tag, k, v))
            if k.startswith("on"):
                self.inline_handlers.append((tag, k))


_EXTERNAL = re.compile(r"^\s*(https?:)?//", re.I)


@pytest.mark.parametrize("page", ["index.html", "login.html"])
def test_pages_reference_no_external_resources(page):
    html = (DASH / page).read_text(encoding="utf-8")
    p = _Refs()
    p.feed(html)
    ext = [r for r in p.refs if _EXTERNAL.match(r[2])]
    assert not ext, f"{page} references external resources: {ext}"
    assert not re.search(r"@import\s+url\(\s*['\"]?(https?:)?//", html, re.I)
    assert not p.inline_handlers, f"{page} uses inline on* handlers: {p.inline_handlers}"


def test_css_and_js_load_nothing_remote():
    for f in list((DASH / "static").rglob("*.css")) + JS_FILES:
        txt = f.read_text(encoding="utf-8")
        assert not re.search(r"url\(\s*['\"]?https?://", txt, re.I), f
        assert not re.search(r"""(?:fetch|import|importScripts)\s*\(\s*['"]https?://""", txt), f
        assert not re.search(r"<script[^>]+src=['\"]https?://", txt, re.I), f


def test_no_eval_in_front_end():
    for f in JS_FILES:
        txt = f.read_text(encoding="utf-8")
        assert not re.search(r"\beval\s*\(|new\s+Function\s*\(", txt), f
        assert not re.search(r"set(?:Timeout|Interval)\s*\(\s*['\"]", txt), f"string timer in {f}"


def test_api_js_is_the_only_network_layer():
    offenders = []
    for f in JS_FILES:
        if f.name == "api.js":
            continue
        txt = f.read_text(encoding="utf-8")
        if re.search(r"\bfetch\s*\(|new\s+WebSocket\s*\(|XMLHttpRequest", txt):
            offenders.append(f.name)
    assert not offenders, f"network access outside static/js/api.js: {offenders}"


def test_ws_scheme_follows_page_scheme():
    api = (DASH / "static" / "js" / "api.js").read_text(encoding="utf-8")
    assert "wss" in api and "https:" in api


@pytest.mark.frontend
@pytest.mark.slow
@pytest.mark.skipif(NODE is None or _jsdom_path() is None, reason="node or jsdom not available")
def test_fe_harness_replay():
    env = dict(os.environ, NODE_PATH=_jsdom_path())
    r = subprocess.run([NODE, str(REPO / "tools" / "fe_harness.js")], cwd=str(REPO), env=env,
                       capture_output=True, text=True, timeout=120)
    tail = (r.stdout + r.stderr)[-3000:]
    assert r.returncode == 0, tail
    m = re.search(r"(\d+) passed, (\d+) failed", r.stdout)
    assert m and int(m.group(2)) == 0 and int(m.group(1)) >= 100, tail


def test_alert_sound_off_by_default():
    store = (DASH / "static" / "js" / "store.js").read_text(encoding="utf-8")
    m = re.search(r"DEFAULT_SETTINGS\s*=\s*\{([^}]*)\}", store)
    assert m and re.search(r"\bsound\s*:\s*false\b", m.group(1))


def test_index_has_no_inline_script():
    html = (DASH / "index.html").read_text(encoding="utf-8")
    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.S | re.I):
        assert "src=" in m.group(1) and not m.group(2).strip(), "inline script in index.html"
