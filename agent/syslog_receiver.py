"""
Syslog receiver — turns router syslog lines into HomeGuard SIEM events.

Optional (``syslog.enabled: false`` by default). Listens on UDP
``syslog.host``:``syslog.port`` (127.0.0.1:5514). Point your router's remote
log at the HomeGuard machine (and set ``syslog.host`` to the LAN address you
want to listen on) to see DHCP leases, firewall drops, admin logins, Wi-Fi
associations and UPnP mappings in the SIEM view.

``parse_syslog_line(line, src_ip, gateway=None)`` is pure and unit-testable.
It understands RFC 3164 and RFC 5424 framing and these programs:

* dnsmasq / dnsmasq-dhcp ``DHCPACK`` / ``DHCPRELEASE`` → category ``dhcp``
* kernel iptables / nftables log lines (``IN= OUT= SRC= DST= PROTO= SPT= DPT=``) → ``firewall``
* dropbear / sshd password failures and successes, web-admin (LuCI/httpd)
  login failures → ``auth`` (``login_failed`` / ``login_success``)
* hostapd ``associated`` / ``disassociated`` / ``AP-STA-*`` → ``wifi``
* miniupnpd ``AddPortMapping`` / ``DeletePortMapping`` → ``nat`` (UPnP)

Anything else becomes a generic router event (category ``system``).
UDP syslog is unauthenticated and spoofable: keep it on a trusted LAN, and use
``syslog.allowed_senders`` to accept only your router. The receiver refuses to
start on a non-loopback address while ``allowed_senders`` is empty.

Every line is cut to ``MAX_LINE`` and its message to ``MAX_MESSAGE`` before any
pattern runs, and no pattern chains lazy wildcards, so parsing cost is linear
and bounded (worst case well under a millisecond per line).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from collections import deque
from typing import Callable, Optional

logger = logging.getLogger(__name__)

MAX_DATAGRAM = 8192
MAX_MESSAGE = 600   # the message part is cut to this before any detection regex runs (R-1)
MAX_LINE = 1024     # a whole line (framing + message) is cut to this before framing is parsed

_SEV = {0: "critical", 1: "critical", 2: "critical", 3: "high", 4: "medium", 5: "low", 6: "info", 7: "info"}
_PRI = re.compile(r"^<(\d{1,3})>")
_RFC5424 = re.compile(r"^1 (\S+) (\S+) (\S+) (\S+) (\S+) (?:-|\[.*?\])\s?(.*)$", re.S)
_RFC3164 = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+)?(?:(\S+)\s+)?([\w./-]+)(?:\[(\d+)\])?:\s?(.*)$", re.S)
_TAG_ONLY = re.compile(r"^([\w./-]+)(?:\[(\d+)\])?:\s?(.*)$", re.S)
_IP = r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})"
_MAC = r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"

_DHCP = re.compile(r"\b(DHCPACK|DHCPRELEASE|DHCPDECLINE)(?:\([^)]*\))?\s+" + _IP + r"(?:\s+" + _MAC + r")?(?:\s+(\S+))?")
_KV = re.compile(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT|LEN|MAC)=(\S*)")
_FW_DENY = re.compile(r"(?i)\b(drop|dropped|reject|rejected|deny|denied|block|blocked)\b")
_FW_ALLOW = re.compile(r"(?i)\b(accept|accepted|allow|allowed)\b")
# Auth lines: a fixed prefix regex (no lazy wildcards) finds the line type; the attacker address is the
# *last* "from IP [port N | :N]" in the message, so a username such as "a from 192.168.1.20 port 22" cannot
# redirect attribution (R-15). The user name is the text between the prefix and that last "from".
_SSH_FAIL = re.compile(r"(?i)\bFailed (?:password|publickey|keyboard-interactive\S*) for (?:invalid user )?")
_SSH_OK = re.compile(r"(?i)\bAccepted (?:password|publickey|keyboard-interactive\S*) for ")
_SSH_INVALID = re.compile(r"(?i)\bInvalid user ")
_DB_FAIL = re.compile(r"(?i)\b(?:Bad password attempt for|Bad PAM password attempt for|"
                      r"Login attempt for nonexistent user)\b ?")
_DB_OK = re.compile(r"(?i)\b(?:Password|Pubkey) auth succeeded for ")
_FROM = re.compile(r"(?i)\bfrom \[?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})\]?"
                   r"(?: port (\d{1,5})|:(\d{1,5}))?")
# Web admin: plain keyword checks plus one address search (R-1: no chained ``.*?``).
_WORDS = re.compile(r"[a-z]+")
_IPV4_ANY = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6_ANY = re.compile(r"(?i)(?<![0-9a-f:])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![0-9a-f:])")
_WEB_LOGIN_WORDS = ("login", "logon", "signin", "password", "passwd")
_WEB_FAIL_WORDS = ("failed", "failure", "fail", "invalid", "incorrect", "wrong", "bad", "denied")
_WEB_OK_WORDS = ("success", "successful", "successfully", "succeeded", "accepted", "ok")
_USER = re.compile(r"(?i)\buser(?:name)?[\s=:]+'?([\w.@-]{1,64})'?")
_HOSTAPD = re.compile(r"(?i)(?:STA\s+" + _MAC + r"[^\n]{0,80}?\b(disassociated|associated|deauthenticated)\b"
                      r"|\b(AP-STA-CONNECTED|AP-STA-DISCONNECTED)\s+" + _MAC + r")")
_UPNP_ADD = re.compile(r"(?i)AddPortMapping:?\s[^\n]{0,120}?ext(?:ernal)? port (\d+) to "
                       r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{2,39}):(\d+) protocol (\w+)")
_UPNP_LEASE = re.compile(r"(?i)\bleaseduration=(\d+)")
_UPNP_DEL = re.compile(r"(?i)DeletePortMapping:?\s")
_UPNP_DEL_PORT = re.compile(r"(?i)\b(?:ext(?:ernal)? )?port (\d+)")
_UPNP_PROTO = re.compile(r"(?i)\bprotocol (\w+)")
_WEB_PROGS = ("luci", "uhttpd", "httpd", "lighttpd", "nginx", "webui", "web", "admin", "mini_httpd", "boa", "goahead")


def _int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _valid_ip(s: Optional[str]) -> Optional[str]:
    if not s:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _last_from(msg: str) -> tuple[Optional[str], Optional[int], int]:
    """(ip, port, start index) of the last valid ``from IP [port N|:N]`` in ``msg``; (None, None, -1) if none."""
    best: tuple[Optional[str], Optional[int], int] = (None, None, -1)
    for m in _FROM.finditer(msg):
        ip = _valid_ip(m.group(1))
        if ip:
            best = (ip, _int(m.group(2) or m.group(3)), m.start())
    return best


def _last_ip(msg: str) -> Optional[str]:
    """The address after the last "from", else the last valid IPv4/IPv6 address anywhere in ``msg``."""
    ip, _port, _ = _last_from(msg)
    if ip:
        return ip
    found = None
    for rx in (_IPV4_ANY, _IPV6_ANY):
        for m in rx.finditer(msg):
            v = _valid_ip(m.group(1))
            if v and (found is None or m.start() > found[0]):
                found = (m.start(), v)
    return found[1] if found else None


def _clean_user(u: str) -> str:
    u = u.strip().strip("'\"").strip()
    return u[:64]


def split_syslog(line: str) -> dict:
    """Split framing: returns {severity, facility, host, program, pid, message}."""
    line = line.strip().replace("\x00", "")
    out = {"severity": "info", "facility": None, "host": None, "program": "", "pid": None, "message": line}
    m = _PRI.match(line)
    if m:
        pri = int(m.group(1))
        out["severity"] = _SEV.get(pri & 7, "info")
        out["facility"] = pri >> 3
        line = line[m.end():]
    m = _RFC5424.match(line)
    if m:
        out.update(host=None if m.group(2) == "-" else m.group(2), program="" if m.group(3) == "-" else m.group(3),
                   pid=None if m.group(4) == "-" else m.group(4), message=m.group(6).lstrip("\ufeff"))
        return out
    m = _RFC3164.match(line)
    if m:
        host, prog, pid, msg = m.groups()
        if host and not prog:
            prog, host = host, None
        out.update(host=host, program=prog or "", pid=pid, message=msg)
        return out
    m = _TAG_ONLY.match(line)
    if m:
        out.update(program=m.group(1), pid=m.group(2), message=m.group(3))
        return out
    out["message"] = line
    return out


def _base(src_ip: Optional[str], parts: dict, raw: str) -> dict:
    prog = (parts.get("program") or "").split("/")[-1]
    tags = ["syslog"]
    if prog:
        tags.append(prog.lower()[:40])
    return {"ts": time.time(), "source": "syslog", "severity": "info", "src_ip": None, "dst_ip": None,
            "tags": tags,
            "data": {"program": prog, "host": parts.get("host"), "sender": src_ip, "raw": raw[:MAX_MESSAGE]}}


def parse_syslog_line(line: str, src_ip: Optional[str] = None, gateway: Optional[str] = None) -> Optional[dict]:
    """Parse one syslog line into a contract §2 SIEM event (partial dict) or None for blank input.

    ``src_ip`` is the syslog sender (the router). ``gateway`` (optional) is used
    as the login target when the sender is unknown.
    """
    if line is None:
        return None
    if isinstance(line, bytes):
        line = line.decode("utf-8", errors="replace")
    raw = line.replace("\x00", "").strip()[:MAX_LINE]  # BUG-4: NUL-only input is blank; R-1: bound the work
    if not raw:
        return None
    parts = split_syslog(raw)
    msg = parts["message"].strip()[:MAX_MESSAGE]
    if not msg:  # framing with no message ("<13>", "httpd: ") carries nothing worth storing
        return None
    prog = (parts.get("program") or "").lower()
    ev = _base(src_ip, parts, raw)
    router = src_ip or gateway

    # -- DHCP (dnsmasq)
    m = _DHCP.search(msg)
    if m and ("dnsmasq" in prog or "dhcp" in prog or not prog):
        kind, ip, mac, host = m.groups()
        host = host if host and not re.fullmatch(_MAC, host) else ""
        if kind == "DHCPACK":
            ev.update(category="dhcp", action="lease", src_ip=router, dst_ip=ip,
                      message=f"DHCP lease: {ip} → {mac or '?'}" + (f" ({host})" if host else ""))
        else:
            ev.update(category="dhcp", action="release", src_ip=router, dst_ip=ip,
                      message=f"DHCP {kind[4:].lower()}: {ip} ({mac or '?'})")
        ev["data"].update(ip=ip, mac=(mac or "").lower() or None, hostname=host or "")
        return ev

    # -- firewall (iptables / nftables LOG target)
    kv = dict((k, v) for k, v in _KV.findall(msg))
    if "SRC" in kv and "DST" in kv and ("IN" in kv or "OUT" in kv):
        deny = bool(_FW_DENY.search(msg))
        allow = bool(_FW_ALLOW.search(msg)) and not deny
        action = "deny" if deny else "allow" if allow else "log"
        proto = (kv.get("PROTO") or "").upper() or None
        spt, dpt = _int(kv.get("SPT")), _int(kv.get("DPT"))
        ev.update(category="firewall", action=action, src_ip=kv["SRC"], dst_ip=kv["DST"], src_port=spt,
                  dst_port=dpt, protocol=proto, severity="low" if deny else "info",
                  message=f"Firewall {action}: {kv['SRC']}{':' + str(spt) if spt else ''} → "
                          f"{kv['DST']}{':' + str(dpt) if dpt else ''} {proto or ''} "
                          f"(in={kv.get('IN') or '-'} out={kv.get('OUT') or '-'})".rstrip())
        ev["data"].update(in_iface=kv.get("IN") or None, out_iface=kv.get("OUT") or None, length=_int(kv.get("LEN")))
        return ev

    # -- SSH (OpenSSH / dropbear)
    for rx, ok in ((_SSH_FAIL, False), (_SSH_INVALID, False), (_DB_FAIL, False), (_SSH_OK, True), (_DB_OK, True)):
        m = rx.search(msg)
        if not m:
            continue
        ip, port, at = _last_from(msg[m.end() - 1:])  # "from" must come after the prefix
        if not ip:
            continue
        user = _clean_user(msg[m.end():m.end() - 1 + at]) if at > 0 else ""
        return _auth(ev, ok, ip, router, user, "ssh", port, msg)

    # -- web admin logins (keyword checks + one address search)
    web = any(p in prog for p in _WEB_PROGS) or re.search(r"(?i)\b(web|http|luci|admin|gui)\b", msg)
    if web:
        words = set(_WORDS.findall(msg.lower()))
        login = any(w in words for w in _WEB_LOGIN_WORDS) or "logged" in words or \
            any(w.startswith("auth") for w in words)
        failed = any(w in words for w in _WEB_FAIL_WORDS) or any(w.startswith("fail") for w in words)
        okay = any(w in words for w in _WEB_OK_WORDS) or ("logged" in words and "in" in words)
        if login and (failed or okay):
            ip = _last_ip(msg)
            if ip:
                um = _USER.search(msg)
                return _auth(ev, not failed, ip, router, um.group(1) if um else "", "web_admin", None, msg)

    # -- Wi-Fi (hostapd)
    m = _HOSTAPD.search(msg)
    if m and ("hostapd" in prog or "wlan" in msg.lower() or "AP-STA" in msg or "IEEE 802.11" in msg):
        mac1, verb, ap_ev, mac2 = m.groups()
        mac = (mac1 or mac2).lower()
        connected = (verb or "").lower() == "associated" or ap_ev == "AP-STA-CONNECTED"
        ev.update(category="wifi", action="assoc" if connected else "disassoc", src_ip=router,
                  message=f"Wi-Fi: {mac} {'associated' if connected else 'disconnected'}")
        ev["data"].update(mac=mac)
        return ev

    # -- UPnP (miniupnpd)
    m = _UPNP_ADD.search(msg)
    if m and _valid_ip(m.group(2)):
        ext, internal_ip, int_port, proto = m.groups()
        internal_ip = _valid_ip(internal_ip)
        rest = msg[m.end():]
        desc = ""
        lm = _UPNP_LEASE.search(rest)
        fi = rest.find("for")
        if fi >= 0:
            end = lm.start() if lm and lm.start() > fi else len(rest)
            desc = rest[fi + 3:end].lstrip(":").strip()
        lease = lm.group(1) if lm else None
        ev.update(category="nat", action="upnp_add", src_ip=internal_ip, dst_ip=router, dst_port=_int(ext),
                  protocol=proto.upper(), severity="medium",
                  message=f"UPnP port mapping: internet {proto.upper()} {ext} → {internal_ip}:{int_port}"
                          + (f" ({desc[:120]})" if desc else ""))
        ev["tags"].append("upnp")
        ev["data"].update(external_port=_int(ext), internal_ip=internal_ip, internal_port=_int(int_port),
                          protocol=proto.upper(), description=desc[:120], lease=_int(lease))
        return ev
    m = _UPNP_DEL.search(msg)
    if m:
        rest = msg[m.end():]
        pm = _UPNP_DEL_PORT.search(rest)
        if pm:
            ext = pm.group(1)
            prm = _UPNP_PROTO.search(rest, pm.end())
            proto = prm.group(1) if prm else None
            ev.update(category="nat", action="upnp_delete", src_ip=router, dst_port=_int(ext),
                      protocol=(proto or "").upper() or None, message=f"UPnP port mapping removed: port {ext}")
            ev["tags"].append("upnp")
            ev["data"].update(external_port=_int(ext))
            return ev

    # -- anything else: generic router event
    sev = parts["severity"]
    ev.update(category="system", action="log", src_ip=router, severity=sev if sev != "critical" else "high",
              message=(f"{parts.get('program') or 'router'}: {msg}")[:MAX_MESSAGE])
    ev["tags"].append("router")
    return ev


def _auth(ev: dict, ok: bool, attacker: str, target: Optional[str], user: str, service: str,
          port: Optional[int], msg: str) -> dict:
    ev.update(category="auth", action="login_success" if ok else "login_failed", src_ip=attacker, dst_ip=target,
              src_port=port, dst_port=22 if service == "ssh" else None, protocol="TCP",
              severity="info" if ok else "low",
              message=f"{'Successful' if ok else 'Failed'} {service.replace('_', ' ')} login"
                      + (f" for '{user}'" if user else "") + f" from {attacker}")
    ev["data"].update(user=user or "", service=service)
    return ev


class SyslogReceiver:
    """UDP syslog listener feeding ``engine.ingest_event`` from its own thread."""

    def __init__(self, config: dict, engine, on_event: Optional[Callable[[dict], None]] = None):
        cfg = (config or {}).get("syslog", {}) or {}
        self.host: str = str(cfg.get("host", "127.0.0.1"))
        self.port: int = int(cfg.get("port", 5514))
        self.allowed = {str(s) for s in (cfg.get("allowed_senders") or [])}
        self.max_rate = float(cfg.get("max_events_per_second", 200))
        self.gateway = ((config or {}).get("network", {}) or {}).get("gateway")
        self._engine = engine
        self._on_event = on_event
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._recent: deque = deque()
        self.received = self.ingested = self.dropped = self.rejected = 0
        self.error: Optional[str] = None

    def _loopback_bind(self) -> bool:
        if self.host == "localhost":
            return True
        try:
            return ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            return False

    def start(self) -> bool:
        if not self._loopback_bind() and not self.allowed:
            # UDP syslog is unauthenticated and trivially spoofed: on a LAN bind, insist on a sender allow-list.
            self.error = (f"refusing to listen on {self.host}:{self.port} with syslog.allowed_senders empty — "
                          f"list your router's address (e.g. [\"192.168.1.1\"]) to receive syslog on the LAN")
            logger.error("Syslog receiver disabled: %s", self.error)
            return False
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        try:
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.host, self.port))
            s.settimeout(0.5)
        except OSError as exc:
            self.error = f"cannot bind UDP {self.host}:{self.port}: {exc}"
            logger.error("Syslog receiver disabled: %s", self.error)
            return False
        self._sock = s
        self.port = s.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="HGSyslog", daemon=True)
        self._thread.start()
        logger.info("Syslog receiver listening on udp://%s:%d", self.host, self.port)
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None

    def status(self) -> dict:
        return {"enabled": True, "listening": bool(self._thread and self._thread.is_alive()), "host": self.host,
                "port": self.port, "received": self.received, "ingested": self.ingested, "dropped": self.dropped,
                "rejected": self.rejected, "error": self.error}

    def _allow(self, now: float) -> bool:
        while self._recent and now - self._recent[0] > 1.0:
            self._recent.popleft()
        if len(self._recent) >= self.max_rate:
            return False
        self._recent.append(now)
        return True

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(MAX_DATAGRAM)
            except socket.timeout:
                continue
            except OSError:
                break
            self.received += 1
            sender = addr[0]
            if self.allowed and sender not in self.allowed:
                self.rejected += 1
                continue
            if not self._allow(time.time()):
                self.dropped += 1
                continue
            for line in data.decode("utf-8", errors="replace").splitlines():
                try:
                    ev = parse_syslog_line(line, sender, self.gateway)
                    if ev is None:
                        continue
                    stored = self._engine.ingest_event(ev)
                    self.ingested += 1
                    if self._on_event:
                        self._on_event(stored)
                except Exception:  # noqa: BLE001
                    logger.debug("syslog line failed", exc_info=True)
