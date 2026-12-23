"""
Notifier — desktop notifications, email and webhooks (Slack / Discord / Teams /
generic JSON) for HomeGuard alerts.

* ``handle_alert(alert)`` never blocks: every channel runs on a small worker
  pool, so the engine's callback thread is never held up by SMTP or HTTP.
* Each channel has a minimum severity (MEDIUM < HIGH < CRITICAL):
  ``notifications.desktop_min_severity`` (HIGH), ``email.min_severity`` (HIGH)
  and ``webhooks.endpoints[].min_severity`` (HIGH).
* Alerts raised by the attack simulator only notify external channels (email,
  webhooks) when ``notifications.notify_simulated`` is true (default false), so
  a demo never emails you about synthetic attacks. Desktop toasts follow
  ``notifications.desktop_simulated`` (default true).
* ``email.max_per_hour`` (default 30) caps outgoing mail during an alert storm.
* Desktop notifications fail quietly (and switch themselves off) on headless
  machines or when ``plyer`` is not installed.

The engine already persists every alert; the notifier writes nothing to the
database.
"""

from __future__ import annotations

import json
import logging
import os
import smtplib
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.mime.text import MIMEText
from typing import Optional

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_COLORS = {"CRITICAL": ("#b31d28", 11741480), "HIGH": ("#f85149", 16273737), "MEDIUM": ("#e3b341", 14922561)}


def sev_rank(sev: Optional[str]) -> int:
    return SEVERITY_ORDER.get(str(sev or "").upper(), 0)


def _is_headless() -> bool:
    if sys.platform.startswith("linux"):
        return not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return False


def _iso(ts) -> str:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return datetime.now(timezone.utc).isoformat()


def _is_simulated(alert: dict) -> bool:
    if alert.get("sim"):
        return True
    det = alert.get("details")
    if isinstance(det, str) and det:
        try:
            det = json.loads(det)
        except ValueError:
            return False
    return bool(isinstance(det, dict) and det.get("sim"))


class Notifier:
    def __init__(self, config: dict):
        cfg = config or {}
        notif = cfg.get("notifications", {}) or {}
        email = cfg.get("email", {}) or {}
        hooks = cfg.get("webhooks", {}) or {}
        dash = cfg.get("dashboard", {}) or {}

        self._notify_simulated = bool(notif.get("notify_simulated", False))
        self._desktop_simulated = bool(notif.get("desktop_simulated", True))
        self._dashboard_url = str(notif.get("dashboard_url") or
                                  f"http://{dash.get('host', '127.0.0.1')}:{dash.get('port', 8000)}")

        # Desktop
        self._desktop_min = str(notif.get("desktop_min_severity", "HIGH")).upper()
        self._desktop_enabled = bool(notif.get("desktop_enabled", True))
        self._plyer = None
        if self._desktop_enabled:
            if _is_headless():
                logger.info("No display found — desktop notifications disabled")
                self._desktop_enabled = False
            else:
                try:
                    from plyer import notification as _n  # optional dependency
                    self._plyer = _n
                except Exception:  # noqa: BLE001
                    logger.info("plyer not installed — desktop notifications disabled")
                    self._desktop_enabled = False

        # Email
        self._email_enabled = bool(email.get("enabled", False))
        self._email_min = str(email.get("min_severity", "HIGH")).upper()
        self._smtp_host = str(email.get("smtp_host", "smtp.gmail.com"))
        self._smtp_port = int(email.get("smtp_port", 587))
        self._smtp_ssl = bool(email.get("use_ssl", self._smtp_port == 465))
        self._sender = str(email.get("sender", ""))
        self._password = str(email.get("password", ""))
        self._recipient = str(email.get("recipient", ""))
        self._subject_prefix = str(email.get("subject_prefix", "[HomeGuard ALERT]"))
        self._email_cap = int(email.get("max_per_hour", 30))
        self._email_sent_at: deque = deque()
        if self._email_enabled and (not self._sender or "your-" in self._sender or not self._recipient):
            logger.warning("Email notifications enabled but sender/recipient are placeholders — disabling email")
            self._email_enabled = False

        # Webhooks
        self._webhooks_enabled = bool(hooks.get("enabled", False))
        self._endpoints: list[dict] = [e for e in (hooks.get("endpoints") or []) if isinstance(e, dict)
                                       and e.get("url") and "YOUR" not in str(e.get("url"))]
        if self._webhooks_enabled and not self._endpoints:
            logger.warning("Webhooks enabled but no real endpoint URLs configured — disabling webhooks")
            self._webhooks_enabled = False

        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="HGNotify")
        self._lock = threading.Lock()
        self._closed = False
        self.stats = {"handled": 0, "desktop": 0, "email": 0, "webhook": 0, "failed": 0, "skipped_sim": 0,
                      "rate_limited": 0}

    # ------------------------------------------------------------------
    def status(self) -> dict:
        return {
            "desktop": {"enabled": self._desktop_enabled, "min_severity": self._desktop_min},
            "email": {"enabled": self._email_enabled, "min_severity": self._email_min, "max_per_hour": self._email_cap},
            "webhooks": {"enabled": self._webhooks_enabled,
                         "endpoints": [{"name": e.get("name") or e.get("type", "generic"),
                                        "type": e.get("type", "generic"),
                                        "min_severity": str(e.get("min_severity", "HIGH")).upper()}
                                       for e in self._endpoints]},
            "notify_simulated": self._notify_simulated,
            "stats": dict(self.stats),
        }

    def handle_alert(self, alert: dict) -> None:
        """Queue notifications for one alert. Never raises, never blocks."""
        if self._closed or not isinstance(alert, dict):
            return
        try:
            self.stats["handled"] += 1
            sev = str(alert.get("severity", "MEDIUM")).upper()
            simulated = _is_simulated(alert)
            if self._desktop_enabled and sev_rank(sev) >= sev_rank(self._desktop_min) \
                    and (self._desktop_simulated or not simulated):
                self._submit(self._send_desktop, alert)
            if simulated and not self._notify_simulated:
                if self._email_enabled or self._webhooks_enabled:
                    self.stats["skipped_sim"] += 1
                return
            if self._email_enabled and sev_rank(sev) >= sev_rank(self._email_min):
                self._submit(self._send_email, alert)
            if self._webhooks_enabled:
                for ep in self._endpoints:
                    if sev_rank(sev) >= sev_rank(ep.get("min_severity", "HIGH")):
                        self._submit(self._send_webhook, ep, alert)
        except Exception:  # noqa: BLE001
            logger.debug("notifier.handle_alert failed", exc_info=True)

    def close(self) -> None:
        self._closed = True
        self._pool.shutdown(wait=False, cancel_futures=True)

    def _submit(self, fn, *args) -> None:
        try:
            self._pool.submit(self._guard, fn, *args)
        except RuntimeError:  # pool already shut down
            pass

    def _guard(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception as exc:  # noqa: BLE001
            self.stats["failed"] += 1
            logger.warning("Notification via %s failed: %s", fn.__name__.replace("_send_", ""), exc)

    # ------------------------------------------------------------------
    @staticmethod
    def _headline(alert: dict) -> str:
        return str(alert.get("title") or str(alert.get("threat_type", "Threat")).replace("_", " ").title())

    def _send_desktop(self, alert: dict) -> None:
        if not self._plyer:
            return
        try:
            src, dst = alert.get("src_ip") or "?", alert.get("dst_ip") or "?"
            self._plyer.notify(title=f"HomeGuard — {alert.get('severity', 'ALERT')}: {self._headline(alert)}"[:63],
                               message=f"{src} → {dst} (score {float(alert.get('score') or 0):.0f})"[:255],
                               app_name="HomeGuard", timeout=8)
            self.stats["desktop"] += 1
        except Exception as exc:  # noqa: BLE001 - no DBus / notification daemon etc.
            logger.info("Desktop notifications unavailable here (%s) — disabling", exc)
            self._desktop_enabled = False
            self._plyer = None

    def _email_allowed(self) -> bool:
        now = time.time()
        with self._lock:
            while self._email_sent_at and now - self._email_sent_at[0] > 3600:
                self._email_sent_at.popleft()
            if len(self._email_sent_at) >= self._email_cap:
                return False
            self._email_sent_at.append(now)
            return True

    def _email_body(self, alert: dict) -> str:
        ts = datetime.fromtimestamp(float(alert.get("timestamp") or time.time())).strftime("%Y-%m-%d %H:%M:%S")
        geo = " ".join(x for x in (alert.get("geo_city"), alert.get("geo_country")) if x)
        mitre = alert.get("mitre") or {}
        lines = [
            "HomeGuard — network threat alert", "=" * 40, "",
            f"What happened : {self._headline(alert)}",
            f"Severity      : {alert.get('severity', 'N/A')} (score {float(alert.get('score') or 0):.1f}/100)",
            f"When          : {ts}",
            f"Source        : {alert.get('src_ip') or 'N/A'}" + (f":{alert['src_port']}" if alert.get("src_port") else ""),
            f"Destination   : {alert.get('dst_ip') or 'N/A'}" + (f":{alert['dst_port']}" if alert.get("dst_port") else ""),
        ]
        if geo:
            lines.append(f"Location      : {geo}")
        if isinstance(mitre, dict) and mitre.get("id"):
            lines.append(f"MITRE ATT&CK  : {mitre.get('id')} {mitre.get('technique', '')} ({mitre.get('tactic', '')})")
        if alert.get("description"):
            lines += ["", str(alert["description"])]
        if alert.get("recommendation"):
            lines += ["", "What to do:", str(alert["recommendation"])]
        lines += ["", f"Open the dashboard: {self._dashboard_url}", "", "-- HomeGuard"]
        return "\n".join(lines)

    def _send_email(self, alert: dict) -> None:
        if not self._email_allowed():
            self.stats["rate_limited"] += 1
            logger.info("Email cap (%d/hour) reached — alert %s not emailed", self._email_cap, alert.get("id"))
            return
        msg = MIMEText(self._email_body(alert), "plain", "utf-8")
        msg["From"] = self._sender
        msg["To"] = self._recipient
        msg["Subject"] = (f"{self._subject_prefix} {alert.get('severity', '?')} — {self._headline(alert)}"
                          f" ({alert.get('src_ip') or '?'})")
        try:
            if self._smtp_ssl:
                with smtplib.SMTP_SSL(self._smtp_host, self._smtp_port, timeout=15) as s:
                    s.login(self._sender, self._password)
                    s.send_message(msg)
            else:
                with smtplib.SMTP(self._smtp_host, self._smtp_port, timeout=15) as s:
                    s.ehlo()
                    s.starttls()
                    s.login(self._sender, self._password)
                    s.send_message(msg)
        except smtplib.SMTPAuthenticationError as exc:
            raise RuntimeError("SMTP authentication failed — check email.sender/password") from exc
        self.stats["email"] += 1
        logger.info("Email alert sent for alert %s", alert.get("id"))

    # ------------------------------------------------------------------
    def _send_webhook(self, ep: dict, alert: dict) -> None:
        import requests  # imported lazily: only needed when webhooks are on

        kind = str(ep.get("type", "generic")).lower()
        payload = {"slack": self._slack, "discord": self._discord, "teams": self._teams}.get(kind, self._generic)(alert)
        requests.post(ep["url"], json=payload, timeout=10).raise_for_status()
        self.stats["webhook"] += 1
        logger.info("Webhook '%s' notified for alert %s", ep.get("name", kind), alert.get("id"))

    def _fields(self, alert: dict) -> list[tuple[str, str]]:
        geo = alert.get("geo_country") or ""
        return [
            ("Threat", self._headline(alert)),
            ("Severity / score", f"{alert.get('severity')} · {float(alert.get('score') or 0):.0f}/100"),
            ("Source", str(alert.get("src_ip") or "?")),
            ("Destination", f"{alert.get('dst_ip') or '?'}{' [' + geo + ']' if geo else ''}"),
        ]

    def _slack(self, alert: dict) -> dict:
        color = _COLORS.get(str(alert.get("severity")).upper(), _COLORS["MEDIUM"])[0]
        return {"attachments": [{
            "color": color, "title": f"HomeGuard — {alert.get('severity')} alert",
            "text": str(alert.get("recommendation") or "")[:500],
            "fields": [{"title": k, "value": v, "short": True} for k, v in self._fields(alert)],
            "footer": "HomeGuard SOC", "ts": int(float(alert.get("timestamp") or time.time())),
        }]}

    def _discord(self, alert: dict) -> dict:
        color = _COLORS.get(str(alert.get("severity")).upper(), _COLORS["MEDIUM"])[1]
        return {"embeds": [{
            "title": f"HomeGuard — {alert.get('severity')} alert", "color": color,
            "description": str(alert.get("description") or "")[:1000],
            "fields": [{"name": k, "value": v, "inline": True} for k, v in self._fields(alert)],
            "footer": {"text": "HomeGuard SOC"}, "timestamp": _iso(alert.get("timestamp")),
        }]}

    def _teams(self, alert: dict) -> dict:
        color = _COLORS.get(str(alert.get("severity")).upper(), _COLORS["MEDIUM"])[0].lstrip("#")
        return {"@type": "MessageCard", "@context": "http://schema.org/extensions", "themeColor": color,
                "summary": f"HomeGuard {alert.get('severity')} alert",
                "sections": [{"activityTitle": f"HomeGuard — {self._headline(alert)}",
                              "facts": [{"name": k, "value": v} for k, v in self._fields(alert)],
                              "text": str(alert.get("recommendation") or "")[:500]}]}

    @staticmethod
    def _generic(alert: dict) -> dict:
        keep = ("id", "timestamp", "threat_type", "severity", "score", "src_ip", "dst_ip", "src_port", "dst_port",
                "protocol", "direction", "title", "description", "recommendation", "mitre", "incident_id",
                "geo_country", "geo_city")
        out = {k: alert.get(k) for k in keep}
        out["source"] = "homeguard"
        out["iso_time"] = _iso(alert.get("timestamp"))
        return out
