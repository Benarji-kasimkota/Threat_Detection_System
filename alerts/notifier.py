"""
Notifier — desktop notifications, email alerts, webhook alerts (Slack/Discord/Teams),
and SQLite persistence for every triggered alert.
"""

import json
import logging
import smtplib
import sqlite3
import threading
import time
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

import requests

logger = logging.getLogger(__name__)

_DB_LOCK = threading.Lock()


def _get_conn(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


class Notifier:
    def __init__(self, config: dict):
        self._cfg = config
        notif_cfg = config.get("notifications", {})
        email_cfg = config.get("email", {})
        webhook_cfg = config.get("webhooks", {})
        self._db_path: str = config.get("database", {}).get("path", "logs.db")
        self._high_severity_threshold: float = (
            config.get("threat_detection", {}).get("threat_score_high_severity", 85)
        )

        # Desktop
        self._desktop_enabled: bool = notif_cfg.get("desktop_enabled", True)
        self._plyer_available = False
        if self._desktop_enabled:
            try:
                from plyer import notification as _notif
                self._plyer_notification = _notif
                self._plyer_available = True
            except ImportError:
                logger.warning("plyer not installed — desktop notifications disabled.")

        # Email
        self._email_enabled: bool = email_cfg.get("enabled", False)
        self._smtp_host: str = email_cfg.get("smtp_host", "smtp.gmail.com")
        self._smtp_port: int = email_cfg.get("smtp_port", 587)
        self._sender: str = email_cfg.get("sender", "")
        self._password: str = email_cfg.get("password", "")
        self._recipient: str = email_cfg.get("recipient", "")
        self._subject_prefix: str = email_cfg.get("subject_prefix", "[HomeGuard ALERT]")

        # Webhooks
        self._webhooks_enabled: bool = webhook_cfg.get("enabled", False)
        self._webhook_endpoints: list[dict] = webhook_cfg.get("endpoints", [])

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def handle_alert(self, alert: dict) -> None:
        severity = alert.get("severity", "MEDIUM")
        score = float(alert.get("score", 0))

        self._send_desktop(alert)

        if self._email_enabled and score >= self._high_severity_threshold:
            threading.Thread(target=self._send_email, args=(alert,), daemon=True).start()

        if self._webhooks_enabled:
            threading.Thread(target=self._send_webhooks, args=(alert,), daemon=True).start()

        self._log_to_db(alert)

    # ------------------------------------------------------------------
    # Desktop
    # ------------------------------------------------------------------

    def _send_desktop(self, alert: dict) -> None:
        if not self._plyer_available:
            return
        try:
            severity = alert.get("severity", "MEDIUM")
            src = alert.get("src_ip", "unknown")
            dst = alert.get("dst_ip", "unknown")
            score = alert.get("score", 0)
            threat_type = alert.get("threat_type", "UNKNOWN")
            country = alert.get("geo_country", "")
            loc = f" [{country}]" if country else ""

            self._plyer_notification.notify(
                title=f"HomeGuard — {severity} Threat{loc}",
                message=f"Type: {threat_type}\nScore: {score:.1f}/100\nFrom: {src} → {dst}",
                app_name="HomeGuard",
                timeout=8,
            )
        except Exception as exc:
            logger.warning("Desktop notifications unavailable in this environment — disabling. (%s)", exc)
            self._plyer_available = False

    # ------------------------------------------------------------------
    # Email
    # ------------------------------------------------------------------

    def _send_email(self, alert: dict) -> None:
        if not self._email_enabled:
            return
        try:
            ts = datetime.fromtimestamp(
                float(alert.get("timestamp", time.time()))
            ).strftime("%Y-%m-%d %H:%M:%S")

            geo = ""
            if alert.get("geo_country"):
                geo = f"\nLocation   : {alert.get('geo_city', '')} {alert.get('geo_country', '')}".strip()

            subject = (
                f"{self._subject_prefix} {alert.get('severity','?')} — "
                f"{alert.get('threat_type','?')} (score {alert.get('score',0):.1f})"
            )
            body = f"""HomeGuard Network Threat Detection — Alert Report
=======================================================

Timestamp  : {ts}
Severity   : {alert.get('severity', 'N/A')}
Threat Type: {alert.get('threat_type', 'N/A')}
Score      : {alert.get('score', 0):.1f} / 100

Source IP  : {alert.get('src_ip', 'N/A')}
Dest IP    : {alert.get('dst_ip', 'N/A')}{geo}

Details    : {alert.get('details', '{}')}

--
HomeGuard is actively monitoring your network.
Dashboard  : http://localhost:8000
"""
            msg = MIMEMultipart()
            msg["From"] = self._sender
            msg["To"] = self._recipient
            msg["Subject"] = subject
            msg.attach(MIMEText(body, "plain"))

            with smtplib.SMTP(self._smtp_host, self._smtp_port) as server:
                server.ehlo()
                server.starttls()
                server.login(self._sender, self._password)
                server.send_message(msg)

            logger.info("Email alert sent to %s", self._recipient)

        except smtplib.SMTPAuthenticationError:
            logger.error("Email auth failed — check SMTP credentials in config.yaml")
        except Exception as exc:
            logger.error("Email send failed: %s", exc)

    # ------------------------------------------------------------------
    # Webhooks
    # ------------------------------------------------------------------

    def _send_webhooks(self, alert: dict) -> None:
        severity = alert.get("severity", "MEDIUM")
        for ep in self._webhook_endpoints:
            min_sev = ep.get("min_severity", "HIGH")
            sev_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
            if sev_order.get(severity, 0) < sev_order.get(min_sev, 1):
                continue
            try:
                kind = ep.get("type", "generic").lower()
                if kind == "slack":
                    self._post_slack(ep["url"], alert)
                elif kind == "discord":
                    self._post_discord(ep["url"], alert)
                elif kind == "teams":
                    self._post_teams(ep["url"], alert)
                else:
                    self._post_generic(ep["url"], alert)
                logger.info("Webhook '%s' notified", ep.get("name", kind))
            except Exception as exc:
                logger.warning("Webhook '%s' failed: %s", ep.get("name"), exc)

    def _post_slack(self, url: str, alert: dict) -> None:
        color = "#f85149" if alert.get("severity") == "HIGH" else "#e3b341"
        geo = alert.get("geo_country", "")
        payload = {
            "attachments": [{
                "color": color,
                "title": f"🚨 HomeGuard — {alert.get('severity')} Alert",
                "fields": [
                    {"title": "Threat Type", "value": alert.get("threat_type", "?"), "short": True},
                    {"title": "Score", "value": f"{alert.get('score', 0):.1f}/100", "short": True},
                    {"title": "Source IP", "value": alert.get("src_ip", "?"), "short": True},
                    {"title": "Destination IP", "value": f"{alert.get('dst_ip', '?')}{' [' + geo + ']' if geo else ''}", "short": True},
                ],
                "footer": "HomeGuard Network Threat Detection",
                "ts": int(alert.get("timestamp", time.time())),
            }]
        }
        requests.post(url, json=payload, timeout=10).raise_for_status()

    def _post_discord(self, url: str, alert: dict) -> None:
        color = 16729417 if alert.get("severity") == "HIGH" else 14906945  # red/orange
        geo = alert.get("geo_country", "")
        payload = {
            "embeds": [{
                "title": f"🚨 HomeGuard — {alert.get('severity')} Alert",
                "color": color,
                "fields": [
                    {"name": "Threat Type", "value": alert.get("threat_type", "?"), "inline": True},
                    {"name": "Score", "value": f"{alert.get('score', 0):.1f}/100", "inline": True},
                    {"name": "Source IP", "value": alert.get("src_ip", "?"), "inline": True},
                    {"name": "Destination", "value": f"{alert.get('dst_ip', '?')}{' [' + geo + ']' if geo else ''}", "inline": True},
                ],
                "footer": {"text": "HomeGuard Network Threat Detection"},
                "timestamp": datetime.utcfromtimestamp(
                    float(alert.get("timestamp", time.time()))
                ).isoformat(),
            }]
        }
        requests.post(url, json=payload, timeout=10).raise_for_status()

    def _post_teams(self, url: str, alert: dict) -> None:
        geo = alert.get("geo_country", "")
        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": "f85149" if alert.get("severity") == "HIGH" else "e3b341",
            "summary": f"HomeGuard {alert.get('severity')} Alert",
            "sections": [{
                "activityTitle": f"🚨 HomeGuard — {alert.get('severity')} Threat Detected",
                "facts": [
                    {"name": "Threat Type", "value": alert.get("threat_type", "?")},
                    {"name": "Score", "value": f"{alert.get('score', 0):.1f}/100"},
                    {"name": "Source IP", "value": alert.get("src_ip", "?")},
                    {"name": "Destination", "value": f"{alert.get('dst_ip', '?')}{' [' + geo + ']' if geo else ''}"},
                ],
            }],
        }
        requests.post(url, json=payload, timeout=10).raise_for_status()

    def _post_generic(self, url: str, alert: dict) -> None:
        requests.post(url, json=alert, timeout=10).raise_for_status()

    # ------------------------------------------------------------------
    # DB
    # ------------------------------------------------------------------

    def _log_to_db(self, alert: dict) -> None:
        with _DB_LOCK:
            try:
                conn = _get_conn(self._db_path)
                conn.execute("""
                    UPDATE alerts SET notified = 1
                    WHERE timestamp = ? AND src_ip = ? AND dst_ip = ?
                """, (alert.get("timestamp"), alert.get("src_ip"), alert.get("dst_ip")))
                conn.commit()
                conn.close()
            except Exception as exc:
                logger.error("Notifier DB update error: %s", exc)
