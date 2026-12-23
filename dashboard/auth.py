"""
Dashboard authentication — optional password login with server-side sessions.

When ``auth.enabled`` is false (default) every route is open. Keep the
dashboard on 127.0.0.1 in that case (the default ``dashboard.host``).

When enabled:
* ``POST /login`` checks the password against ``auth.password_hash``
  (bcrypt or pbkdf2_sha256, generated with ``python -m dashboard.auth``).
* A session cookie ``homeguard_session`` is issued: a signed token carrying a
  random session id. The id is kept in a server-side table, so logout (or a
  restart) revokes it. Cookie flags: HttpOnly, SameSite=Strict, Secure when the
  request came over https (or ``auth.cookie_secure: true``).
* If ``auth.session_secret`` is missing or still the placeholder, a random
  per-process secret is generated and a warning is logged.
* Failed logins are rate limited per client IP (``auth.max_failures`` per
  ``auth.lockout_window_seconds``, default 5 per 60 s → HTTP 429).

Exposing HomeGuard on your LAN: enable auth, set a password hash and a long
random ``session_secret``, then set ``dashboard.host: 0.0.0.0`` (or the LAN IP)
and add the name you browse to (e.g. ``homeguard.local``) to
``dashboard.allowed_hosts`` if it is not an IP address.
"""

from __future__ import annotations

import ipaddress
import logging
import secrets
import threading
import time
from collections import deque
from typing import Optional

from fastapi import HTTPException, Request

logger = logging.getLogger(__name__)

COOKIE_NAME = "homeguard_session"
_PLACEHOLDER_SECRETS = {"", "change-me", "change-this-to-a-random-secret-key", "CHANGE_ME"}


class AuthManager:
    def __init__(self, config: Optional[dict] = None):
        cfg = (config or {}).get("auth", {}) or {}
        self.enabled: bool = bool(cfg.get("enabled", False))
        self.password_hash: str = str(cfg.get("password_hash") or "")
        self.ttl: int = max(300, int(float(cfg.get("session_ttl_hours", 24)) * 3600))
        self.max_failures: int = max(1, int(cfg.get("max_failures", 5)))
        self.window: float = float(cfg.get("lockout_window_seconds", 60))
        self.max_sessions: int = int(cfg.get("max_sessions", 50))
        cs = cfg.get("cookie_secure", "auto")
        self.cookie_secure = cs if isinstance(cs, bool) else str(cs).lower()
        secret = str(cfg.get("session_secret") or "")
        self.generated_secret = secret in _PLACEHOLDER_SECRETS or len(secret) < 16
        if self.generated_secret:
            secret = secrets.token_urlsafe(48)
            if self.enabled:
                logger.warning("auth.session_secret is missing or a placeholder — using a random per-process "
                               "secret (sessions end when HomeGuard restarts)")
        self._secret = secret
        self._sessions: dict[str, dict] = {}
        self._failures: dict[str, deque] = {}
        self._lock = threading.Lock()
        if self.enabled and not self.password_hash:
            logger.warning("auth.enabled is true but auth.password_hash is empty — nobody can log in. "
                           "Generate one with: python -m dashboard.auth")

    # -- tokens ----------------------------------------------------------
    def _signer(self):
        from itsdangerous import URLSafeTimedSerializer
        return URLSafeTimedSerializer(self._secret, salt="homeguard-session")

    def create_session(self, client_ip: str = "") -> str:
        sid = secrets.token_urlsafe(24)
        now = time.time()
        with self._lock:
            self._prune(now)
            if len(self._sessions) >= self.max_sessions:
                oldest = min(self._sessions, key=lambda k: self._sessions[k]["created"])
                self._sessions.pop(oldest, None)
            self._sessions[sid] = {"created": now, "expires": now + self.ttl, "ip": client_ip, "last": now}
        return self._signer().dumps({"sid": sid})

    def _sid(self, token: Optional[str]) -> Optional[str]:
        if not token:
            return None
        try:
            data = self._signer().loads(token, max_age=self.ttl)
        except Exception:  # noqa: BLE001 - bad signature, expired, garbage
            return None
        return data.get("sid") if isinstance(data, dict) else None

    def verify(self, token: Optional[str]) -> bool:
        if not self.enabled:
            return True
        sid = self._sid(token)
        if not sid:
            return False
        now = time.time()
        with self._lock:
            s = self._sessions.get(sid)
            if not s or s["expires"] < now:
                self._sessions.pop(sid, None)
                return False
            s["last"] = now
            return True

    def revoke(self, token: Optional[str]) -> bool:
        sid = self._sid(token)
        if not sid:
            return False
        with self._lock:
            return self._sessions.pop(sid, None) is not None

    def _prune(self, now: float) -> None:
        for k in [k for k, s in self._sessions.items() if s["expires"] < now]:
            self._sessions.pop(k, None)

    @property
    def active_sessions(self) -> int:
        with self._lock:
            self._prune(time.time())
            return len(self._sessions)

    # -- passwords / rate limit -----------------------------------------
    def check_password(self, plain: str) -> bool:
        if not self.password_hash or not isinstance(plain, str) or not plain or len(plain) > 1024:
            return False
        try:
            from passlib.context import CryptContext
            ctx = CryptContext(schemes=["bcrypt", "pbkdf2_sha256", "argon2"], deprecated="auto")
            return bool(ctx.verify(plain, self.password_hash))
        except Exception as exc:  # noqa: BLE001 - unknown hash format, >72-byte bcrypt input …
            logger.error("Password check failed: %s", exc)
            return False

    def locked_out(self, client_ip: str) -> float:
        """Seconds until ``client_ip`` may try again (0 = not locked)."""
        now = time.time()
        with self._lock:
            q = self._failures.get(client_ip)
            if not q:
                return 0.0
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.max_failures:
                return max(1.0, self.window - (now - q[0]))
            return 0.0

    def record_failure(self, client_ip: str) -> int:
        now = time.time()
        with self._lock:
            if len(self._failures) > 10_000:  # bound memory under a spray from many addresses
                self._failures.clear()
            q = self._failures.setdefault(client_ip, deque())
            q.append(now)
            while q and now - q[0] > self.window:
                q.popleft()
            return len(q)

    def clear_failures(self, client_ip: str) -> None:
        with self._lock:
            self._failures.pop(client_ip, None)

    def cookie_kwargs(self, request: Request) -> dict:
        if isinstance(self.cookie_secure, bool):
            secure = self.cookie_secure
        elif self.cookie_secure in ("true", "yes", "1"):
            secure = True
        elif self.cookie_secure in ("false", "no", "0"):
            secure = False
        else:
            secure = request.url.scheme == "https"
        return {"max_age": self.ttl, "httponly": True, "samesite": "strict", "secure": secure, "path": "/"}


# ---------------------------------------------------------------------------
# Request helpers / FastAPI dependencies
# ---------------------------------------------------------------------------

def get_auth(request) -> AuthManager:
    mgr = getattr(getattr(request.app, "state", None), "auth", None)
    return mgr if mgr is not None else _default


def client_ip(request) -> str:
    host = request.client.host if request.client else ""
    return host or "unknown"


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_authenticated(request) -> bool:
    mgr = get_auth(request)
    return (not mgr.enabled) or mgr.verify(request.cookies.get(COOKIE_NAME))


def require_api_auth(request: Request) -> None:
    """Dependency for JSON API routes: 401 when auth is on and the session is invalid."""
    if not is_authenticated(request):
        raise HTTPException(status_code=401, detail="Authentication required")


# ---------------------------------------------------------------------------
# Legacy module-level API (kept for older imports)
# ---------------------------------------------------------------------------

_default = AuthManager({})


def init_auth(config: dict) -> AuthManager:
    global _default
    _default = AuthManager(config)
    return _default


def auth_enabled() -> bool:
    return _default.enabled


def check_password(plain: str) -> bool:
    return _default.check_password(plain)


def create_session_token() -> str:
    return _default.create_session()


def verify_session_token(token: str) -> bool:
    return _default.verify(token)


def require_auth(request: Request) -> None:
    require_api_auth(request)


def hash_password(plain: str) -> str:
    from passlib.hash import bcrypt
    return bcrypt.hash(plain)


if __name__ == "__main__":  # python -m dashboard.auth → prints a hash for auth.password_hash
    import getpass

    pw = getpass.getpass("New dashboard password: ")
    if pw != getpass.getpass("Repeat: "):
        raise SystemExit("Passwords do not match")
    if len(pw) < 8:
        raise SystemExit("Use at least 8 characters")
    print("auth.password_hash:", hash_password(pw))
    print("auth.session_secret:", secrets.token_urlsafe(48))
