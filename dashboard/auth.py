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
* Failed logins are rate limited per client (``auth.max_failures`` per
  ``auth.lockout_window_seconds``, default 5 per 60 s → HTTP 429). IPv6 clients
  are keyed by their /64. An attempt is counted *before* the password is
  checked (``begin_attempt``), so concurrent guesses cannot all slip in, and a
  global cap (``auth.global_max_failures``, default 30 per window) stops a
  spray from many addresses. Password checks run on a dedicated 2-thread pool
  so bcrypt can never starve the server's default thread pool.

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
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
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
        self.global_max_failures: int = max(self.max_failures, int(cfg.get("global_max_failures", 30)))
        self.max_tracked_clients: int = 10_000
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
        self._failures: "OrderedDict[str, deque]" = OrderedDict()
        self._global: deque = deque()
        self._lock = threading.Lock()
        self._pool: Optional[ThreadPoolExecutor] = None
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

    @property
    def executor(self) -> ThreadPoolExecutor:
        """Small dedicated pool for password hashing (bcrypt is deliberately slow)."""
        with self._lock:
            if self._pool is None:
                self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="HGAuth")
            return self._pool

    def close(self) -> None:
        with self._lock:
            pool, self._pool = self._pool, None
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)

    @staticmethod
    def client_key(client_ip: str) -> str:
        """Rate-limit key: the IPv4 address, or the /64 of an IPv6 address (one home or host gets many)."""
        try:
            ip = ipaddress.ip_address(client_ip)
        except ValueError:
            return str(client_ip or "unknown")[:64]
        if ip.version == 6:
            if ip.ipv4_mapped:
                return str(ip.ipv4_mapped)
            return str(ipaddress.ip_network(f"{ip}/64", strict=False))
        return str(ip)

    def _trim(self, q: deque, now: float) -> None:
        while q and now - q[0] > self.window:
            q.popleft()

    def _wait_locked(self, key: str, now: float) -> float:
        """Seconds until ``key`` may try again (caller holds the lock)."""
        q = self._failures.get(key)
        wait = 0.0
        if q:
            self._trim(q, now)
            if len(q) >= self.max_failures:
                wait = max(1.0, self.window - (now - q[0]))
            elif not q:
                self._failures.pop(key, None)
        self._trim(self._global, now)
        if len(self._global) >= self.global_max_failures:
            wait = max(wait, 1.0, self.window - (now - self._global[0]))
        return wait

    def locked_out(self, client_ip: str) -> float:
        """Seconds until ``client_ip`` may try again (0 = not locked). Includes the global cap."""
        with self._lock:
            return self._wait_locked(self.client_key(client_ip), time.time())

    def _push(self, key: str, now: float) -> int:
        q = self._failures.get(key)
        if q is None:
            while len(self._failures) >= self.max_tracked_clients:  # evict the least recently seen client
                self._failures.popitem(last=False)
            q = self._failures[key] = deque()
        else:
            self._failures.move_to_end(key)
        q.append(now)
        self._trim(q, now)
        self._global.append(now)
        return len(q)

    def begin_attempt(self, client_ip: str) -> tuple[float, int]:
        """Atomically check the lockout and count this attempt as a failure *before* the password is checked.

        Returns ``(wait, n)``: ``wait > 0`` means locked out (nothing was counted); otherwise ``n`` is the
        number of failures in the window including this attempt. Call ``clear_failures`` when the password
        turns out to be right.
        """
        now = time.time()
        with self._lock:
            key = self.client_key(client_ip)
            wait = self._wait_locked(key, now)
            if wait:
                return wait, len(self._failures.get(key) or ())
            return 0.0, self._push(key, now)

    def record_failure(self, client_ip: str) -> int:
        now = time.time()
        with self._lock:
            return self._push(self.client_key(client_ip), now)

    def clear_failures(self, client_ip: str) -> None:
        with self._lock:
            key = self.client_key(client_ip)
            q = self._failures.pop(key, None)
            if q:  # a correct password: its provisional global entry is not a failure either
                try:
                    self._global.remove(q[-1])
                except ValueError:
                    pass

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
