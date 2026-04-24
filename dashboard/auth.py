"""
Dashboard Authentication — optional session-based login.
When auth.enabled = false in config.yaml, all routes are open (default).
When enabled, a signed cookie is required; set via POST /login.

Set up:
  1. Set auth.enabled: true in config.yaml
  2. Generate a password hash:
       python -c "from passlib.hash import bcrypt; print(bcrypt.hash('yourpassword'))"
  3. Paste the hash into auth.password_hash in config.yaml
  4. Set auth.session_secret to a long random string
"""

import logging
from typing import Optional

from fastapi import Cookie, HTTPException, Request
from fastapi.responses import RedirectResponse

logger = logging.getLogger(__name__)

_auth_cfg: dict = {}


def init_auth(config: dict) -> None:
    global _auth_cfg
    _auth_cfg = config.get("auth", {})


def auth_enabled() -> bool:
    return _auth_cfg.get("enabled", False)


def _get_signer():
    from itsdangerous import URLSafeTimedSerializer
    secret = _auth_cfg.get("session_secret", "change-me")
    return URLSafeTimedSerializer(secret)


def create_session_token() -> str:
    return _get_signer().dumps("authenticated")


def verify_session_token(token: str) -> bool:
    try:
        ttl = int(_auth_cfg.get("session_ttl_hours", 24)) * 3600
        _get_signer().loads(token, max_age=ttl)
        return True
    except Exception:
        return False


def check_password(plain: str) -> bool:
    stored_hash = _auth_cfg.get("password_hash", "")
    if not stored_hash:
        logger.warning("Auth enabled but no password_hash set in config.yaml")
        return False
    try:
        from passlib.hash import bcrypt
        return bcrypt.verify(plain, stored_hash)
    except Exception as exc:
        logger.error("Password check error: %s", exc)
        return False


def require_auth(request: Request, homeguard_session: Optional[str] = Cookie(default=None)):
    """FastAPI dependency — raises 401/redirect if auth is enabled and session invalid."""
    if not auth_enabled():
        return
    if homeguard_session and verify_session_token(homeguard_session):
        return
    # API requests get 401; browser requests get redirect
    accept = request.headers.get("accept", "")
    if "text/html" in accept:
        raise HTTPException(status_code=302, headers={"Location": "/login"})
    raise HTTPException(status_code=401, detail="Authentication required")
