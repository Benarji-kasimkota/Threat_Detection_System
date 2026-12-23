import time

import pytest

from dashboard.auth import AuthManager


@pytest.fixture
def am(password_hash):
    return AuthManager({"auth": {"enabled": True, "password_hash": password_hash,
                                 "session_secret": "unit-test-secret-0123456789", "max_failures": 3,
                                 "lockout_window_seconds": 60}})


def test_password_check(am):
    from tests.conftest import PASSWORD
    assert am.check_password(PASSWORD)
    assert not am.check_password("wrong")
    assert not am.check_password("")
    assert not am.check_password("x" * 5000)
    assert not am.check_password(None)


def test_session_create_verify_revoke(am):
    tok = am.create_session("192.168.1.10")
    assert am.verify(tok)
    assert "sid" not in tok and "authenticated" not in tok
    assert am.revoke(tok) and not am.verify(tok)
    assert not am.revoke(tok)


def test_tampered_and_foreign_tokens(am):
    tok = am.create_session()
    assert not am.verify(tok[:-2] + ("AA" if not tok.endswith("AA") else "BB"))
    assert not am.verify("garbage")
    assert not am.verify(None)
    other = AuthManager({"auth": {"enabled": True, "password_hash": "x", "session_secret": "another-secret-abcdefghij"}})
    assert not am.verify(other.create_session())


def test_session_expiry(am, monkeypatch):
    tok = am.create_session()
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + am.ttl + 5)
    assert not am.verify(tok)


def test_session_cap(password_hash):
    am = AuthManager({"auth": {"enabled": True, "password_hash": password_hash, "max_sessions": 3,
                               "session_secret": "unit-test-secret-0123456789"}})
    toks = [am.create_session() for _ in range(5)]
    assert am.active_sessions == 3
    assert not am.verify(toks[0]) and am.verify(toks[-1])


def test_rate_limit_and_window(am, monkeypatch):
    ip = "203.0.113.9"
    assert am.locked_out(ip) == 0
    for _ in range(3):
        am.record_failure(ip)
    assert am.locked_out(ip) > 0
    assert am.locked_out("198.51.100.1") == 0, "lockout is per client IP"
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 61)
    assert am.locked_out(ip) == 0
    am.record_failure(ip)
    am.clear_failures(ip)
    assert am.locked_out(ip) == 0


def test_placeholder_secret_replaced(password_hash):
    a = AuthManager({"auth": {"enabled": True, "password_hash": password_hash,
                              "session_secret": "change-this-to-a-random-secret-key"}})
    b = AuthManager({"auth": {"enabled": True, "password_hash": password_hash,
                              "session_secret": "change-this-to-a-random-secret-key"}})
    assert a.generated_secret and b.generated_secret
    assert not b.verify(a.create_session()), "placeholder secret must not be usable as a shared key"


def test_disabled_auth_allows_everything():
    am = AuthManager({"auth": {"enabled": False}})
    assert am.verify(None)
