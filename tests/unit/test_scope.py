import pytest

from app.core.scope import OutOfScopeError, ensure_in_scope, is_in_scope

ALLOWED = ["localhost:5000", "127.0.0.1:8001"]


@pytest.mark.parametrize("url", [
    "http://localhost:5000/users/v1/login",
    "http://127.0.0.1:8001/health",
    "http://LOCALHOST:5000/x",
])
def test_allowed_urls_pass(url):
    assert is_in_scope(url, ALLOWED)


@pytest.mark.parametrize("url", [
    "http://localhost:5001/",            # galat port
    "http://example.com/",               # galat host
    "http://localhost:5000@evil.com/",   # @ wali chaal
    "http://localhost:5000.evil.com/",   # port ke baad domain chipkaya
    "ftp://localhost:5000/",             # galat scheme
    "localhost:5000/path",               # scheme hi nahi
    "",                                  # khali
])
def test_bad_urls_are_blocked(url):
    assert not is_in_scope(url, ALLOWED)


def test_ensure_raises_when_blocked():
    with pytest.raises(OutOfScopeError):
        ensure_in_scope("http://example.com/", ALLOWED)


def test_bad_allowlist_entry_is_rejected():
    with pytest.raises(ValueError):
        is_in_scope("http://localhost:5000/", ["localhost"])   # port nahi diya