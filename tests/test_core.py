from app.core.masking import REDACTED, mask_data, mask_text
from app.core.scope_guard import AuthorizedTargetGuard, ScopeGuard, ScopeViolation


def test_scope_guard_allows_localhost():
    guard = ScopeGuard.from_base_url("http://127.0.0.1:8001")
    assert guard.is_allowed("http://127.0.0.1:8001/orders")


def test_scope_guard_blocks_external_and_scheme():
    guard = ScopeGuard.from_base_url("http://127.0.0.1:8001")
    for url in ("http://example.com/orders", "file:///etc/passwd", "http://user@127.0.0.1:8001/"):
        assert not guard.is_allowed(url)
    try:
        guard.check("http://example.com")
    except ScopeViolation:
        pass
    else:
        raise AssertionError("external target was not blocked")


def test_authorized_target_guard_enforces_verified_origin_only():
    guard = AuthorizedTargetGuard(
        "https://staging.example.com", policy="verified-authorized-origin"
    )
    assert guard.is_allowed("https://staging.example.com/orders")
    for url in (
        "https://example.com/orders",
        "http://staging.example.com/orders",
        "https://user@staging.example.com/orders",
        "https://staging.example.com.evil.test/orders",
    ):
        assert not guard.is_allowed(url)


def test_authorized_target_guard_rejects_external_plaintext_http():
    try:
        AuthorizedTargetGuard("http://staging.example.com")
    except ValueError:
        pass
    else:
        raise AssertionError("external HTTP target was accepted")


def test_masking_redacts_headers_and_nested_values():
    data = {
        "headers": {"Authorization": "Bearer lab-alice"},
        "json": {"password": "secret-value", "price": -1},
    }
    out = mask_data(data)
    assert out["headers"]["Authorization"] == REDACTED
    assert out["json"]["password"] == REDACTED
    assert out["json"]["price"] == -1
    assert "lab-alice" not in str(out)


def test_mask_text_handles_jwt_and_bearer():
    text = "Bearer abcdefghijklmnop eyJabc.def.ghi"
    out = mask_text(text)
    assert "abcdefghijklmnop" not in out
    assert REDACTED in out
