import json

import pytest

from aegischain.approval import (
    ApprovalError,
    SQLiteNonceStore,
    create_approval_token,
    verify_and_consume_approval,
)


KEY = b"k" * 32
ACTION = "release.promote"
SCOPE = "assessment:demo-01"


def store(tmp_path):
    directory = tmp_path / "state"
    directory.mkdir(exist_ok=True)
    return SQLiteNonceStore(directory / "approvals.sqlite3")


def token(**overrides):
    args = {
        "key": KEY,
        "action": ACTION,
        "scope": SCOPE,
        "issued_at": 1_000,
        "expires_at": 1_120,
        "nonce": "a" * 64,
    }
    args.update(overrides)
    return create_approval_token(**args)


def verify(value, tmp_path, **overrides):
    args = {
        "key": KEY,
        "expected_action": ACTION,
        "expected_scope": SCOPE,
        "nonce_store": store(tmp_path),
        "now": 1_050,
    }
    args.update(overrides)
    return verify_and_consume_approval(value, **args)


def test_valid_token_is_verified_and_consumed(tmp_path):
    claims = verify(token(), tmp_path)
    assert claims.action == ACTION
    assert claims.scope == SCOPE


def test_replay_is_rejected_across_store_instances(tmp_path):
    value = token()
    verify(value, tmp_path)
    with pytest.raises(ApprovalError, match="already been consumed"):
        verify(value, tmp_path)


def test_wrong_action_or_scope_is_rejected_without_consuming(tmp_path):
    value = token()
    with pytest.raises(ApprovalError, match="does not match"):
        verify(value, tmp_path, expected_action="different.action")
    assert verify(value, tmp_path).nonce == "a" * 64


def test_tampered_claim_is_rejected(tmp_path):
    value = token()
    value["claims"]["scope"] = "assessment:other"
    with pytest.raises(ApprovalError, match="signature verification"):
        verify(value, tmp_path)


def test_expired_token_is_rejected(tmp_path):
    with pytest.raises(ApprovalError, match="expired"):
        verify(token(), tmp_path, now=1_120)


def test_future_token_is_rejected(tmp_path):
    value = token(issued_at=2_000, expires_at=2_100)
    with pytest.raises(ApprovalError, match="future"):
        verify(value, tmp_path, now=1_000)


def test_overlong_lifetime_is_rejected(tmp_path):
    with pytest.raises(ApprovalError, match="between 1 and 300"):
        token(expires_at=1_301)


def test_short_hmac_key_is_rejected():
    with pytest.raises(ApprovalError, match="at least 32 bytes"):
        create_approval_token(key=b"short", action=ACTION, scope=SCOPE)


def test_invalid_signature_is_rejected(tmp_path):
    value = token()
    value["signature"] = "0" * 64
    with pytest.raises(ApprovalError, match="signature verification"):
        verify(value, tmp_path)


def test_nonce_database_symlink_is_rejected(tmp_path):
    actual = tmp_path / "actual.sqlite3"
    actual.touch()
    link = tmp_path / "linked.sqlite3"
    link.symlink_to(actual)
    with pytest.raises(ApprovalError, match="must not be a symlink"):
        SQLiteNonceStore(link)


def test_envelope_rejects_extra_fields(tmp_path):
    value = token()
    value["unexpected"] = True
    with pytest.raises(ApprovalError, match="envelope"):
        verify(value, tmp_path)


def test_claims_reject_boolean_timestamp(tmp_path):
    value = token()
    value["claims"]["issued_at"] = True
    with pytest.raises(ApprovalError, match="integer Unix"):
        verify(value, tmp_path)


def test_nonce_store_allows_exactly_one_concurrent_consumer(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    nonce_store = store(tmp_path)
    nonce = "f" * 64
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(
            lambda _: nonce_store.consume(nonce, 1_120, now=1_050),
            range(8),
        ))
    assert results.count(True) == 1
    assert results.count(False) == 7
