from aegischain.approval import SQLiteNonceStore, create_approval_token
from aegischain.policy import (
    ToolCall,
    ToolPolicy,
    approval_binding,
    evaluate_tool_call,
)


KEY = b"p" * 32


def policy():
    return ToolPolicy(
        policy_id="test-policy-v1",
        allowed_tools=frozenset({"read_report", "publish_report"}),
        max_argument_bytes=64,
    )


def destructive_call(report_id="r-1"):
    return ToolCall("publish_report", {"report_id": report_id}, "analyst", destructive=True)


def approval_for(call, policy_value, nonce):
    action, scope = approval_binding(call, policy_value)
    return create_approval_token(
        key=KEY,
        action=action,
        scope=scope,
        issued_at=1_000,
        expires_at=1_120,
        nonce=nonce,
    )


def nonce_store(tmp_path):
    directory = tmp_path / "state"
    directory.mkdir(exist_ok=True)
    return SQLiteNonceStore(directory / "approvals.sqlite3")


def test_unknown_tool_is_denied_by_default():
    result = evaluate_tool_call(ToolCall("shell", {}, "analyst"), policy())
    assert result.decision == "deny"


def test_allowlisted_read_only_tool_is_allowed():
    result = evaluate_tool_call(ToolCall("read_report", {"id": "abc"}, "analyst"), policy())
    assert result.decision == "allow"


def test_destructive_tool_requires_signed_approval():
    call = destructive_call()
    assert evaluate_tool_call(call, policy()).decision == "approval_required"
    assert evaluate_tool_call(call, policy(), human_approved=True).decision == "approval_required"


def test_valid_scoped_approval_allows_destructive_tool(tmp_path):
    policy_value = policy()
    call = destructive_call()
    result = evaluate_tool_call(
        call,
        policy_value,
        approval_token=approval_for(call, policy_value, "b" * 64),
        approval_key=KEY,
        nonce_store=nonce_store(tmp_path),
        now=1_050,
    )
    assert result.decision == "allow"


def test_approval_cannot_be_replayed(tmp_path):
    policy_value = policy()
    call = destructive_call()
    value = approval_for(call, policy_value, "c" * 64)
    store = nonce_store(tmp_path)
    kwargs = {
        "approval_token": value,
        "approval_key": KEY,
        "nonce_store": store,
        "now": 1_050,
    }
    assert evaluate_tool_call(call, policy_value, **kwargs).decision == "allow"
    assert evaluate_tool_call(call, policy_value, **kwargs).decision == "deny"


def test_approval_is_bound_to_exact_tool_and_principal(tmp_path):
    policy_value = policy()
    call = destructive_call()
    value = approval_for(call, policy_value, "d" * 64)
    other_principal = ToolCall("publish_report", {"report_id": "r-1"}, "other", destructive=True)
    result = evaluate_tool_call(
        other_principal,
        policy_value,
        approval_token=value,
        approval_key=KEY,
        nonce_store=nonce_store(tmp_path),
        now=1_050,
    )
    assert result.decision == "deny"


def test_approval_is_bound_to_exact_arguments(tmp_path):
    policy_value = policy()
    approved = destructive_call("report-approved")
    changed = destructive_call("report-other")
    value = approval_for(approved, policy_value, "e" * 64)
    result = evaluate_tool_call(
        changed,
        policy_value,
        approval_token=value,
        approval_key=KEY,
        nonce_store=nonce_store(tmp_path),
        now=1_050,
    )
    assert result.decision == "deny"


def test_non_finite_json_numbers_are_rejected():
    call = ToolCall("read_report", {"score": float("nan")}, "analyst")
    assert evaluate_tool_call(call, policy()).decision == "deny"


def test_invalid_policy_bounds_are_rejected():
    import pytest

    with pytest.raises(ValueError):
        ToolPolicy("bad", frozenset({"read"}), max_argument_bytes=0)


def test_oversized_arguments_are_denied():
    call = ToolCall("read_report", {"query": "x" * 100}, "analyst")
    result = evaluate_tool_call(call, policy())
    assert result.decision == "deny"


def test_missing_principal_is_denied():
    result = evaluate_tool_call(ToolCall("read_report", {}, " "), policy())
    assert result.decision == "deny"
