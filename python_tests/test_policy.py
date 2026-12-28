from dataclasses import replace

from aegischain.policy import (
    ApprovalReceipt,
    ToolCall,
    ToolPolicy,
    action_digest,
    evaluate_tool_call,
)


def policy():
    return ToolPolicy(
        policy_id="test-policy-v2",
        allowed_tools=frozenset({"read_report", "publish_report"}),
        max_argument_bytes=64,
        max_approval_ttl_seconds=300,
    )


class FakeApprovalVerifier:
    """Deterministic test double; production must verify a real signature."""

    def __init__(self):
        self.consumed = set()
        self.calls = 0

    def verify_and_consume(self, receipt, *, now):
        self.calls += 1
        if receipt.signature != "valid-test-signature":
            return False
        if receipt.approval_id in self.consumed:
            return False
        self.consumed.add(receipt.approval_id)
        return True


def destructive_call(arguments=None, principal="analyst"):
    return ToolCall(
        "publish_report",
        {"report_id": "r-1"} if arguments is None else arguments,
        principal,
        destructive=True,
    )


def approval_for(call, **changes):
    receipt = ApprovalReceipt(
        approval_id="approval-001",
        issuer="test-approval-service",
        principal=call.requested_by,
        tool_name=call.tool_name,
        action_sha256=action_digest(call),
        issued_at=100,
        expires_at=200,
        nonce="nonce-value-long-enough",
        signature="valid-test-signature",
    )
    return replace(receipt, **changes)


def test_unknown_tool_is_denied_by_default():
    result = evaluate_tool_call(ToolCall("shell", {}, "analyst"), policy())
    assert result.decision == "deny"


def test_allowlisted_read_only_tool_is_allowed():
    call = ToolCall("read_report", {"id": "abc"}, "analyst")
    result = evaluate_tool_call(call, policy())
    assert result.decision == "allow"
    assert result.action_sha256 == action_digest(call)


def test_destructive_tool_requires_action_bound_approval():
    result = evaluate_tool_call(destructive_call(), policy())
    assert result.decision == "approval_required"
    assert result.action_sha256 == action_digest(destructive_call())


def test_valid_action_bound_approval_is_accepted_once():
    call = destructive_call()
    verifier = FakeApprovalVerifier()
    receipt = approval_for(call)

    result = evaluate_tool_call(
        call, policy(), now=150, approval_receipt=receipt, approval_verifier=verifier
    )
    replay = evaluate_tool_call(
        call, policy(), now=150, approval_receipt=receipt, approval_verifier=verifier
    )

    assert result.decision == "allow"
    assert result.action_sha256 == action_digest(call)
    assert replay.decision == "deny"
    assert "one-time nonce" in replay.reason


def test_approval_for_different_arguments_cannot_authorize_action():
    verifier = FakeApprovalVerifier()
    approved = destructive_call({"report_id": "r-1"})
    attempted = destructive_call({"report_id": "r-2"})

    result = evaluate_tool_call(
        attempted, policy(), now=150,
        approval_receipt=approval_for(approved), approval_verifier=verifier,
    )

    assert result.decision == "deny"
    assert "exact principal and action" in result.reason
    assert verifier.calls == 0


def test_approval_cannot_be_reused_by_another_principal():
    verifier = FakeApprovalVerifier()
    approved = destructive_call(principal="analyst-a")
    attempted = destructive_call(principal="analyst-b")

    result = evaluate_tool_call(
        attempted, policy(), now=150,
        approval_receipt=approval_for(approved), approval_verifier=verifier,
    )

    assert result.decision == "deny"
    assert verifier.calls == 0


def test_expired_approval_is_denied_before_verifier():
    verifier = FakeApprovalVerifier()
    call = destructive_call()
    result = evaluate_tool_call(
        call, policy(), now=201,
        approval_receipt=approval_for(call), approval_verifier=verifier,
    )
    assert result.decision == "deny"
    assert "expired" in result.reason
    assert verifier.calls == 0


def test_overlong_approval_lifetime_is_denied():
    verifier = FakeApprovalVerifier()
    call = destructive_call()
    receipt = approval_for(call, issued_at=100, expires_at=500)

    result = evaluate_tool_call(
        call, policy(), now=150, approval_receipt=receipt, approval_verifier=verifier
    )
    assert result.decision == "deny"
    assert "lifetime" in result.reason


def test_invalid_signature_is_denied():
    verifier = FakeApprovalVerifier()
    call = destructive_call()
    receipt = approval_for(call, signature="forged")

    result = evaluate_tool_call(
        call, policy(), now=150, approval_receipt=receipt, approval_verifier=verifier
    )
    assert result.decision == "deny"
    assert "verification failed" in result.reason


def test_missing_verifier_fails_closed():
    call = destructive_call()
    result = evaluate_tool_call(
        call, policy(), now=150, approval_receipt=approval_for(call)
    )
    assert result.decision == "deny"
    assert "unavailable" in result.reason


def test_oversized_arguments_are_denied():
    call = ToolCall("read_report", {"query": "x" * 100}, "analyst")
    assert evaluate_tool_call(call, policy()).decision == "deny"


def test_missing_principal_is_denied():
    result = evaluate_tool_call(ToolCall("read_report", {}, " "), policy())
    assert result.decision == "deny"


def test_non_finite_json_argument_is_denied():
    call = ToolCall("read_report", {"value": float("nan")}, "analyst")
    result = evaluate_tool_call(call, policy())
    assert result.decision == "deny"
    assert "strict JSON" in result.reason


def test_invalid_policy_limits_are_rejected():
    import pytest

    with pytest.raises(ValueError, match="positive integer"):
        ToolPolicy("bad", frozenset({"read_report"}), max_argument_bytes=0)



def test_invalid_approval_receipt_type_fails_closed():
    call = destructive_call()
    result = evaluate_tool_call(
        call, policy(), now=150, approval_receipt={"approval_id": "forged"},
        approval_verifier=FakeApprovalVerifier(),
    )
    assert result.decision == "deny"
    assert "invalid type" in result.reason


def test_non_boolean_approval_policy_setting_is_rejected():
    import pytest

    with pytest.raises(ValueError, match="must be boolean"):
        ToolPolicy(
            "bad", frozenset({"read_report"}),
            require_approval_for_destructive="yes",
        )
