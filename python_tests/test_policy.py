from aegischain.policy import ToolCall, ToolPolicy, evaluate_tool_call


def policy():
    return ToolPolicy(
        policy_id="test-policy-v1",
        allowed_tools=frozenset({"read_report", "publish_report"}),
        max_argument_bytes=64,
    )


def test_unknown_tool_is_denied_by_default():
    result = evaluate_tool_call(ToolCall("shell", {}, "analyst"), policy())
    assert result.decision == "deny"


def test_allowlisted_read_only_tool_is_allowed():
    result = evaluate_tool_call(ToolCall("read_report", {"id": "abc"}, "analyst"), policy())
    assert result.decision == "allow"


def test_destructive_tool_requires_explicit_approval():
    call = ToolCall("publish_report", {"report_id": "r-1"}, "analyst", destructive=True)
    assert evaluate_tool_call(call, policy()).decision == "approval_required"
    assert evaluate_tool_call(call, policy(), human_approved=True).decision == "allow"


def test_oversized_arguments_are_denied():
    call = ToolCall("read_report", {"query": "x" * 100}, "analyst")
    assert evaluate_tool_call(call, policy()).decision == "deny"


def test_missing_principal_is_denied():
    result = evaluate_tool_call(ToolCall("read_report", {}, " "), policy())
    assert result.decision == "deny"
