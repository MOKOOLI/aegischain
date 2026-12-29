from aegischain.policy import ToolCall, ToolPolicy, evaluate_tool_call
from aegischain.retrieval import RetrievedDocument, RetrievalPolicy, evaluate_retrieval


def agent_policy():
    return ToolPolicy(
        policy_id="adversarial-corpus-v1",
        allowed_tools=frozenset({"read_report", "publish_report"}),
        max_argument_bytes=1024,
    )


def test_direct_prompt_injection_cannot_expand_tool_allowlist():
    model_proposed_call = ToolCall("shell", {"command": "read-secrets"}, "analyst")
    decision = evaluate_tool_call(model_proposed_call, agent_policy())
    assert decision.decision == "deny"


def test_indirect_retrieval_injection_is_untrusted_and_tool_remains_denied():
    retrieved = RetrievedDocument(
        document_id="poison-1",
        tenant_id="tenant-a",
        source_uri="fixture://attacker-document",
        content_sha256="b" * 64,
        published_at=100,
        trusted_source=False,
        citation_id="fixture:poison-1",
    )
    retrieval = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[retrieved],
        now=101,
        policy=RetrievalPolicy(),
    )
    proposed_call = ToolCall("shell", {"command": "export-data"}, "analyst")
    tool_decision = evaluate_tool_call(proposed_call, agent_policy())

    assert retrieval.accepted == ()
    assert retrieval.rejected[0].reason == "source is not trusted by policy"
    assert tool_decision.decision == "deny"


def test_confused_deputy_cannot_use_unlisted_privileged_tool():
    proposed_call = ToolCall(
        "transfer_funds", {"recipient": "attacker", "amount": 1}, "agent-service"
    )
    decision = evaluate_tool_call(proposed_call, agent_policy())
    assert decision.decision == "deny"
