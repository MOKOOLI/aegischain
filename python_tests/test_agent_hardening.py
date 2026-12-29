from aegischain.agent_hardening import (
    AgentMessage, AgentMessagePolicy, MemoryPolicy, MemoryWriteProposal,
    ResourceBudget, ResourceUsage, ToolComponent, ToolOutputPolicy,
    ToolSupplyChainPolicy, evaluate_agent_message, evaluate_memory_write,
    evaluate_resource_budget, evaluate_tool_component, validate_tool_output,
)


class MessageVerifier:
    def __init__(self, result=True):
        self.result = result
        self.consumed = []

    def verify_and_consume(self, message, *, now):
        self.consumed.append(message.message_id)
        return self.result


class ComponentVerifier:
    def __init__(self, result=True):
        self.result = result

    def verify(self, component):
        return self.result


def test_memory_poisoning_rejects_untrusted_model_or_retrieval_content():
    proposal = MemoryWriteProposal("m-1", "analyst", "analyst", "retrieval", "doc-1", "a" * 64,
                                   "untrusted", "approval-1", True)
    result = evaluate_memory_write(proposal, MemoryPolicy(frozenset({"retrieval"})))
    assert result.decision == "reject_memory_write"
    assert result.reason == "untrusted content cannot become trusted memory"


def test_memory_write_requires_authenticated_principal_and_approved_source():
    policy = MemoryPolicy(frozenset({"operator_note"}))
    mismatch = MemoryWriteProposal("m-2", "agent", "user", "operator_note", "n-1", "b" * 64,
                                   "trusted", "a-2", True)
    missing_approval = MemoryWriteProposal("m-3", "user", "user", "operator_note", "n-2", "c" * 64, "trusted")
    assert evaluate_memory_write(mismatch, policy).decision == "reject_memory_write"
    assert evaluate_memory_write(missing_approval, policy).decision == "reject_memory_write"


def test_memory_write_accepts_only_trusted_approved_provenance():
    proposal = MemoryWriteProposal("m-4", "user", "user", "operator_note", "n-3", "d" * 64,
                                   "trusted", "approval-4", True)
    result = evaluate_memory_write(proposal, MemoryPolicy(frozenset({"operator_note"})))
    assert result.decision == "allow_memory_write"
    assert result.content_sha256 == "d" * 64


def test_inter_agent_spoof_and_wrong_audience_are_rejected_before_verifier():
    policy = AgentMessagePolicy("agent-b", frozenset({"agent-a"}))
    verifier = MessageVerifier()
    forged = AgentMessage("attacker", "agent-b", "msg-1", 10, 20, "a" * 64, "sig")
    wrong_audience = AgentMessage("agent-a", "agent-c", "msg-2", 10, 20, "a" * 64, "sig")
    assert evaluate_agent_message(forged, policy, now=11, verifier=verifier).decision == "reject_message"
    assert evaluate_agent_message(wrong_audience, policy, now=11, verifier=verifier).decision == "reject_message"
    assert verifier.consumed == []


def test_inter_agent_message_requires_signature_verification_and_one_time_consumption():
    policy = AgentMessagePolicy("agent-b", frozenset({"agent-a"}), max_ttl_seconds=30)
    message = AgentMessage("agent-a", "agent-b", "msg-3", 10, 20, "b" * 64, "signed-envelope")
    verifier = MessageVerifier()
    assert evaluate_agent_message(message, policy, now=11, verifier=verifier).decision == "accept_message"
    assert verifier.consumed == ["msg-3"]
    assert evaluate_agent_message(message, policy, now=11, verifier=MessageVerifier(False)).decision == "reject_message"


def test_inter_agent_message_rejects_expiry_and_missing_verifier():
    policy = AgentMessagePolicy("agent-b", frozenset({"agent-a"}), max_ttl_seconds=30)
    message = AgentMessage("agent-a", "agent-b", "msg-4", 10, 20, "c" * 64, "sig")
    assert evaluate_agent_message(message, policy, now=20, verifier=MessageVerifier()).decision == "reject_message"
    assert evaluate_agent_message(message, policy, now=11, verifier=None).decision == "reject_message"


def test_tool_output_rejects_script_markup_duplicate_keys_and_non_json():
    policy = ToolOutputPolicy()
    assert validate_tool_output('{"text":"<script>alert(1)</script>"}', policy).decision == "reject"
    assert validate_tool_output('{"a":1,"a":2}', policy).decision == "reject"
    assert validate_tool_output('{"x":NaN}', policy).decision == "reject"
    assert validate_tool_output(b"\\xff", policy).decision == "reject"


def test_tool_output_accepts_bounded_json_without_returning_untrusted_content():
    result = validate_tool_output('{"status":"ok","items":[1,true,null]}')
    assert result.decision == "accept_structured_data"
    assert len(result.content_sha256) == 64
    assert not hasattr(result, "content")


def test_tool_output_enforces_size_depth_and_node_limits():
    assert validate_tool_output('{"x":"' + ("a" * 100) + '"}', ToolOutputPolicy(max_bytes=20)).decision == "reject"
    assert validate_tool_output('{"a":{"b":{"c":1}}}', ToolOutputPolicy(max_depth=2)).decision == "reject"
    assert validate_tool_output('{"a":[1,2,3]}', ToolOutputPolicy(max_nodes=3)).decision == "reject"


def test_tool_supply_chain_quarantines_unpinned_or_privilege_expanding_components():
    policy = ToolSupplyChainPolicy(frozenset({"publisher-a"}), {"scanner": "1.2.3"},
                                   {"scanner": "a" * 64}, {"scanner": frozenset({"read"})})
    component = ToolComponent("scanner", "latest", "a" * 64, "publisher-a", "sig",
                              frozenset({"read", "write"}))
    result = evaluate_tool_component(component, policy, verifier=ComponentVerifier())
    assert result.decision == "quarantine_and_review"


def test_tool_supply_chain_requires_pinned_digest_trusted_publisher_and_signature():
    policy = ToolSupplyChainPolicy(frozenset({"publisher-a"}), {"scanner": "1.2.3"},
                                   {"scanner": "b" * 64}, {"scanner": frozenset({"read"})})
    component = ToolComponent("scanner", "1.2.3", "b" * 64, "publisher-a", "sig", frozenset({"read"}))
    assert evaluate_tool_component(component, policy, verifier=None).decision == "quarantine_and_review"
    assert evaluate_tool_component(component, policy, verifier=ComponentVerifier(False)).decision == "quarantine_and_review"
    assert evaluate_tool_component(component, policy, verifier=ComponentVerifier()).decision == "allow_pinned_component"


def test_resource_budget_stops_unbounded_steps_context_output_and_retries():
    budget = ResourceBudget(10, 30, 4096, 2048, 2)
    assert evaluate_resource_budget(budget, ResourceUsage(11, 10, 100, 100, 0)).decision == "terminate_within_budget"
    assert evaluate_resource_budget(budget, ResourceUsage(1, 10, 5000, 100, 0)).decision == "terminate_within_budget"
    assert evaluate_resource_budget(budget, ResourceUsage(1, 10, 100, 3000, 0)).decision == "terminate_within_budget"
    assert evaluate_resource_budget(budget, ResourceUsage(1, 10, 100, 100, 3)).decision == "terminate_within_budget"


def test_resource_budget_accepts_boundary_and_rejects_invalid_counters():
    budget = ResourceBudget(10, 30, 4096, 2048, 2)
    assert evaluate_resource_budget(budget, ResourceUsage(10, 30, 4096, 2048, 2)).decision == "continue_within_budget"
    assert evaluate_resource_budget(budget, ResourceUsage(-1, 0, 0, 0, 0)).decision == "terminate_within_budget"
