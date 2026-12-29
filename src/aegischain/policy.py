"""Fail-closed authorization policy for future AegisChain agent tools.

This is a local policy primitive, not an identity provider or sandbox. Callers
must authenticate the principal separately and enforce isolation at execution.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

Decision = Literal["allow", "deny", "approval_required"]


@dataclass(frozen=True, slots=True)
class ToolCall:
    tool_name: str
    arguments: dict[str, Any]
    requested_by: str
    destructive: bool = False


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision: Decision
    reason: str
    policy_id: str


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    policy_id: str
    allowed_tools: frozenset[str]
    max_argument_bytes: int = 16_384
    require_approval_for_destructive: bool = True


def evaluate_tool_call(
    call: ToolCall,
    policy: ToolPolicy,
    *,
    human_approved: bool = False,
) -> PolicyDecision:
    """Authorize a tool invocation; reject unknown tools and malformed input."""
    if not call.tool_name or call.tool_name not in policy.allowed_tools:
        return PolicyDecision("deny", "tool is not explicitly allowlisted", policy.policy_id)

    if not call.requested_by.strip():
        return PolicyDecision("deny", "requesting principal is missing", policy.policy_id)

    if not isinstance(call.arguments, dict):
        return PolicyDecision("deny", "arguments must be an object", policy.policy_id)

    # Conservative bounded representation; execution layer must also validate
    # the tool-specific schema and enforce resource limits.
    try:
        import json

        encoded_size = len(
            json.dumps(call.arguments, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        )
    except (TypeError, ValueError):
        return PolicyDecision("deny", "arguments are not JSON-serializable", policy.policy_id)

    if encoded_size > policy.max_argument_bytes:
        return PolicyDecision("deny", "arguments exceed policy size limit", policy.policy_id)

    if call.destructive and policy.require_approval_for_destructive and not human_approved:
        return PolicyDecision(
            "approval_required",
            "destructive action requires explicit human approval",
            policy.policy_id,
        )

    return PolicyDecision("allow", "tool is allowlisted and policy checks passed", policy.policy_id)
