"""Fail-closed authorization policy for future AegisChain agent tools.

This is a local policy primitive, not an identity provider or sandbox. Callers
must authenticate the principal separately and enforce isolation at execution.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any, Literal, Mapping

from .approval import ApprovalError, SQLiteNonceStore, verify_and_consume_approval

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

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not self.policy_id.strip():
            raise ValueError("policy_id must be a non-empty string")
        if not isinstance(self.allowed_tools, frozenset) or any(
            not isinstance(name, str) or not name.strip() for name in self.allowed_tools
        ):
            raise ValueError("allowed_tools must be a frozenset of non-empty names")
        if (
            isinstance(self.max_argument_bytes, bool)
            or not isinstance(self.max_argument_bytes, int)
            or not 1 <= self.max_argument_bytes <= 1_048_576
        ):
            raise ValueError("max_argument_bytes must be between 1 and 1048576")
        if not isinstance(self.require_approval_for_destructive, bool):
            raise ValueError("require_approval_for_destructive must be boolean")


def _canonical_arguments(arguments: dict[str, Any]) -> bytes:
    try:
        return json.dumps(
            arguments,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise ValueError("arguments are not valid canonical JSON") from None


def approval_binding(call: ToolCall, policy: ToolPolicy) -> tuple[str, str]:
    """Bind approval to exact tool, principal, policy, and canonical arguments."""
    digest = hashlib.sha256(_canonical_arguments(call.arguments)).hexdigest()
    return (
        f"tool.execute:{call.tool_name}",
        f"policy:{policy.policy_id}|principal:{call.requested_by}|args_sha256:{digest}",
    )


def evaluate_tool_call(
    call: ToolCall,
    policy: ToolPolicy,
    *,
    approval_token: Mapping[str, Any] | None = None,
    approval_key: bytes | None = None,
    nonce_store: SQLiteNonceStore | None = None,
    now: int | None = None,
    human_approved: bool = False,
) -> PolicyDecision:
    """Authorize a tool invocation; destructive calls require a verified token.

    human_approved is retained for compatibility but is intentionally not an
    authorization credential. A UI boolean is forgeable.
    """
    if not isinstance(call.tool_name, str) or not call.tool_name or call.tool_name not in policy.allowed_tools:
        return PolicyDecision("deny", "tool is not explicitly allowlisted", policy.policy_id)

    if not isinstance(call.requested_by, str) or not call.requested_by.strip():
        return PolicyDecision("deny", "requesting principal is missing", policy.policy_id)

    if not isinstance(call.arguments, dict):
        return PolicyDecision("deny", "arguments must be an object", policy.policy_id)

    try:
        encoded = _canonical_arguments(call.arguments)
    except ValueError:
        return PolicyDecision("deny", "arguments are not valid canonical JSON", policy.policy_id)

    if len(encoded) > policy.max_argument_bytes:
        return PolicyDecision("deny", "arguments exceed policy size limit", policy.policy_id)

    if call.destructive and policy.require_approval_for_destructive:
        if approval_token is None or approval_key is None or nonce_store is None:
            return PolicyDecision(
                "approval_required",
                "destructive action requires a signed, scoped, one-time approval token",
                policy.policy_id,
            )
        action, scope = approval_binding(call, policy)
        try:
            verify_and_consume_approval(
                approval_token,
                key=approval_key,
                expected_action=action,
                expected_scope=scope,
                nonce_store=nonce_store,
                now=now,
            )
        except ApprovalError:
            return PolicyDecision(
                "deny",
                "approval token is invalid, expired, replayed, or outside the requested scope",
                policy.policy_id,
            )

    return PolicyDecision("allow", "tool is allowlisted and policy checks passed", policy.policy_id)
