"""Fail-closed tool authorization with action-bound, one-time approval receipts.

This is a policy primitive, not an identity provider, signature verifier, or
execution sandbox. Production callers must inject an authenticated verifier
that verifies the approval signature and atomically consumes its nonce.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Any, Literal, Protocol

Decision = Literal["allow", "deny", "approval_required"]


@dataclass(frozen=True, slots=True)
class ToolCall:
    tool_name: str
    arguments: dict[str, Any]
    requested_by: str
    destructive: bool = False


@dataclass(frozen=True, slots=True)
class ApprovalReceipt:
    approval_id: str
    issuer: str
    principal: str
    tool_name: str
    action_sha256: str
    issued_at: int
    expires_at: int
    nonce: str
    signature: str


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision: Decision
    reason: str
    policy_id: str
    action_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    policy_id: str
    allowed_tools: frozenset[str]
    max_argument_bytes: int = 16_384
    require_approval_for_destructive: bool = True
    max_approval_ttl_seconds: int = 600

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not self.policy_id.strip():
            raise ValueError("policy_id must be a non-empty string")
        if not isinstance(self.allowed_tools, frozenset) or not all(
            isinstance(tool, str) and tool.strip() for tool in self.allowed_tools
        ):
            raise ValueError("allowed_tools must be a frozenset of non-empty strings")
        if type(self.max_argument_bytes) is not int or self.max_argument_bytes < 1:
            raise ValueError("max_argument_bytes must be a positive integer")
        if type(self.max_approval_ttl_seconds) is not int or self.max_approval_ttl_seconds < 1:
            raise ValueError("max_approval_ttl_seconds must be a positive integer")
        if type(self.require_approval_for_destructive) is not bool:
            raise ValueError("require_approval_for_destructive must be boolean")


class ApprovalVerifier(Protocol):
    """Trusted integration boundary for signed approvals and one-time nonce use."""

    def verify_and_consume(self, receipt: ApprovalReceipt, *, now: int) -> bool:
        """Verify issuer/signature and atomically consume receipt nonce/approval ID."""
        ...


def action_digest(call: ToolCall) -> str:
    """Hash the exact principal, tool, arguments, and action classification."""
    payload = {
        "principal": call.requested_by,
        "tool": call.tool_name,
        "arguments": call.arguments,
        "destructive": call.destructive,
    }
    encoded = json.dumps(
        payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return sha256(encoded).hexdigest()


def _deny(reason: str, policy: ToolPolicy, digest: str | None = None) -> PolicyDecision:
    return PolicyDecision("deny", reason, policy.policy_id, digest)


def evaluate_tool_call(
    call: ToolCall,
    policy: ToolPolicy,
    *,
    now: int | None = None,
    approval_receipt: ApprovalReceipt | None = None,
    approval_verifier: ApprovalVerifier | None = None,
) -> PolicyDecision:
    """Authorize a tool call; model output never grants authority."""
    if not isinstance(call, ToolCall):
        return _deny("tool call has an invalid type", policy)
    if not isinstance(call.tool_name, str) or not call.tool_name.strip():
        return _deny("tool name is missing", policy)
    if call.tool_name not in policy.allowed_tools:
        return _deny("tool is not explicitly allowlisted", policy)
    if not isinstance(call.requested_by, str) or not call.requested_by.strip():
        return _deny("requesting principal is missing", policy)
    if not isinstance(call.arguments, dict):
        return _deny("arguments must be an object", policy)
    if type(call.destructive) is not bool:
        return _deny("destructive flag must be boolean", policy)

    try:
        encoded = json.dumps(
            call.arguments, ensure_ascii=True, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        digest = action_digest(call)
    except (TypeError, ValueError):
        return _deny("arguments are not strict JSON-serializable", policy)

    if len(encoded) > policy.max_argument_bytes:
        return _deny("arguments exceed policy size limit", policy, digest)

    if call.destructive and policy.require_approval_for_destructive:
        if approval_receipt is None:
            return PolicyDecision(
                "approval_required",
                "destructive action requires an action-bound human approval",
                policy.policy_id,
                digest,
            )
        if type(now) is not int or now < 0:
            return _deny("current time is required to validate approval", policy, digest)
        if not isinstance(approval_receipt, ApprovalReceipt):
            return _deny("approval receipt has an invalid type", policy, digest)
        receipt = approval_receipt
        receipt_strings = (
            receipt.approval_id, receipt.issuer, receipt.principal, receipt.tool_name,
            receipt.action_sha256, receipt.nonce, receipt.signature,
        )
        if not all(isinstance(value, str) and value.strip() for value in receipt_strings):
            return _deny("approval receipt is incomplete", policy, digest)
        if not re.fullmatch(r"[0-9a-f]{64}", receipt.action_sha256):
            return _deny("approval action digest is malformed", policy, digest)
        if (
            receipt.principal != call.requested_by
            or receipt.tool_name != call.tool_name
            or receipt.action_sha256 != digest
        ):
            return _deny("approval is not bound to this exact principal and action", policy, digest)
        if (
            type(receipt.issued_at) is not int
            or type(receipt.expires_at) is not int
            or receipt.issued_at > now
            or receipt.expires_at <= now
            or receipt.expires_at <= receipt.issued_at
            or receipt.expires_at - receipt.issued_at > policy.max_approval_ttl_seconds
        ):
            return _deny("approval is expired or outside the allowed lifetime", policy, digest)
        if approval_verifier is None:
            return _deny("approval verifier is unavailable", policy, digest)
        try:
            verified = approval_verifier.verify_and_consume(receipt, now=now)
        except Exception:
            verified = False
        if verified is not True:
            return _deny("approval signature or one-time nonce verification failed", policy, digest)

    return PolicyDecision(
        "allow",
        "tool is allowlisted and deterministic policy checks passed",
        policy.policy_id,
        digest,
    )
