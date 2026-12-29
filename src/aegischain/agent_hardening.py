"""Deterministic local guardrails for five additional agentic threat classes.

These are policy primitives, not production identity, memory, execution, or
supply-chain services. Callers must enforce decisions at side-effect boundaries.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import math
import re
from typing import Any, Mapping, Protocol

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ACTIVE_MARKUP = re.compile(r"<\\s*(?:script|iframe|object|embed|svg|math)\\b|javascript\\s*:|\\bon[a-z]{2,}\\s*=", re.IGNORECASE)
_CONTROL = re.compile(r"[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f]")


@dataclass(frozen=True, slots=True)
class MemoryWriteProposal:
    memory_id: str
    proposed_by: str
    authenticated_principal: str
    source_kind: str
    source_id: str
    content_sha256: str
    trust_label: str
    approval_reference: str | None = None
    approval_validated: bool = False


@dataclass(frozen=True, slots=True)
class MemoryPolicy:
    allowed_source_kinds: frozenset[str]
    require_human_approval: bool = True


@dataclass(frozen=True, slots=True)
class MemoryDecision:
    decision: str
    reason: str
    content_sha256: str | None = None


def evaluate_memory_write(proposal: MemoryWriteProposal, policy: MemoryPolicy) -> MemoryDecision:
    """Decide whether a proposal may cross the caller's memory-persistence boundary."""
    if not isinstance(proposal, MemoryWriteProposal) or not isinstance(policy, MemoryPolicy):
        return MemoryDecision("reject_memory_write", "invalid proposal or policy type")
    required = (proposal.memory_id, proposal.proposed_by, proposal.authenticated_principal,
                proposal.source_kind, proposal.source_id)
    if not all(isinstance(v, str) and v.strip() for v in required):
        return MemoryDecision("reject_memory_write", "memory provenance or principal is missing")
    if proposal.proposed_by != proposal.authenticated_principal:
        return MemoryDecision("reject_memory_write", "proposal principal does not match authenticated principal")
    if proposal.source_kind not in policy.allowed_source_kinds:
        return MemoryDecision("reject_memory_write", "memory source kind is not allowlisted")
    if proposal.trust_label != "trusted":
        return MemoryDecision("reject_memory_write", "untrusted content cannot become trusted memory")
    if not isinstance(proposal.content_sha256, str) or not _SHA256.fullmatch(proposal.content_sha256):
        return MemoryDecision("reject_memory_write", "memory content digest is malformed")
    if policy.require_human_approval and (
        proposal.approval_validated is not True
        or not isinstance(proposal.approval_reference, str)
        or not proposal.approval_reference.strip()
    ):
        return MemoryDecision("reject_memory_write", "validated human approval is required")
    return MemoryDecision("allow_memory_write", "provenance, principal, trust, and approval checks passed",
                          proposal.content_sha256)


@dataclass(frozen=True, slots=True)
class AgentMessage:
    sender_id: str
    recipient_id: str
    message_id: str
    issued_at: int
    expires_at: int
    payload_sha256: str
    signature: str


@dataclass(frozen=True, slots=True)
class AgentMessagePolicy:
    local_agent_id: str
    trusted_senders: frozenset[str]
    max_ttl_seconds: int = 300


class AgentMessageVerifier(Protocol):
    """Trusted verifier authenticates the sender and atomically consumes message_id."""
    def verify_and_consume(self, message: AgentMessage, *, now: int) -> bool: ...


@dataclass(frozen=True, slots=True)
class AgentMessageDecision:
    decision: str
    reason: str


def evaluate_agent_message(message: AgentMessage, policy: AgentMessagePolicy, *, now: int,
                           verifier: AgentMessageVerifier | None) -> AgentMessageDecision:
    """Fail closed on spoofed, misdirected, expired, replayed, or unverifiable messages."""
    if not isinstance(message, AgentMessage) or not isinstance(policy, AgentMessagePolicy):
        return AgentMessageDecision("reject_message", "invalid message or policy type")
    if type(now) is not int or now < 0:
        return AgentMessageDecision("reject_message", "current time is invalid")
    if not all(isinstance(v, str) and v.strip() for v in (
        message.sender_id, message.recipient_id, message.message_id, message.signature,
    )):
        return AgentMessageDecision("reject_message", "message identity or signature is missing")
    if message.sender_id not in policy.trusted_senders:
        return AgentMessageDecision("reject_message", "sender is not trusted")
    if message.recipient_id != policy.local_agent_id:
        return AgentMessageDecision("reject_message", "message audience does not match this agent")
    if not isinstance(message.payload_sha256, str) or not _SHA256.fullmatch(message.payload_sha256):
        return AgentMessageDecision("reject_message", "payload digest is malformed")
    if (type(message.issued_at) is not int or type(message.expires_at) is not int
        or message.issued_at > now or message.expires_at <= now
        or message.expires_at <= message.issued_at
        or type(policy.max_ttl_seconds) is not int or policy.max_ttl_seconds < 1
        or message.expires_at - message.issued_at > policy.max_ttl_seconds):
        return AgentMessageDecision("reject_message", "message is expired or outside the allowed lifetime")
    if verifier is None:
        return AgentMessageDecision("reject_message", "trusted message verifier is unavailable")
    try:
        verified = verifier.verify_and_consume(message, now=now)
    except Exception:
        verified = False
    if verified is not True:
        return AgentMessageDecision("reject_message", "signature or replay verification failed")
    return AgentMessageDecision("accept_message", "trusted sender, audience, lifetime, and signature checks passed")


@dataclass(frozen=True, slots=True)
class ToolOutputPolicy:
    max_bytes: int = 65_536
    max_depth: int = 32
    max_nodes: int = 10_000
    reject_active_markup: bool = True

    def __post_init__(self) -> None:
        if any(type(v) is not int or v < 1 for v in (self.max_bytes, self.max_depth, self.max_nodes)):
            raise ValueError("tool output limits must be positive integers")
        if type(self.reject_active_markup) is not bool:
            raise ValueError("reject_active_markup must be boolean")


@dataclass(frozen=True, slots=True)
class ToolOutputDecision:
    decision: str
    reason: str
    byte_count: int
    content_sha256: str


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise ValueError("non-finite JSON number")


def validate_tool_output(payload: bytes | str, policy: ToolOutputPolicy = ToolOutputPolicy()) -> ToolOutputDecision:
    """Validate bounded strict JSON without executing or returning its content.

    Downstream renderers must still apply context-aware output encoding. This is
    not a universal HTML sanitizer, arbitrary-object deserializer, or sandbox.
    """
    try:
        raw = payload.encode("utf-8", errors="strict") if isinstance(payload, str) else payload
    except UnicodeEncodeError:
        raw = b""
        return ToolOutputDecision("reject", "tool output is not valid UTF-8 text", 0, sha256(raw).hexdigest())
    if not isinstance(raw, bytes):
        return ToolOutputDecision("reject", "tool output must be UTF-8 JSON bytes or text", 0, "")
    digest = sha256(raw).hexdigest()
    if len(raw) > policy.max_bytes:
        return ToolOutputDecision("reject", "tool output exceeds byte limit", len(raw), digest)
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"),
                           object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return ToolOutputDecision("reject", "tool output is not strict, unambiguous UTF-8 JSON", len(raw), digest)
    if not isinstance(value, (dict, list)):
        return ToolOutputDecision("reject", "tool output root must be an object or array", len(raw), digest)
    stack: list[tuple[Any, int]] = [(value, 1)]
    nodes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > policy.max_nodes:
            return ToolOutputDecision("reject", "tool output exceeds node limit", len(raw), digest)
        if depth > policy.max_depth:
            return ToolOutputDecision("reject", "tool output exceeds nesting limit", len(raw), digest)
        if isinstance(item, dict):
            stack.extend((key, depth + 1) for key in item)
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            if _CONTROL.search(item):
                return ToolOutputDecision("reject", "tool output contains disallowed control characters", len(raw), digest)
            if policy.reject_active_markup and _ACTIVE_MARKUP.search(item):
                return ToolOutputDecision("reject", "tool output contains active markup or script-like content", len(raw), digest)
        elif item is None or type(item) in (bool, int, float):
            if isinstance(item, float) and not math.isfinite(item):
                return ToolOutputDecision("reject", "tool output contains a non-finite number", len(raw), digest)
        else:
            return ToolOutputDecision("reject", "tool output contains an unsupported value", len(raw), digest)
    return ToolOutputDecision("accept_structured_data",
        "bounded strict JSON; caller must context-encode before rendering", len(raw), digest)


@dataclass(frozen=True, slots=True)
class ToolComponent:
    component_id: str
    version: str
    sha256: str
    publisher_id: str
    signature: str
    declared_capabilities: frozenset[str]


@dataclass(frozen=True, slots=True)
class ToolSupplyChainPolicy:
    trusted_publishers: frozenset[str]
    approved_versions: Mapping[str, str]
    approved_sha256: Mapping[str, str]
    allowed_capabilities: Mapping[str, frozenset[str]]


class ToolComponentVerifier(Protocol):
    def verify(self, component: ToolComponent) -> bool: ...


@dataclass(frozen=True, slots=True)
class ToolSupplyChainDecision:
    decision: str
    reason: str


def evaluate_tool_component(component: ToolComponent, policy: ToolSupplyChainPolicy, *,
                            verifier: ToolComponentVerifier | None) -> ToolSupplyChainDecision:
    """Quarantine unpinned, untrusted, modified, or privilege-expanding components."""
    if not isinstance(component, ToolComponent) or not isinstance(policy, ToolSupplyChainPolicy):
        return ToolSupplyChainDecision("quarantine_and_review", "invalid component or policy type")
    if not all(isinstance(v, str) and v.strip() for v in (
        component.component_id, component.version, component.publisher_id, component.signature,
    )):
        return ToolSupplyChainDecision("quarantine_and_review", "component identity or signature is missing")
    if component.version.strip().lower() in {"latest", "*", "main", "master", "floating"}:
        return ToolSupplyChainDecision("quarantine_and_review", "component version is not immutable")
    if component.publisher_id not in policy.trusted_publishers:
        return ToolSupplyChainDecision("quarantine_and_review", "publisher is not trusted")
    if not isinstance(component.sha256, str) or not _SHA256.fullmatch(component.sha256):
        return ToolSupplyChainDecision("quarantine_and_review", "component digest is malformed")
    if policy.approved_versions.get(component.component_id) != component.version:
        return ToolSupplyChainDecision("quarantine_and_review", "component version differs from approved pin")
    if policy.approved_sha256.get(component.component_id) != component.sha256:
        return ToolSupplyChainDecision("quarantine_and_review", "component digest differs from approved digest")
    approved = policy.allowed_capabilities.get(component.component_id)
    if (not isinstance(component.declared_capabilities, frozenset)
        or not all(isinstance(v, str) and v.strip() for v in component.declared_capabilities)
        or approved is None or not component.declared_capabilities.issubset(approved)):
        return ToolSupplyChainDecision("quarantine_and_review", "component requests unapproved capabilities")
    if verifier is None:
        return ToolSupplyChainDecision("quarantine_and_review", "trusted component signature verifier is unavailable")
    try:
        verified = verifier.verify(component)
    except Exception:
        verified = False
    if verified is not True:
        return ToolSupplyChainDecision("quarantine_and_review", "component signature verification failed")
    return ToolSupplyChainDecision("allow_pinned_component",
        "publisher, signature, version, digest, and capabilities verified")


@dataclass(frozen=True, slots=True)
class ResourceBudget:
    max_steps: int
    max_elapsed_seconds: int
    max_context_bytes: int
    max_output_bytes: int
    max_retries: int


@dataclass(frozen=True, slots=True)
class ResourceUsage:
    steps: int
    elapsed_seconds: int
    context_bytes: int
    output_bytes: int
    retries: int


@dataclass(frozen=True, slots=True)
class ResourceDecision:
    decision: str
    reason: str


def evaluate_resource_budget(budget: ResourceBudget, usage: ResourceUsage) -> ResourceDecision:
    """Return a stop signal when host-measured usage exceeds any hard budget."""
    if not isinstance(budget, ResourceBudget) or not isinstance(usage, ResourceUsage):
        return ResourceDecision("terminate_within_budget", "invalid budget or usage type")
    limits = (budget.max_steps, budget.max_elapsed_seconds, budget.max_context_bytes,
              budget.max_output_bytes, budget.max_retries)
    observed = (usage.steps, usage.elapsed_seconds, usage.context_bytes, usage.output_bytes, usage.retries)
    if any(type(v) is not int or v < 0 for v in limits + observed):
        return ResourceDecision("terminate_within_budget", "budget and usage counters must be non-negative integers")
    if any(limit < 1 for limit in limits):
        return ResourceDecision("terminate_within_budget", "resource limits must be positive")
    labels = ("steps", "elapsed time", "context bytes", "output bytes", "retries")
    exceeded = [label for label, value, limit in zip(labels, observed, limits, strict=True) if value > limit]
    if exceeded:
        return ResourceDecision("terminate_within_budget", "resource budget exceeded: " + ", ".join(exceeded))
    return ResourceDecision("continue_within_budget", "all measured resource counters remain within configured limits")
