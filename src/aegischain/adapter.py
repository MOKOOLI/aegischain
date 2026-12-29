"""Shared, fail-closed contract for domain security adapters.

Adapters are read-only by default. Implementations must not perform network
scanning, mutate targets, sign transactions, or execute untrusted payloads.
They return normalized findings and explicit capability/coverage metadata.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Mapping

from .finding import Finding
from .manifest import SUPPORTED_MODULES, resolve_target_paths, validate_manifest


class AdapterStatus(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    SKIPPED = "skipped"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class AdapterContext:
    """Immutable execution envelope created only from a validated manifest."""

    assessment_id: str
    workspace_root: Path
    target_paths: tuple[Path, ...]
    target_kinds: tuple[str, ...]
    enabled_modules: frozenset[str]
    manifest: Mapping[str, Any] = field(repr=False)

    @classmethod
    def from_manifest(
        cls, manifest: Mapping[str, Any], workspace_root: str | Path
    ) -> "AdapterContext":
        validate_manifest(manifest)
        root = Path(workspace_root).resolve(strict=True)
        targets = resolve_target_paths(manifest, root)
        return cls(
            assessment_id=manifest["assessment_id"],
            workspace_root=root,
            target_paths=targets,
            target_kinds=tuple(target["kind"] for target in manifest["targets"]),
            enabled_modules=frozenset(
                name for name, enabled in manifest["modules"].items() if enabled
            ),
            manifest=manifest,
        )


@dataclass(frozen=True, slots=True)
class AdapterResult:
    """A truthful adapter outcome; status is not inferred from finding count."""

    adapter_name: str
    adapter_version: str
    domain: str
    status: AdapterStatus
    findings: tuple[Finding, ...] = ()
    evidence_artifacts: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    execution_metadata: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for label, value in (
            ("adapter_name", self.adapter_name),
            ("adapter_version", self.adapter_version),
            ("domain", self.domain),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{label} must be a non-empty string")
        if self.domain not in SUPPORTED_MODULES:
            raise ValueError(f"unsupported adapter domain: {self.domain}")
        if not isinstance(self.status, AdapterStatus):
            raise ValueError("status must be an AdapterStatus")
        if not all(isinstance(item, Finding) for item in self.findings):
            raise ValueError("adapter findings must be normalized Finding objects")
        if not all(isinstance(item, str) and item.strip() for item in self.evidence_artifacts):
            raise ValueError("evidence artifact references must be non-empty strings")
        if not all(isinstance(item, str) and item.strip() for item in self.limitations):
            raise ValueError("limitations must be non-empty strings")
        if not isinstance(self.execution_metadata, Mapping) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in self.execution_metadata.items()
        ):
            raise ValueError("execution metadata must be a string-to-string mapping")


class SecurityAdapter(ABC):
    """Base contract for one specialist analyzer; never grants target authority."""

    name: str
    version: str
    domain: str
    supported_target_kinds: frozenset[str]

    def validate_context(self, context: AdapterContext) -> None:
        if self.domain not in SUPPORTED_MODULES:
            raise ValueError(f"unsupported adapter domain: {self.domain}")
        if self.domain not in context.enabled_modules:
            raise PermissionError(f"adapter domain is not enabled: {self.domain}")
        if not context.target_paths:
            raise ValueError("adapter context has no resolved targets")
        unsupported = set(context.target_kinds).difference(self.supported_target_kinds)
        if unsupported:
            raise ValueError(
                "adapter does not support target kinds: " + ", ".join(sorted(unsupported))
            )

    def execute(self, context: AdapterContext) -> AdapterResult:
        """Validate scope before invoking the implementation and verify its envelope."""
        self.validate_context(context)
        result = self.analyze(context)
        if not isinstance(result, AdapterResult):
            raise TypeError("adapter analyze() must return AdapterResult")
        if (result.adapter_name, result.adapter_version, result.domain) != (
            self.name, self.version, self.domain
        ):
            raise ValueError("adapter result identity does not match implementation")
        return result

    @abstractmethod
    def analyze(self, context: AdapterContext) -> AdapterResult:
        """Perform bounded analysis and return explicit status, evidence, and limitations."""
        raise NotImplementedError
