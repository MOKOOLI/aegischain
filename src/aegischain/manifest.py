"""Strict, dependency-free assessment manifest validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SUPPORTED_MODULES = {
    "evm_smart_contract",
    "blockchain_protocol",
    "ai_agent_llm",
    "web_api_appsec",
    "cloud_container",
    "software_supply_chain",
    "cryptography_pqc",
    "data_privacy_governance",
    "operational_resilience",
}


def load_manifest(path: str | Path) -> dict[str, Any]:
    """Load a UTF-8 JSON manifest; JSON is a strict subset of YAML 1.2."""
    source = Path(path)
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read assessment manifest: {exc}") from exc
    validate_manifest(payload)
    return payload


def resolve_target_paths(payload: Any, workspace_root: str | Path) -> tuple[Path, ...]:
    """Resolve existing targets and enforce real-path containment before execution.

    Lexical validation alone cannot prevent a symlink inside the workspace from
    pointing outside it. Scanner adapters must use these resolved paths rather
    than joining manifest strings directly to the workspace root.
    """
    validate_manifest(payload)
    try:
        root = Path(workspace_root).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"workspace root cannot be resolved: {exc}") from exc
    if not root.is_dir():
        raise ValueError("workspace root must be a directory")

    resolved: list[Path] = []
    for index, target in enumerate(payload["targets"]):
        candidate = root / target["path"].replace(chr(92), "/")
        try:
            actual = candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"targets[{index}] cannot be resolved: {exc}") from exc
        if not actual.is_relative_to(root):
            raise ValueError(f"targets[{index}] resolves outside the workspace")
        resolved.append(actual)
    return tuple(resolved)


def validate_manifest(payload: Any) -> None:
    """Fail closed on missing authorization, remote targets, and unknown modules."""
    if not isinstance(payload, dict):
        raise ValueError("manifest root must be an object")

    required = {"schema_version", "assessment_id", "authorization", "targets", "modules"}
    missing = required.difference(payload)
    if missing:
        raise ValueError(f"missing manifest fields: {', '.join(sorted(missing))}")

    if payload["schema_version"] != "1.0":
        raise ValueError("unsupported manifest schema_version")
    if not isinstance(payload["assessment_id"], str) or not payload["assessment_id"].strip():
        raise ValueError("assessment_id must be a non-empty string")

    authorization = payload["authorization"]
    if not isinstance(authorization, dict) or authorization.get("authorized") is not True:
        raise ValueError("explicit authorization.authorized=true is required")
    if not isinstance(authorization.get("scope_description"), str) or not authorization["scope_description"].strip():
        raise ValueError("authorization.scope_description is required")

    targets = payload["targets"]
    if not isinstance(targets, list) or not targets:
        raise ValueError("at least one local target is required")
    for index, target in enumerate(targets):
        if not isinstance(target, dict):
            raise ValueError(f"targets[{index}] must be an object")
        path = target.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError(f"targets[{index}].path is required")
        parsed = urlparse(path)
        if parsed.scheme or parsed.netloc or path.startswith(("/", "\\")):
            raise ValueError(f"targets[{index}] must be a relative local path")
        normalized_parts = path.replace(chr(92), "/").split("/")
        if ".." in normalized_parts:
            raise ValueError(f"targets[{index}] cannot escape the workspace")
        if target.get("kind") not in {"source", "repository", "config", "artifact"}:
            raise ValueError(f"targets[{index}].kind is unsupported")

    modules = payload["modules"]
    if not isinstance(modules, dict) or not modules:
        raise ValueError("modules must be a non-empty object")
    unknown = set(modules).difference(SUPPORTED_MODULES)
    if unknown:
        raise ValueError(f"unknown modules: {', '.join(sorted(unknown))}")
    if not all(isinstance(enabled, bool) for enabled in modules.values()):
        raise ValueError("module values must be booleans")
    if not any(modules.values()):
        raise ValueError("at least one module must be enabled")
