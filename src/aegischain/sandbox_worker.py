"""Subprocess entry point for the bounded JSON adapter protocol.

This worker is intended to run only inside the bubblewrap boundary. It reads
one bounded request, executes one allowlisted built-in adapter, and emits one
normalized JSON response. It never writes diagnostics to stdout.
"""
from __future__ import annotations

import json
import sys
from typing import Any

_MAX_REQUEST_BYTES = 1 * 1024 * 1024


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("non-finite JSON numbers are not permitted")


def _response(*, status: str, findings=(), artifacts=(), limitations=(), metadata=None) -> dict[str, Any]:
    return {
        "protocol_version": "1.0",
        "status": status,
        "findings": [item.to_dict() for item in findings],
        "evidence_artifacts": list(artifacts),
        "limitations": list(limitations),
        "execution_metadata": dict(metadata or {}),
    }


def main() -> int:
    raw = sys.stdin.buffer.read(_MAX_REQUEST_BYTES + 1)
    if len(raw) > _MAX_REQUEST_BYTES:
        print(json.dumps(_response(
            status="failed", limitations=("Worker request exceeds the protocol input limit.",)
        ), separators=(",", ":")))
        return 2
    try:
        request = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        if not isinstance(request, dict) or set(request) != {
            "protocol_version", "assessment_id", "adapter_name", "target_scope", "manifest"
        }:
            raise ValueError("invalid request envelope")
        if request["protocol_version"] != "1.0":
            raise ValueError("unsupported protocol version")
        manifest = request["manifest"]
        if not isinstance(manifest, dict) or request["assessment_id"] != manifest.get("assessment_id"):
            raise ValueError("assessment identity mismatch")

        from .adapter import AdapterContext
        from .model_evaluation_adapter import ModelEvaluationAdapter
        from .model_robustness_adapter import ModelRobustnessAdapter
        from .data_intelligence import DataIntelligenceAdapter
        from .graph_intelligence import GraphIntelligenceAdapter

        adapters = {
            "model-evaluation": ModelEvaluationAdapter,
            "model-robustness": ModelRobustnessAdapter,
            "data-intelligence": DataIntelligenceAdapter,
            "graph-intelligence": GraphIntelligenceAdapter,
        }
        adapter_type = adapters.get(request["adapter_name"])
        if adapter_type is None:
            raise ValueError("adapter is not allowlisted")

        context = AdapterContext.from_manifest(manifest, "/workspace")
        expected_scope = [
            {"kind": kind, "path": path.relative_to(context.workspace_root).as_posix()}
            for kind, path in zip(context.target_kinds, context.target_paths, strict=True)
        ]
        if request["target_scope"] != expected_scope:
            raise ValueError("target scope does not match the validated manifest")
        result = adapter_type().execute(context)
        payload = _response(
            status=result.status.value,
            findings=result.findings,
            artifacts=result.evidence_artifacts,
            limitations=result.limitations,
            metadata=result.execution_metadata,
        )
        print(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False))
        return 0
    except Exception:
        # Do not echo untrusted input, filesystem paths, or exception messages.
        print(json.dumps(_response(
            status="failed", limitations=("Worker request or adapter execution failed validation.",)
        ), separators=(",", ":")))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
