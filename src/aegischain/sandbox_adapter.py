"""JSON-lines-style adapter bridge for the Linux process sandbox.

The child process receives one bounded JSON request on stdin and must return
one bounded JSON response on stdout. All child findings are normalized as
unverified; a subprocess cannot self-assert human verification.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .finding import EvidenceLocation, Finding, validate_finding_payload
from .sandbox import SandboxError, SandboxPolicy, run_sandboxed

_MAX_FINDINGS = 500
_MAX_ARTIFACTS = 100
_MAX_LIMITATIONS = 100
_MAX_METADATA = 100
_FINDING_KEYS = frozenset({
    "schema_version", "fingerprint", "analyzer", "analyzer_version", "rule_id",
    "title", "description", "severity", "confidence", "verification",
    "locations", "evidence", "remediation", "target_commit",
})
_LOCATION_KEYS = frozenset({
    "source_file", "start_line", "end_line", "element_type", "element_name",
})


class SandboxProtocolError(ValueError):
    """A sandboxed adapter returned a malformed or over-claimed response."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SandboxProtocolError("sandbox response contains duplicate JSON keys")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise SandboxProtocolError("sandbox response contains a non-finite JSON number")


def _bounded_strings(value: Any, *, label: str, maximum: int, item_chars: int = 1024) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > maximum:
        raise SandboxProtocolError(f"sandbox response {label} has an invalid shape")
    if any(
        not isinstance(item, str) or not item.strip() or len(item) > item_chars
        or any(ord(char) < 32 for char in item)
        for item in value
    ):
        raise SandboxProtocolError(f"sandbox response {label} contains an invalid item")
    return tuple(value)


def _parse_finding(payload: Any, *, adapter_name: str, adapter_version: str) -> Finding:
    if not isinstance(payload, dict) or set(payload).difference(_FINDING_KEYS):
        raise SandboxProtocolError("sandbox finding has an invalid object shape")
    try:
        validate_finding_payload(payload)
        if payload.get("analyzer") != adapter_name or payload.get("analyzer_version") != adapter_version:
            raise SandboxProtocolError("sandbox finding identity does not match adapter identity")
        if payload.get("verification") != "unverified":
            raise SandboxProtocolError("sandbox findings must remain unverified")
        locations_payload = payload.get("locations")
        if not isinstance(locations_payload, list) or len(locations_payload) > 100:
            raise SandboxProtocolError("sandbox finding locations have an invalid shape")
        locations: list[EvidenceLocation] = []
        for item in locations_payload:
            if not isinstance(item, dict) or set(item).difference(_LOCATION_KEYS):
                raise SandboxProtocolError("sandbox finding location has an invalid shape")
            locations.append(EvidenceLocation(**item))
        evidence = payload.get("evidence")
        if not isinstance(evidence, list) or len(evidence) > 100:
            raise SandboxProtocolError("sandbox finding evidence has an invalid shape")
        finding_data = dict(payload)
        finding_data["locations"] = tuple(locations)
        finding_data["evidence"] = tuple(evidence)
        return Finding(**finding_data)
    except SandboxProtocolError:
        raise
    except (TypeError, ValueError):
        raise SandboxProtocolError("sandbox finding failed normalized validation") from None


class SandboxedJSONAdapter(SecurityAdapter):
    """Execute a specialist as an isolated process with a strict JSON protocol."""

    def __init__(
        self,
        *,
        name: str,
        version: str,
        domain: str,
        supported_target_kinds: frozenset[str],
        command: Sequence[str],
        runtime_roots: Sequence[str | Path],
        policy: SandboxPolicy = SandboxPolicy(),
        bwrap_path: str | Path | None = None,
    ) -> None:
        self.name = name
        self.version = version
        self.domain = domain
        self.supported_target_kinds = supported_target_kinds
        self.command = tuple(command)
        self.runtime_roots = tuple(runtime_roots)
        self.policy = policy
        self.bwrap_path = bwrap_path

    def analyze(self, context: AdapterContext) -> AdapterResult:
        try:
            targets = []
            for kind, path in zip(context.target_kinds, context.target_paths, strict=True):
                relative = path.relative_to(context.workspace_root)
                targets.append({"kind": kind, "path": relative.as_posix()})
            request = {
                "protocol_version": "1.0",
                "assessment_id": context.assessment_id,
                "adapter_name": self.name,
                "target_scope": targets,
                "manifest": context.manifest,
            }
            request_bytes = json.dumps(
                request, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
            ).encode("utf-8")
            execution = run_sandboxed(
                self.command,
                workspace_root=context.workspace_root,
                runtime_roots=self.runtime_roots,
                policy=self.policy,
                bwrap_path=self.bwrap_path,
                stdin_bytes=request_bytes,
            )
        except (OSError, TypeError, ValueError, SandboxError):
            return self._failed("Sandbox setup or request validation failed.")

        if execution.timed_out:
            return self._failed("Sandboxed adapter exceeded its wall-clock limit.")
        if execution.output_limited:
            return self._failed("Sandboxed adapter exceeded its output limit.")
        if execution.returncode != 0:
            return self._failed("Sandboxed adapter exited unsuccessfully.")

        try:
            try:
                encoded_stdout = execution.stdout.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                raise SandboxProtocolError("sandbox response is not valid UTF-8") from None
            if len(encoded_stdout) > self.policy.output_bytes:
                raise SandboxProtocolError("sandbox response exceeds output limit")
            payload = json.loads(
                execution.stdout,
                object_pairs_hook=_unique_object,
                parse_constant=_reject_constant,
            )
            if not isinstance(payload, dict):
                raise SandboxProtocolError("sandbox response must be a JSON object")
            required = {
                "protocol_version", "status", "findings", "evidence_artifacts",
                "limitations", "execution_metadata",
            }
            if set(payload) != required or payload.get("protocol_version") != "1.0":
                raise SandboxProtocolError("sandbox response schema is invalid")
            try:
                status = AdapterStatus(payload["status"])
            except (TypeError, ValueError):
                raise SandboxProtocolError("sandbox response status is invalid") from None
            raw_findings = payload["findings"]
            if not isinstance(raw_findings, list) or len(raw_findings) > _MAX_FINDINGS:
                raise SandboxProtocolError("sandbox findings exceed policy bounds")
            findings = tuple(
                _parse_finding(item, adapter_name=self.name, adapter_version=self.version)
                for item in raw_findings
            )
            artifacts = _bounded_strings(
                payload["evidence_artifacts"], label="evidence_artifacts", maximum=_MAX_ARTIFACTS,
            )
            limitations = _bounded_strings(
                payload["limitations"], label="limitations", maximum=_MAX_LIMITATIONS,
            )
            metadata = payload["execution_metadata"]
            if (
                not isinstance(metadata, dict)
                or len(metadata) > _MAX_METADATA
                or any(
                    not isinstance(key, str) or not isinstance(value, str)
                    or not key or len(key) > 128 or len(value) > 256
                    for key, value in metadata.items()
                )
            ):
                raise SandboxProtocolError("sandbox execution metadata has an invalid shape")
            # The child process is untrusted with respect to its own execution
            # claims. These fields are set by the parent only after run_sandboxed
            # returned a successful zero exit status.
            trusted_metadata = dict(metadata)
            trusted_metadata["mode"] = "bubblewrap"
            trusted_metadata["network"] = "disabled"
            return AdapterResult(
                adapter_name=self.name,
                adapter_version=self.version,
                domain=self.domain,
                status=status,
                findings=findings,
                evidence_artifacts=artifacts,
                limitations=limitations,
                execution_metadata=trusted_metadata,
            )
        except (json.JSONDecodeError, SandboxProtocolError):
            return self._failed("Sandboxed adapter returned an invalid response.")

    def _failed(self, limitation: str) -> AdapterResult:
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=AdapterStatus.FAILED,
            limitations=(limitation,),
        )
