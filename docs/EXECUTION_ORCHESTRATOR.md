# Unified Execution Orchestrator

## Purpose

`aegischain.execution.run_assessment` turns the validated assessment manifest and a caller-supplied set of specialist adapters into one deterministic assessment result. It is the execution counterpart to the existing report-only renderer.

The orchestrator does not discover or import plugins dynamically. The application composition layer must explicitly construct and inject trusted adapter instances. This keeps the initial implementation auditable and avoids executing arbitrary code found in a target repository.

## Execution semantics

1. Validate the manifest and explicit authorization.
2. Resolve local targets through the existing workspace-containment checks.
3. Consider only modules explicitly enabled in the manifest.
4. Invoke only adapters registered for an enabled domain.
5. Permit multiple specialist adapters in one domain (for example, API schema analysis and container configuration analysis).
6. Report a missing adapter as `unsupported`; never treat module configuration as execution.
7. Isolate adapter exceptions and report `failed` without exposing exception messages, which may contain secrets or attacker-controlled text.
8. Aggregate normalized findings without silently discarding fingerprint collisions.
9. Preserve the explicit authorization scope and bounded target-kind/count metadata without copying absolute target paths into the report.
10. Produce deterministic JSON, Markdown, and SARIF artifacts with explicit domain coverage.

## Status model

- `completed`: every registered adapter for the domain returned completed.
- `partial`: adapters had mixed outcomes or at least one returned partial/failed/skipped.
- `unsupported`: no adapter exists, or all registered adapters reject the target kind.
- `failed`: all registered adapters for the domain failed.
- `skipped`: all registered adapters explicitly skipped execution.
- `not_selected`: the manifest did not enable the domain.

The assessment is `completed` only when every enabled domain is completed. It is `failed` only when every enabled domain failed; otherwise incomplete coverage produces `partial`.

## Safety boundaries

- Authorization is checked before any adapter is called.
- The orchestrator is not a sandbox. Only reviewed, trusted adapter implementations may be injected.
- Adapters must remain bounded and comply with the read-only/no-unauthorized-network policy.
- No dynamic plugin loading, subprocess execution, shell invocation, wallet access, transaction signing, or transaction submission is provided.
- Execution metadata is allowlisted to avoid casually propagating credentials or endpoint values into reports.
- Evidence artifact references are retained as opaque strings and are never opened or dereferenced by the orchestrator.
- No wall-clock timestamp is added, preserving deterministic output for identical inputs and adapter results.

## Current limitations

- No built-in production registry or CLI execution command is included yet; specialist implementations are injected by the future application composition layer.
- No process isolation, CPU/memory/time quotas, cancellation, parallel scheduling, or sandbox enforcement is implemented.
- Filesystem target resolution is performed before adapter execution; this does not eliminate every filesystem race (TOCTOU) if the workspace is concurrently modified.
- A completed adapter result means that adapter's declared bounded work completed, not that the domain was exhaustively assessed.
- A zero-finding result is not proof of security.
