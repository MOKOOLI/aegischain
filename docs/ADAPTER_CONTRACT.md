# Security Adapter Contract

## Purpose

Every specialist engine plugs into the same bounded execution contract. An adapter is a domain-specific implementation, not an authorization authority and not a guarantee of complete coverage.

## Contract

The Python interface lives in `src/aegischain/adapter.py`:

- `AdapterContext` is created from a validated manifest and resolved workspace paths.
- `SecurityAdapter` declares a stable name, version, domain, and supported target kinds.
- `validate_context()` rejects disabled domains, missing targets, and unsupported target kinds before analysis.
- `analyze()` returns an `AdapterResult`; it must not silently upgrade evidence or verification.
- `AdapterResult.status` explicitly reports `completed`, `partial`, `skipped`, `unsupported`, or `failed`.
- Findings must use the shared normalized `Finding` model.
- Evidence artifact references, limitations, and execution metadata are retained separately.

## Execution rules

1. Build context only from a manifest with explicit authorization.
2. Resolve every target against the workspace root; reject missing targets and symlink escapes.
3. Run only a module explicitly enabled in the manifest.
4. Reject target kinds an adapter does not support.
5. Keep adapters read-only by default. No wallet signing, transaction submission, target mutation, or unapproved network activity.
6. Treat analyzer output and source content as untrusted input.
7. Mark imported analyzer findings `unverified` until independent reproduction and human review.
8. Return limitations and status even when zero findings are produced.
9. Record analyzer identity/version and enough metadata to reproduce the invocation.
10. A configured adapter is not proof it executed; only a returned execution result can describe an attempted run.

## Status semantics

| Status | Meaning |
|---|---|
| `completed` | The declared bounded analysis completed. It does not imply exhaustive coverage. |
| `partial` | Some planned checks could not be completed; limitations must explain why. |
| `skipped` | The adapter was intentionally not run. |
| `unsupported` | The adapter cannot assess this target or capability. |
| `failed` | The attempted analysis failed; include a useful limitation/error reference. |

A zero-finding result must never be interpreted as proof of security. Coverage and execution status remain distinct from finding count.

## Initial implementation boundary

The adapter contract is now used by an executable, local-only API configuration adapter in `src/aegischain/api_security.py`. It checks OpenAPI/Swagger JSON and selected JSON CORS settings without network access. The Slither JSON normalizer remains an importer for analyzer output and does not invoke Slither itself. A dedicated EVM adapter and a unified multi-adapter execution orchestrator remain future work; configured modules must not be presented as executed until an actual `AdapterResult` exists.

## Parent-owned execution metadata

The orchestrator overwrites boundary-related metadata after an adapter returns. It records `mode`, `network`, `execution_boundary`, and `isolation_status` from the host-side adapter type and the sandbox bridge's parent-controlled result, never from arbitrary child claims. It also computes a `manifest_digest` over the canonical validated manifest and a deterministic `invocation_digest` binding that manifest digest to adapter identity, normalized target scope, and runtime configuration. Bubblewrap selections additionally receive a `runtime_config_digest` covering the declared argv, runtime-root paths, Bubblewrap path, and resource policy.

These SHA-256 values are reproducibility identifiers, not signatures or proof of execution. The runtime configuration digest does not hash interpreter, library, kernel, or Bubblewrap binary contents. `in_process_trusted` explicitly means the orchestrator did not isolate that adapter. `bubblewrap_failed_closed` means the requested boundary was not established; it must not be reported as network-disabled.
