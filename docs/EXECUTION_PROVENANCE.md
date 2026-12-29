# Execution provenance and isolation ledger

## Purpose

AegisChain records how each specialist was invoked so an assessment does not
confuse configured coverage, trusted in-process execution, and an isolated
subprocess. The orchestrator owns the boundary fields; an adapter or worker
cannot self-assert that it ran inside Bubblewrap.

## Per-execution fields

Every attempted adapter record in `assessment.json` contains an
`execution_metadata` object:

| Field | Meaning |
|---|---|
| `mode` | `bubblewrap`, `bubblewrap_failed_closed`, or `in_process_trusted`. |
| `network` | `disabled`, `not_established`, or `not_enforced`. |
| `execution_boundary` | `bubblewrap` or `in_process_trusted`. |
| `isolation_status` | `established`, `failed_closed`, or `not_isolated`. |
| `manifest_digest` | SHA-256 identifier for the exact validated manifest JSON after canonical serialization. |
| `invocation_digest` | SHA-256 identifier for assessment ID, manifest digest, adapter name/version/domain, normalized target scope, and runtime-config digest when applicable. |
| `runtime_config_digest` | For Bubblewrap selections, SHA-256 identifier for declared argv, runtime-root paths, Bubblewrap path, and resource policy. |

The Markdown assessment contains the same boundary state and digest identifiers
in its **Execution ledger** section. Full values are retained to support
copy/paste comparison and offline audit.

## Interpretation

- `bubblewrap` + `established` means the parent observed a successful
  zero-exit Bubblewrap runner result and accepted the bounded worker protocol
  response. It is not a VM or kernel-integrity guarantee.
- `bubblewrap_failed_closed` + `failed_closed` means the requested boundary
  was not established. The report explicitly avoids claiming that networking
  was disabled.
- `in_process_trusted` + `not_isolated` means the orchestrator invoked
  trusted adapter code in its own process. `not_enforced` means this
  orchestrator did not establish a network namespace for that adapter.

## Digest scope and limits

Both digests are deterministic SHA-256 identifiers, not digital signatures,
trusted timestamps, remote attestations, or proof that a process actually ran.
The runtime configuration digest covers declared configuration values; it
does not hash the Python interpreter, installed package contents, native
libraries, Bubblewrap executable, host kernel, or runtime mount contents.
The invocation digest binds the declared adapter and target scope to that
configuration identifier, not the truth of analyzer output.

For a stronger reproducibility record, retain the assessment JSON/Markdown,
the evidence manifest, the source commit, the exact runtime image or package
lockfile, and independently trusted copies of any expected digests. Evidence
integrity and signer authenticity are separate controls documented in
[EVIDENCE_PROVENANCE.md](EVIDENCE_PROVENANCE.md) and
[EVIDENCE_SIGNATURES.md](EVIDENCE_SIGNATURES.md).

## Safe operating rules

- Do not use in-process mode for untrusted or third-party adapter code.
- Do not treat a failed-closed result as a completed isolated analysis.
- Do not infer security from zero findings or from a successful adapter status.
- Keep the runtime mounts least-privilege and inspect them before execution.
- Preserve the exact source commit and environment lock data alongside reports.
