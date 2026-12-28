# Sandboxed adapter protocol

`SandboxedJSONAdapter` connects the common `SecurityAdapter` contract to the
Linux bubblewrap runner. It is the first adapter integration path that can
invoke a specialist as a separate process rather than importing its code into
the orchestrator process.

## Request

The child receives one UTF-8 JSON object on stdin:
- protocol version;
- assessment identifier;
- target kinds and workspace-relative target paths;
- the validated manifest.

No host absolute target paths are sent. The workspace is mounted read-only at
`/workspace`. Request size is bounded by the sandbox policy and delivered through a private temporary file descriptor.

## Response

The child must return one bounded UTF-8 JSON object on stdout with exactly:
- `protocol_version`;
- `status`;
- `findings`;
- `evidence_artifacts`;
- `limitations`;
- `execution_metadata`.

Duplicate JSON keys, malformed schemas, excessive item counts, oversized
output, invalid UTF-8, invalid normalized findings, or identity mismatch cause a failed
adapter result. Stderr and raw exception details are not copied into reports.

Subprocess findings must identify the configured adapter and version and must
remain `unverified`. A subprocess cannot self-assert human verification or
promote a finding to `confirmed`.

## Integration boundary

This bridge is available to new or migrated adapters; it does not automatically
convert existing in-process adapters. Existing adapters continue to run inside
the orchestrator until explicitly migrated. The runtime mount list must be
minimal and operator-reviewed. No unsandboxed fallback exists.
