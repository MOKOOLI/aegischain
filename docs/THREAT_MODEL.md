# AegisChain Threat Model

**Status:** engineering threat model, version 1.0  
**Scope:** local assessment execution, specialist adapters, approval policy, evidence handling, and CI artifacts.

## Security objectives

1. Never execute an adapter unless the assessment manifest explicitly authorizes its domain and target scope.
2. Keep untrusted target content from becoming executable instructions or host-level code execution.
3. Make consequential tool actions explicitly authorized, narrowly scoped, short-lived, and replay-resistant.
4. Preserve evidence provenance and distinguish observed signals from verified vulnerabilities.
5. Fail closed when an isolation, approval, or evidence-integrity prerequisite is unavailable.
6. Make every limitation visible rather than converting missing coverage into a clean bill of health.

## Assets

- Host credentials, SSH material, cloud credentials, signing keys, and developer files.
- Assessment workspaces and customer source code.
- Authorization manifests, approval keys, nonce state, and policy configuration.
- Findings, evidence artifacts, SBOMs, logs, and reports.
- CI tokens, repository permissions, workflow artifacts, and dependency provenance.
- Integrity of the AegisChain source tree and release artifacts.

## Trust boundaries

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| Manifest | AegisChain policy and parser | User-supplied manifest bytes |
| Workspace | Descriptor-opened file handle | Filesystem names, symlinks, mutable directory entries |
| Adapter | Reviewed adapter package | Target repository content and generated artifacts |
| Sandbox | Host kernel and operator-selected runtime mounts | Sandboxed process and target data |
| Approval | Protected HMAC key and nonce database | Token envelope and caller-supplied approval booleans |
| Evidence | AegisChain normalizer and provenance metadata | Analyzer output and provider responses |
| CI | Pinned workflow definitions and protected repository settings | Pull-request source changes and third-party dependencies |

## Threat actors and abuse cases

- A malicious repository author crafts files, symlinks, oversized inputs, malformed encodings, or parser bombs.
- A compromised or malicious adapter attempts to read host credentials, access the network, fork-bomb, exhaust memory, or alter evidence.
- A caller replays an old approval, substitutes action arguments, changes principal identity, or bypasses a UI confirmation.
- A chain data provider returns stale, incomplete, manipulated, or reorged data.
- A compromised dependency or GitHub Action alters analyzer behavior or exfiltrates evidence.
- A report consumer mistakes heuristic or AI-generated signals for confirmed findings.

## Controls implemented

- Manifest parsing rejects duplicate JSON keys and enforces a size limit.
- Manifest file reads use a no-follow descriptor primitive on supported POSIX systems.
- Workspace file reader walks path components using directory descriptors and rejects symlinks.
- HMAC approval claims bind action, scope, issue/expiry times, and a random nonce.
- Tool policy binds destructive approvals to exact tool, policy, principal, and canonical argument digest.
- SQLite nonce consumption is transactional; concurrent-consumer regression tests require exactly one winner.
- Sandbox runner requires Linux bubblewrap, disables network namespaces, clears environment, mounts workspace and runtime roots read-only, drops capabilities, and applies resource limits.
- GitHub Actions references are pinned to full commit SHAs and repository hygiene checks reject tracked private-key-like files.

## Residual risks and non-claims

- The in-process `run_assessment` orchestrator is not a sandbox. Existing Python adapters remain trusted code until migrated to the sandbox boundary.
- The bubblewrap runner is not a VM or formal proof. Kernel escape vulnerabilities, operator mistakes in runtime mounts, host resource contention, and platform-specific namespace configuration remain in scope.
- The sandbox primitive is not yet wired into every adapter. A passing unit test of command construction is not evidence of resistance to a hostile kernel exploit.
- HMAC is symmetric. Any holder of the key can mint approvals. Key rotation, asymmetric identity, hardware-backed signing, and a remote approval service are not implemented.
- SQLite nonce path setup still relies on the operator protecting the parent directory and service account. Deployments must not place the database in attacker-writable directories.
- Chain provider authenticity, finality, and reorg verification are separate workstreams.
- AI output is advisory. Severity, confidence, and verification remain separate fields.
- No claim is made that an assessment proves a target secure or that unsupported modules were scanned.

## Operational requirements

- Run AegisChain under a dedicated unprivileged service identity.
- Keep secrets outside workspaces, runtime mounts, environment variables, and CI artifacts.
- Mount only the minimal runtime directories required by the selected executable.
- Keep the nonce database parent directory private to the service identity and back it up with restrictive permissions.
- Require explicit written authorization before any non-local assessment.
- Treat all evidence and reports as sensitive customer data.
- Review every dependency and tool update; pin versions and preserve provenance.
- Do not enable a sandbox adapter until live host compatibility and a controlled isolation test have been completed.

## Security acceptance criteria

A security control is considered complete only when:
1. Its threat boundary and assumptions are documented.
2. Negative and adversarial tests cover the failure mode.
3. CI validates the implementation.
4. Evidence records the implementation revision and tool versions.
5. The control is integrated at the actual execution boundary, not merely available as an unused helper.
6. Residual limitations remain visible to users.
