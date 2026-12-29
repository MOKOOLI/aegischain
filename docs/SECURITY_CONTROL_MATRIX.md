# Security Control Matrix

This matrix separates implemented primitives from controls that are not yet integrated or independently validated.

| Control | Implementation | Automated evidence | Integration status | Residual risk |
|---|---|---|---|---|
| Manifest authorization | Manifest validation before orchestration | Manifest and orchestrator tests | Integrated | Caller identity authentication is separate |
| Duplicate-key / oversized manifest rejection | Strict JSON parser and size bound | Manifest tests | Integrated | Parser implementation/runtime risks |
| Manifest symlink protection | Descriptor no-follow reader | Secure I/O tests | Integrated for manifest | Other readers still require migration |
| Workspace path traversal | Descriptor-relative no-follow reader | Symlink and escape tests | Primitive available | Not all adapters use it |
| Adapter process isolation | Bubblewrap runner plus `SandboxedJSONAdapter` JSON bridge | Namespace, protocol, timeout, output, and fail-closed tests | Available to migrated/new adapters; legacy adapters remain in-process | Live hostile-code isolation not yet tested |
| Network denial in sandbox | `--unshare-all` plus `--unshare-net` | Arg-construction tests | Runner primitive | Depends on Linux kernel/user namespace behavior |
| CPU/memory/output limits | POSIX rlimits and wall timeout | Policy and mocked timeout tests | Runner primitive | Host contention and kernel accounting |
| Environment minimization | Clear environment and fixed allowlist | Runner tests | Runner primitive | Runtime mounts can still expose secrets if misconfigured |
| Destructive-action approval | HMAC-SHA256 signed claims | Signature/policy tests | Policy helper integrated | Not wired to every dispatcher |
| Exact argument binding | Canonical JSON SHA-256 digest in approval scope | Argument substitution tests | Policy helper integrated | Callers must use the same policy path |
| Replay prevention | SQLite transaction and nonce uniqueness | Sequential and concurrent tests | Approval helper integrated | Database directory must be protected |
| Human identity proof | Not implemented | None | Open | HMAC key holder can mint approvals |
| Chain provider trust/finality | Not implemented | None | Open | Stale, spoofed, or reorged provider data |
| SBOM/advisory verification | Partial/local inventory only | Existing analyzer tests | Partial | No comprehensive trusted advisory feed |
| PQC migration evidence | Inventory baseline | Existing crypto tests | Partial | Lexical indicators are not protocol proof |
| AI finding verification | Separate confidence/verification fields | Finding validation tests | Integrated | Human reproduction remains necessary |

## Release gates

- Do not advertise all adapters as sandboxed until each execution path uses the runner.
- Do not accept a boolean UI signal as destructive-action approval.
- Do not enable consequential actions until principal authentication, key custody, and durable nonce storage are production-ready.
- Do not describe chain findings as independently verified without provider trust and finality evidence.
- Do not claim PQC readiness from lexical source scans alone.
- Keep all external-target activity behind explicit authorization and scope validation.
