# Isolated adapter execution

AegisChain provides an opt-in Linux execution boundary in
`aegischain.sandbox`. It uses bubblewrap namespaces and POSIX resource limits.
It is intentionally separate from the in-process orchestrator: the existing
`run_assessment` function still executes injected Python adapters in-process
and must only receive trusted implementations.

## Enforced by the runner

- Linux/POSIX and bubblewrap are mandatory; missing support fails closed.
- The command is an explicit argv array; shell execution and PATH lookup for
  the target executable are rejected.
- Only caller-selected runtime directories are mounted read-only.
- The assessment workspace is mounted read-only at `/workspace`.
- Optional protocol input is passed through a bounded temporary file descriptor; no shell or inherited stdin is exposed.
- Host root, home, `/etc`, `/run`, `/proc`, `/sys`, `/dev`, and common container state roots are rejected as runtime mounts.
- Network, user, PID, IPC, UTS, and other namespaces are unshared through
  bubblewrap's `--unshare-all`; `--unshare-net` is explicit.
- Linux capabilities are dropped; the environment is cleared and rebuilt from
  a small fixed allowlist.
- Private temporary storage is exposed at `/tmp`.
- CPU, address-space memory, output-file size, open-file count, process count,
  core-dump, and wall-clock limits are applied.

## Runtime mount policy

The caller must explicitly provide the minimum runtime directories needed by
the executable and its libraries. Do not mount the host root, home directory,
credential directories, Docker socket, SSH material, cloud metadata, or
sensitive configuration. Runtime mounts must be real, non-overlapping
directories. The executable must live inside one of them.

## Limitations and integration status

This is a Linux namespace sandbox, not a virtual machine or a formal security
proof. Kernel vulnerabilities, namespace configuration, host resource
contention, and unsafe runtime mounts remain in the threat model. The runner now has a `SandboxedJSONAdapter` bridge for new or migrated
specialists. The built-in migrations now include data-intelligence, graph-intelligence,
model-evaluation, and model-robustness. They are selectable independently with
`--sandbox-data-intelligence`, `--sandbox-graph-intelligence`,
`--sandbox-model-evaluation`, and `--sandbox-model-robustness`. The `--sandbox-all` batch switch selects all four specialists in one invocation. All modes require explicit `--sandbox-python`,
`--sandbox-package-root`, plus repeated `--sandbox-runtime-root` arguments. That adapter is replaced with a
`SandboxedJSONAdapter` only when explicitly selected; if Bubblewrap or the
requested mounts are unavailable, it fails closed and never falls back to
in-process execution. Any specialist not explicitly selected remains trusted in-process code. After a successful sandbox subprocess exit, the parent process overwrites child-supplied `mode` and `network` metadata with `bubblewrap` and `disabled`; a child cannot claim that it was sandboxed or network-isolated. These fields attest that the parent observed a successful return from the Bubblewrap runner, not that the host kernel is free of vulnerabilities or that a hostile-code escape test has passed. The graph reader uses descriptor-relative no-follow workspace I/O for both static edge lists and temporal event data. See
[Sandboxed Model Robustness](SANDBOXED_MODEL_ROBUSTNESS.md) and
[Sandboxed Model Evaluation](SANDBOXED_MODEL_EVALUATION.md). Deployment must
test user-namespace availability and bubblewrap behavior on the target host;
the new worker tests validate protocol behavior, but do not by themselves
constitute a hostile-code escape assessment.

Run `aegis sandbox-doctor` before a longer assessment to check whether the
current host can create the namespace and enforce loopback-only networking and
a read-only workspace. See [Sandbox Host Preflight](SANDBOX_PREFLIGHT.md).

No automatic network access, public-target scanning, exploit execution, or
wallet/transaction operation is introduced.


## Batch execution

For a single invocation that selects all four built-in specialists for
Bubblewrap execution, use `--sandbox-all` together with the explicit runtime
configuration. This is a convenience selector, not a broader isolation claim:
it does not sandbox the orchestrator or any future/custom adapter that is not
one of the four allowlisted built-ins.

```bash
aegis run-assessment \
  --manifest assessment.json \
  --workspace-root ./workspace \
  --output-dir ./build/aegis-report \
  --sandbox-all \
  --sandbox-python /opt/aegis-venv/bin/python \
  --sandbox-package-root /opt/aegis-venv/lib/python3.12/site-packages \
  --sandbox-runtime-root /opt/aegis-venv \
  --sandbox-runtime-root /usr
```

Runtime roots must be real, non-overlapping, least-privilege directories;
review the host-specific mount set before running. A host that cannot establish
the requested namespaces fails closed rather than silently switching to
in-process execution.


## Strict JSON protocol parsing

The parent and worker reject duplicate object properties and non-finite JSON
numbers (`NaN`, `Infinity`, and `-Infinity`). The parent also rejects
invalid UTF-8 output, enforces the encoded response byte limit, and validates
the exact response envelope before accepting findings. These checks prevent
Python's permissive JSON extensions or malformed Unicode from entering the
normalized assessment record. They do not make a specialist's analytical
conclusions trustworthy; findings remain unverified.


## Parent-owned execution attestation

The unified assessment record includes parent-generated boundary metadata for every attempted adapter:

- `execution_boundary`: `bubblewrap` or `in_process_trusted`.
- `isolation_status`: `established`, `failed_closed`, or `not_isolated`.
- `mode` and `network`: overwritten by the orchestrator; child-supplied values cannot decide these fields.
- `manifest_digest`: SHA-256 over the canonical validated assessment manifest.
- `invocation_digest`: deterministic SHA-256 over assessment identity, manifest digest, adapter identity, normalized target scope, and (for Bubblewrap) runtime configuration digest.
- `runtime_config_digest`: SHA-256 over the declared command argv, runtime-root paths, Bubblewrap path, and resource policy for the selected sandbox adapter.

A successful Bubblewrap label means the parent observed the bridge's successful zero-exit runner result and validated protocol envelope. A setup/runner/protocol failure is labeled `bubblewrap_failed_closed` / `failed_closed` / `not_established`. In-process adapters are labeled `in_process_trusted` / `not_isolated` / `not_enforced` so reports cannot imply isolation that was not selected.

These digests are stable identifiers for comparing configurations and invocations, not digital signatures, trusted timestamps, or proof that a binary/kernel was uncompromised. The runtime configuration digest does not hash the contents of Python, native libraries, Bubblewrap, or the host kernel. Retain the report and its evidence manifest independently if these identifiers are used in an audit.
