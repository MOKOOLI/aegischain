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
specialists. It is **not yet wired into every existing adapter or the full
assessment orchestrator**. Existing in-process adapters remain trusted
code. Deployment must test user-namespace availability and bubblewrap behavior
on the target host; CI tests validate command construction and fail-closed
behavior, not a live hostile-code escape assessment.

No automatic network access, public-target scanning, exploit execution, or
wallet/transaction operation is introduced.
