# Sandbox host preflight

Use the local doctor before running a full assessment with isolated specialists:

```bash
aegis sandbox-doctor \
  --sandbox-python /absolute/path/to/python \
  --sandbox-runtime-root /absolute/path/to/python/runtime \
  --sandbox-runtime-root /absolute/path/to/site-packages
```

The command executes a fixed, built-in probe through the same Bubblewrap runner
and resource policy used by specialist adapters. It does not execute target
code or read assessment data. The temporary workspace is mounted read-only.

A successful result requires:
- The child process starts and exits within the short preflight limits.
- Only the loopback interface (`lo`) is visible inside the network namespace.
- The mounted `/workspace` rejects writes.

Exit code 0 means these checks passed on the current host. Exit code 2 means
the sandbox could not be established or one of the isolation checks failed.
Host-specific stderr is not copied into the JSON result.

This is a point-in-time capability check, not a proof against kernel escapes
or a substitute for the security threat model. The same runtime-root rules
apply: mount only the minimum non-overlapping read-only directories required
by the interpreter and its libraries. Do not mount credentials, host home,
container sockets, or broad host state.
