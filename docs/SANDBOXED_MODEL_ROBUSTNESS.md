# Migrating the first built-in adapter to the sandbox

The model-robustness specialist can run through the JSON subprocess protocol
instead of executing inside the orchestrator process.

## Opt-in CLI

Install AegisChain into the Python environment that will be visible inside the
sandbox. Select the minimum runtime directories needed by that interpreter,
its standard library, the package, and native libraries:

```bash
aegis run-assessment \
  --manifest examples/local-model-robustness.json \
  --workspace-root . \
  --output-dir build/robustness-report \
  --sandbox-model-robustness \
  --sandbox-python /absolute/path/to/python \
  --sandbox-package-root /absolute/path/to/site-packages \
  --sandbox-runtime-root /absolute/path/to/python/runtime \
  --sandbox-runtime-root /absolute/path/to/site-packages
```

The package root is the directory containing the `aegischain` package. It
must be a real directory inside one of the selected runtime roots. Repeat
`--sandbox-runtime-root` for each required non-overlapping directory.

The workspace is mounted read-only at `/workspace`; runtime roots are mounted
read-only at their original paths. Bubblewrap must be available and Linux
user namespaces must be enabled.

## Fail-closed behavior

- The CLI replaces only the model-robustness adapter with its subprocess
  implementation when the explicit flag is supplied.
- Missing bubblewrap, invalid runtime mounts, unavailable namespaces, timeout,
  output overflow, malformed protocol data, or child failure produce a failed
  adapter result. There is no in-process fallback.
- Other enabled adapters remain in-process and trusted. This is a one-adapter
  migration, not full-orchestrator isolation.
- The worker accepts only the built-in model-robustness adapter and validates
  the assessment ID and exact target scope against the manifest again.
- Child output remains unverified and is subject to the parent protocol parser.
- The selected paired-score CSV is returned as a workspace-relative evidence reference and can be hashed by the unified evidence-provenance writer; raw CSV rows are not copied into the manifest.

The runtime mount list is security-sensitive. Never mount host home, credentials,
SSH material, cloud configuration, container sockets, or broad host directories.
The namespace sandbox is defense-in-depth, not a VM or formal kernel boundary.
