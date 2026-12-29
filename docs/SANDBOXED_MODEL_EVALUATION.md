# Sandboxed model evaluation

The binary model-evaluation specialist can run through the same bounded JSON
subprocess protocol as model robustness. This is opt-in and fails closed.

## CLI

```bash
aegis run-assessment \
  --manifest examples/local-model-evaluation.json \
  --workspace-root . \
  --output-dir build/model-evaluation-report \
  --sandbox-model-evaluation \
  --sandbox-python /absolute/path/to/python \
  --sandbox-package-root /absolute/path/to/site-packages \
  --sandbox-runtime-root /absolute/path/to/python/runtime \
  --sandbox-runtime-root /absolute/path/to/site-packages
```

The Python executable, standard library, AegisChain package, and required
native libraries must be contained in the explicitly selected, non-overlapping
runtime roots. Roots are mounted read-only. The assessment workspace is
mounted read-only at `/workspace`.

Use `--sandbox-model-evaluation` and `--sandbox-model-robustness` together
to isolate both ML specialists in one assessment. They share the same explicit
runtime configuration. Other specialists remain in-process and trusted.

## Protocol and evidence

The parent binds each request to an exact allowlisted adapter name. The worker
accepts only `model-evaluation` and `model-robustness`, revalidates the
manifest, assessment ID, and exact target scope, and returns bounded normalized
JSON. Unknown adapter names, malformed requests, unavailable namespaces,
resource-limit violations, and child failures do not fall back to in-process
execution.

The selected evaluation CSV is referenced as a workspace-relative evidence
artifact. The unified provenance writer hashes the referenced file; raw rows
are not copied into the report. Metrics remain descriptive of supplied labels
and scores and do not prove held-out evaluation, absence of leakage, model
security, or deployment readiness.

## Limits

This migration isolates only the two named ML specialists. Data intelligence,
graph intelligence, and other legacy adapters still run in-process. Bubblewrap
is a defense-in-depth Linux namespace boundary, not a VM or formal kernel
security proof. Test live namespace creation on the deployment host and keep
runtime mounts minimal; never mount credentials, home directories, SSH files,
cloud configuration, or container sockets.
