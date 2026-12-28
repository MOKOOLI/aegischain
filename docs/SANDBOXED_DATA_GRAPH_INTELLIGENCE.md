# Sandboxed data and graph intelligence

The data-intelligence and graph-intelligence adapters can be moved from trusted
in-process execution into the same bounded JSON subprocess protocol used by the
model evaluation specialists.

## CLI

Select either or both adapters explicitly:

```bash
aegis run-assessment \
  --manifest examples/local-data-assessment.json \
  --workspace-root . \
  --output-dir build/isolated-data-report \
  --sandbox-data-intelligence \
  --sandbox-graph-intelligence \
  --sandbox-python /absolute/path/to/python \
  --sandbox-package-root /absolute/path/to/site-packages \
  --sandbox-runtime-root /absolute/path/to/python/runtime \
  --sandbox-runtime-root /absolute/path/to/site-packages
```

The two ML specialists can also be selected in the same run with
`--sandbox-model-evaluation` and `--sandbox-model-robustness`. All four
selection flags are independent. Unselected adapters remain trusted
in-process code; this is not whole-orchestrator isolation.

## Additional protections

- The worker revalidates the manifest, assessment ID, and exact target scope.
- Only four named built-in adapter identities are allowlisted; arbitrary plugin
  names are rejected.
- Data Intelligence reads CSV inputs through descriptor-relative no-follow
  workspace I/O.
- Graph Intelligence now reads both static edge lists and temporal event lists
  through the same bounded descriptor-relative no-follow reader when invoked
  through a validated workspace context.
- Workspace and runtime roots remain read-only in the Bubblewrap boundary.
- Parent-side protocol parsing caps findings, evidence references, limitations,
  metadata, and output size. Child findings remain unverified.

## Failure semantics

Missing Bubblewrap, unavailable namespaces, invalid runtime mounts, timeout,
output overflow, malformed worker responses, or child failure do not trigger
an in-process fallback. The adapter returns a failed result and the overall
assessment reports the resulting coverage truthfully.

## Validation

Focused tests cover worker execution for both adapters, explicit factory
configuration, CLI selection, symlinked graph input paths, and protocol
validation. GitHub Actions remains the authoritative full-suite validation.
The integration test is dual-mode: it either verifies successful isolated
execution or verifies fail-closed behavior on hosts that prohibit namespace
creation. A passing dual-mode test alone does not prove that the live sandbox
branch ran on a particular hosted runner.
