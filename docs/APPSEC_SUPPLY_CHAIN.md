# Local AppSec and Supply-Chain Baseline

## Implemented in this milestone

- Bounded, local-only static heuristics for Dockerfiles and selected Kubernetes YAML security settings.
- CycloneDX JSON and SPDX JSON SBOM inventory parsing with raw SHA-256 digest.
- Findings use the shared AegisChain schema and remain `unverified`.
- Secret-like variable names may trigger a rule, but values are never copied into evidence or reports.
- Deterministic ordering and explicit limits on file count and input size.

## Explicit non-capabilities

This milestone does **not** implement DAST, API probing, dependency resolution, CVE matching, license compliance, signature/provenance verification, Terraform plan evaluation, cloud API access, Kubernetes cluster access, runtime/container scanning, or automatic remediation. SBOM parsing is inventory-only. Static text heuristics can produce false positives and false negatives.

## Safety boundary

The adapter accepts only local targets from the validated assessment manifest. It performs no network access and executes no target code. DAST remains disabled because it is not implemented. Third-party and production targets are out of scope unless a future separately reviewed adapter enforces explicit authorization.

## Reproduction

```bash
python -m pytest python_tests/test_appsec.py
```

All inputs are treated as untrusted. File size and file count are bounded. Symlink files are rejected by the direct file inspection helpers; the adapter skips symlink entries during discovery. This does not claim race-free filesystem isolation against a concurrently mutated workspace.
