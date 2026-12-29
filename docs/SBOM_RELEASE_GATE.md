# Software bill of materials and dependency release gate

## Purpose

Every distributable AegisChain build must ship with a machine-readable SBOM and a dependency review record tied to the exact source commit and build environment. An SBOM is an inventory, not a security certification.

## Coverage

The release inventory must distinguish these dependency classes:

- Python runtime dependencies, including optional extras actually bundled in the artifact.
- Python build and development dependencies used to produce or test the artifact.
- Solidity/Foundry libraries and compiler/toolchain versions.
- Desktop-shell and frontend dependencies when the Tauri product is introduced.
- Native libraries and operating-system runtime assumptions in packaged sidecars.

Do not represent optional dependencies as bundled unless they are included in the selected distribution. Do not omit build-time dependencies from the separate build-environment inventory.

## Required outputs

For each immutable release candidate, retain:

1. CycloneDX JSON SBOM (preferred interchange artifact; use a supported current specification version).
2. A dependency inventory for Python and Foundry, with exact versions and source provenance.
3. A vulnerability/advisory scan result with scanner name/version, database timestamp, and explicit exit status.
4. A triage record for every actionable advisory: affected component/version, fixed version if known, reachability context, disposition, owner, and rationale.
5. SHA-256 checksums for the SBOM, scan report, and distributable artifacts.
6. The source commit SHA, workflow run URL, build environment, compiler/runtime versions, and artifact retention reference.

## Generation and review policy

- Generate the SBOM from the exact environment used to build the release artifact, not from a developer's unrelated global environment.
- Keep runtime and build/test dependency inventories separate.
- Include transitive dependencies and component identifiers where the generator can establish them.
- Record direct dependencies from pyproject.toml and optional extras separately.
- Include the Foundry submodule revision and Solidity compiler version.
- Fail the release gate if generation fails, output is empty, the source SHA does not match the release candidate, or checksums cannot be verified.
- Review advisories using a pinned scanner version and record the vulnerability database timestamp. A clean scan means no matching advisory was returned by that scanner/database at that time; it is not proof of absence of vulnerabilities.
- Do not automatically suppress findings based only on severity, development-only classification, or lack of a known exploit. Document each accepted risk.
- Do not upload private source, credentials, local datasets, or user assessment reports to public SBOM services.

## CI integration plan

Add a dedicated CI job that:

1. Checks out the exact commit and records git rev-parse HEAD.
2. Installs the same pinned Python extras used by the candidate build.
3. Generates a CycloneDX environment SBOM and a separate build-tool inventory.
4. Runs dependency advisory checks with a pinned scanner and preserves raw output.
5. Verifies non-empty outputs and computes SHA-256 checksums.
6. Uploads evidence as a short-lived CI artifact; release assets are published only after the release gate is approved.

The initial repository has no mandatory Python runtime dependencies in its base install; optional ml and signatures extras add packages. The SBOM job must make that distinction explicit rather than presenting the base package as the full release environment.

## Current CI implementation

The `Python SBOM and dependency advisory gate` job in `.github/workflows/security-ci.yml` now generates two validated CycloneDX 1.7 JSON inventories: a runtime environment (base package plus the declared `ml` and `signatures` extras) and the broader CI validation environment (including `dev` dependencies and the pinned evidence tools). It records source SHA, Python/pip/Foundry versions, Foundry submodule revisions, and remappings; runs `pip-audit` against the installed CI environment; writes SHA-256 checksums; and uploads the evidence as the `supply-chain-evidence` artifact.

The job records the pip-audit tool version, advisory service, scan start/end timestamps, and exit code. The job fails when the audit tool finds known vulnerabilities (exit code 1), while preserving the JSON report first. Operational audit failures (exit codes greater than 1) fail immediately. The PyPI advisory service does not expose a versioned database snapshot timestamp through this CLI; the scan timestamps therefore identify when the query was made, not the publication time of each advisory. A successful job means only that this scanner/database returned no known findings for the audited Python environment at that run; it does not cover Solidity dependency vulnerabilities, native OS libraries, malicious packages, or unknown vulnerabilities. The Slither JSON artifact remains analyzer evidence and is not an SBOM.

The Python SBOM job is validated on the default branch. A separate native provenance job records the Ubuntu runner's installed dpkg package snapshot and Trivy OS-only rootfs findings, with checksums. A separate scoped CycloneDX 1.6 Foundry inventory records Forge/Cast/solc versions, Solidity source-unit-list digest, and exact Git submodule revisions. The current repository has no declared Git submodules. The Foundry BOM is deliberately marked incomplete because it does not resolve every Solidity import or vendored library, and it is not an advisory scan. Solidity/Foundry/solc vulnerability coverage and supported deployment-OS scanning remain open; a successful Python audit must never be presented as coverage of those ecosystems.

## Acceptance checklist

- [ ] SBOM generated from the exact candidate environment.
- [ ] Runtime, optional, and build dependencies classified.
- [ ] Foundry and compiler provenance recorded.
- [x] Native OS package inventory and informational CI-runner Trivy report retained and explicitly distinguished from deployment-OS coverage.\n- [x] Scoped Foundry toolchain/submodule CycloneDX inventory retained; composition remains incomplete until all Solidity imports and vendored dependencies are resolved.
- [ ] Complete Solidity/Foundry/solc advisory coverage and scan supported deployment OS targets; keep the incomplete Foundry inventory from being mistaken for complete dependency coverage.
- [ ] Advisory scan completed with timestamped database/version metadata.
- [ ] Every actionable advisory triaged.
- [ ] SBOM, scan report, and release artifact checksums verified.
- [ ] CI artifact tied to immutable source SHA.
