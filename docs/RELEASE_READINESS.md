# Release Readiness Checklist

This checklist is a release gate, not a statement that AegisChain is production-ready. Complete it against one immutable release candidate commit and retain the evidence.

## 1. Source and build integrity
- [ ] Record the exact commit SHA, tag, Python version, Foundry version, Slither version, and dependency lock / resolved package versions.
- [ ] Build wheel and source distribution; validate metadata; install the wheel in a clean environment; smoke-test the installed CLI; retain checksums and build provenance.
- [ ] Confirm the release tree is clean and the tag points to the reviewed commit.
- [ ] Review all dependency changes and pin optional ML / cryptographic extras.
- [ ] Generate and review an SBOM; document licenses and known advisories.
- [ ] Verify no credentials, private keys, seed phrases, production datasets, or generated secrets are present in the source or artifacts.

## 2. Required automated validation
- [ ] Run the full Python test suite on the exact release candidate SHA.
- [ ] Run Foundry tests and Slither static analysis on the exact release candidate SHA.
- [ ] Run repository hygiene, dependency, and workflow checks.
- [ ] Retain native OS provenance, Trivy evidence, the scoped Foundry toolchain/submodule CycloneDX inventory, the configured vendored-root CycloneDX inventory, and the source-level Solidity import inventory. Treat Trivy as CI-image-only. Resolve exact identities and versions for all external Solidity imports and vendored dependencies, produce a complete package SBOM, and run an ecosystem-appropriate advisory scan before claiming full Solidity dependency coverage.
- [ ] Retain raw CI run URLs, job summaries, and test counts.
- [ ] Verify each downloaded evidence artifact with `python scripts/validate_evidence_bundle.py <artifact-directory>`; preserve the original artifact and compare its recorded source SHA.
- [ ] Confirm no required job is skipped, cancelled, or merely queued.

## 3. Sandbox and execution-boundary validation
- [ ] On a supported Linux host, run the sandbox preflight and retain the complete output.
- [ ] Run the manual positive Bubblewrap workflow on a dedicated runner labelled `aegischain-bwrap`; verify its exact source SHA and checksummed evidence artifact.
- [ ] Demonstrate a successful Bubblewrap namespace execution on a host where the required kernel features are available.
- [ ] Demonstrate that unavailable namespace / runtime configuration fails closed, with no in-process fallback.
- [ ] Test child metadata spoofing, malformed worker responses, duplicate JSON keys, invalid Unicode, and response-size limits.
- [ ] Confirm reports distinguish parent-observed Bubblewrap completion from in-process trusted execution.
- [ ] Do not describe Bubblewrap as a VM, kernel-integrity guarantee, or proven hostile-code escape boundary.

Hosted CI may only exercise the expected fail-closed path when runner namespace creation is unavailable. A green CI run alone does not prove successful live isolation on a supported host.

## 4. Evidence and trust controls
- [ ] Verify evidence-manifest digest and artifact references from a clean workspace.
- [ ] Verify detached Ed25519 signatures with an independently provisioned public key.
- [ ] Verify trusted-registry minimum-version and optional exact-digest rejection cases.
- [ ] Keep the rollback floor / expected digest outside the registry and evidence bundle.
- [ ] Verify approval receipts bind principal, tool, canonical action digest, validity window, and one-time nonce consumption.
- [ ] Confirm no test key or test approval verifier is described as production trust infrastructure.

## 5. Functional and safety review
- [ ] Run the documented local examples for chain snapshot, data intelligence, graph intelligence, model evaluation, and model robustness.
- [ ] Confirm input size, path, and resource limits behave as documented.
- [ ] Confirm raw dataset values and secrets are not copied into findings or reports.
- [ ] Keep ML, graph, chain, and AI-generated findings advisory and unverified until independently reproduced.
- [ ] Confirm all target operations are local / explicitly authorized and read-only by default.
- [ ] Confirm there is no wallet signing, transaction submission, public-chain deployment, or automatic remediation.

## 6. Documentation and publication
- [ ] Review README, threat model, architecture, operator guides, limitations, and responsible-use policy against the release candidate.
- [ ] Publish a security contact / vulnerability reporting path and response expectations.
- [ ] Publish release notes listing implemented capabilities, unsupported cases, and known limitations.
- [ ] Attach source archive, SBOM, test evidence, and checksums where applicable.
- [ ] Create a signed or otherwise independently verifiable release tag only after all gates pass.
- [ ] Do not claim production readiness, comprehensive detection, or guaranteed isolation without separate evidence.

## Current known release blockers
- A positive Bubblewrap execution on a supported host has not yet been independently demonstrated; the manual workflow requires an operator-managed runner labelled `aegischain-bwrap`.
- The Solidity source/import inventory now hashes 15 source files and resolves all 12 import references in the current main snapshot. The new vendored-root inventory hashes configured Foundry library roots and resolves exact package versions from supported lockfiles; it does not claim coverage of unsupported lockfiles or all dependency ecosystems. Both inventories remain incomplete and do not perform advisory scans.
- Native OS provenance and an informational Trivy scan of the ephemeral Ubuntu CI runner rootfs are captured. Findings still require triage and are not application vulnerabilities by default; this is not coverage of supported deployment OS targets. A scoped Foundry CycloneDX inventory now records the toolchain and submodule state, but is marked incomplete and is not an advisory scan.
- Production identity / signature-verification services and production RAG infrastructure are not bundled.
- AI and ML findings remain advisory; human review and independent reproduction are required.
- No GitHub Release has been published as part of this integration work.

A release is ready only when every applicable gate is checked with retained evidence and the security review is recorded.
