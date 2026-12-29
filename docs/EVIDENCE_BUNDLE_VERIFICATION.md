# Evidence bundle verification

AegisChain retains raw reports and checksums as reviewable CI artifacts. A checksum proves byte consistency relative to a manifest; it does **not** prove that the source, scanner, host, or finding is trustworthy.

## Bundle contract

Every evidence directory must contain a root-level `SHA256SUMS.txt` generated after all evidence files have been written. The manifest uses GNU `sha256sum` format and lists every regular evidence file except itself. Nested paths are relative to the bundle root.

Verify a downloaded artifact before opening or importing its reports:

```bash
python scripts/validate_evidence_bundle.py ./native-provenance
```

The verifier checks:

- SHA-256 for each listed file.
- Missing and duplicate entries.
- Unlisted regular files (to catch evidence added after manifest generation).
- Absolute paths, parent traversal, Windows separators, symlinks, and non-regular entries.
- UTF-8 manifest readability and the required non-empty manifest.

A successful report includes the verified file count, total byte count, paths, and hashes. A failed verification exits non-zero and emits a concise JSON error to stderr.

## Trust boundaries

- A valid checksum manifest is integrity evidence, not authenticity or a digital signature.
- Keep the workflow run URL, exact source commit, artifact identifier, and download timestamp alongside the downloaded artifact.
- Compare the recorded source commit to the commit under review.
- Preserve the original artifact; do not regenerate its manifest after download to make a failed bundle pass.
- Do not interpret an informational Trivy report or an incomplete Foundry inventory as proof that an ecosystem is vulnerability-free.
- The verifier rejects symlinks and unlisted files by default. Use `--allow-unlisted` only for a deliberate local inspection workflow, never for release acceptance.

The validator is dependency-free and is intended for local evidence review and CI artifact validation.
