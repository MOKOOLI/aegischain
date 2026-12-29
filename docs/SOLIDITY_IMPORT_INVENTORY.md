# Solidity source and import inventory

The native provenance job now records a source-level inventory of every Solidity file under the configured Foundry roots (`src`, `test`, `script`, and `libs` as declared in `foundry.toml`). Each source record includes a SHA-256 digest, byte size, and parsed import references with source line numbers.

## Resolution states

- `resolved_relative`: a relative import resolves to a file inside the repository.
- `resolved_remapped`: a Foundry remapping resolves the import to a file inside the repository.
- `resolved_root`: the import path resolves directly inside the repository.
- `unresolved_external`: an import appears to refer to an external package or source. Its package hint is only a path-derived clue; no version or advisory status is inferred.
- `unresolved_local`: a relative or remapped import does not resolve to an in-repository file. CI fails on this state.

Remappings are sorted longest-prefix-first. Contextual remappings are reduced to their prefix for inventory resolution; the report retains the matched prefix and target. Symlinked source roots are rejected and symlinked source files are not followed. Resolved files must remain inside the repository root.

## What this establishes

The report provides reproducible source-file hashes, import references, local resolution evidence, remapping context, and a count of unresolved external references. It improves on a compiler tree listing because it preserves the actual source import statements and can flag broken local references.

## What it does not establish

This is not a complete package SBOM and it does not query OSV, GitHub Advisory Database, NVD, or another advisory service. It does not infer exact package versions from import prefixes, prove runtime reachability, inspect deployed bytecode, or prove that an unresolved external package is safe. The JSON explicitly records `advisory_status: not_scanned` and `advisory_scans_performed: 0`. Keep the broader Foundry CycloneDX composition marked incomplete until package identity/version resolution and ecosystem advisory coverage are implemented.

The generated artifact is `solidity-import-inventory.json` inside `native-provenance-evidence`, alongside the host/toolchain snapshot and Foundry dependency tree.
