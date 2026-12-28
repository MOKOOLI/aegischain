# Evidence provenance manifest

AegisChain can emit a deterministic, content-addressed manifest for local
evidence artifacts. Each eligible artifact is read through the descriptor-based
workspace reader (no symlink following), bounded by a configurable byte limit,
and represented by its relative path, byte count, and SHA-256 digest.

## Guarantees and non-guarantees

- The manifest is stable for the same assessment ID, source commit, references,
  and artifact bytes.
- Duplicate references are collapsed and entries are sorted by path.
- Missing, unsafe, symlinked, non-regular, or oversized artifacts are explicitly
  marked unavailable; they are not silently treated as evidence-free success.
- Evidence bytes are never copied into the provenance manifest.
- A digest detects later byte changes when recomputed against the same artifact.

A SHA-256 digest does **not** establish artifact authorship, trustworthy time,
chain of custody, source authenticity, analyzer correctness, or the truth of a
finding. A source commit is recorded only when the caller supplies a full Git
object ID; the library does not infer a commit from an untrusted environment.
Unavailable artifacts require operator review. The manifest is not digitally
signed and is not an immutable audit log.

Default per-artifact bound: 20 MiB. Maximum references: 100. Only workspace-
relative regular files are eligible.
