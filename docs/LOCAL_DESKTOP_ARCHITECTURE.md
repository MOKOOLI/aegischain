# Local desktop product architecture

## Product boundary

AegisChain should remain a reusable Python security-analysis core with a CLI. The desktop product is a local operator interface around that core, not a second implementation of the analysis engine. The first desktop release should target Windows and Linux; macOS follows after the packaging and sandbox matrix is reproducible.

The application is local-first. Assessment inputs, findings, evidence, policy decisions, and history remain on the user's machine by default. No telemetry, cloud account, hosted model, paid API, automatic upload, wallet, signing, or transaction feature is implied by this architecture.

## Proposed components

| Component | Responsibility | Trust boundary |
|---|---|---|
| React + TypeScript UI | Workspaces, manifest editor, run status, findings, evidence review | Untrusted presentation layer |
| Tauri v2 shell | Window lifecycle, OS integration, narrow command allowlist | Privileged desktop boundary |
| Python sidecar | Existing AegisChain CLI/core and future stable desktop-host protocol | Separate process; least privilege |
| SQLite | Local project metadata, run index, user preferences | Local data store; migrations and backups required |
| Evidence directory | Reports, manifests, tool logs, hashes, exported SARIF | User-controlled files; never execute on import |

Keep the existing Python package authoritative. Do not port analyzers or policy logic into TypeScript.

## UI-to-core communication

1. Tauri starts a versioned Python sidecar with an explicit executable path and a clean environment.
2. The UI invokes only named Tauri commands. It never constructs arbitrary shell commands or executable paths.
3. Tauri validates request shape, size, workspace selection, and allowed operation before forwarding a request.
4. The sidecar uses a versioned JSON Lines protocol over standard input/output. Standard error is reserved for bounded diagnostic logs.
5. Every request has a request ID, protocol version, operation name, and bounded payload. Every response has the same request ID and a typed success/error envelope.
6. The sidecar returns structured progress events and a final evidence-manifest reference. The UI cannot author execution-boundary attestations.
7. Process exit, timeout, malformed messages, oversized messages, and protocol-version mismatch fail closed and are visible to the user.

Do not expose a localhost HTTP server in the first desktop release. If a future browser dashboard needs HTTP, require explicit loopback binding, origin validation, CSRF protection, per-session random authentication, strict CORS, and tests against DNS rebinding and browser-origin abuse.

## Data and evidence

- SQLite stores metadata and indexes; report artifacts remain ordinary files under a user-selected AegisChain data directory.
- Store relative paths where possible and resolve them against an explicit workspace root.
- Use atomic writes, schema migrations, backup/restore tests, and documented retention controls.
- Imported manifests and reports are data, never executable code. Reject path traversal and symlink escapes.
- Preserve source commit, tool versions, invocation digests, execution-boundary status, timestamps, and artifact SHA-256 values.
- Do not store secrets, private keys, seed phrases, tokens, or credentials. Redact credential-like values from logs and exports.
- AI-generated explanations remain advisory and must never auto-approve an action or upgrade finding severity.

## Execution and authorization

- The desktop UI must display the exact local workspace and assessment scope before a run.
- Local fixtures are the default demonstration target.
- Any future external target requires explicit owner authorization and a bounded scope in the manifest.
- No automatic public-target scanning, exploit execution, wallet connection, transaction signing, or transfer operation.
- Sandboxed adapters remain opt-in. If Bubblewrap or its host preflight fails, the adapter must fail closed; never silently fall back to in-process execution.
- A successful process exit is not a hostile-code escape assessment or a VM guarantee.

## Packaging and release sequence

1. Stabilize and version the sidecar protocol while keeping CLI compatibility.
2. Add contract tests for request validation, progress, cancellation, timeout, crash recovery, and protocol-version negotiation.
3. Package the Python sidecar reproducibly for Windows and Linux; record Python/runtime and native-library versions.
4. Build a minimal Tauri shell that can list workspaces, validate a local manifest, run a synthetic fixture, and open the resulting evidence report.
5. Add SQLite migrations, backup/restore, and clean-profile install tests.
6. Sign platform installers and publish SHA-256 checksums and SBOMs with every release.
7. Add macOS only after its packaging and sandbox behavior have equivalent evidence.

## Desktop release exit criteria

- Clean-machine install, launch, update, uninstall, and data-retention tests pass on each supported OS.
- No arbitrary shell execution or unrestricted filesystem access is reachable from the UI.
- Sidecar protocol fuzz/negative tests pass; malformed or oversized requests fail closed.
- Local data backup and restore are verified.
- CI produces signed/reproducible release artifacts, checksums, and SBOMs.
- Sandbox positive execution is independently verified on each supported Linux host class before claiming isolation.
- Privacy and security documentation accurately describe all local data flows.

This is an architecture decision and implementation sequence, not a claim that a desktop application or installer already exists.
