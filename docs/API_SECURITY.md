# API Security Baseline

## Scope

AegisChain's API security baseline is a bounded, local-only static analyzer for OpenAPI JSON (3.0/3.1), Swagger 2.0 JSON, and JSON configuration files. Swagger 2.0 transport schemes and query API-key definitions are checked. It does not send requests, enumerate remote endpoints, resolve remote references, or execute application code.

## Rules

| Rule | Signal | Default severity |
|---|---|---|
| API-AUTH-001 | An operation has no effective security declaration, an empty security array, or an anonymous alternative | Medium |
| API-AUTH-002 | API key security scheme or credential-like parameter is placed in a URL query | High |
| API-TRANSPORT-001 | A declared OpenAPI server URL uses HTTP | High |
| API-CORS-001 | JSON configuration explicitly allows wildcard origins | Medium |

Findings remain **unverified** with medium confidence. Severity and confidence are separate. A public endpoint may be intentional; a server URL may be a template or development-only value; and a CORS wildcard may be constrained by other controls. Human review is required.

## Important semantics

- Operation-level `security` overrides path-level and root-level declarations, including an explicit empty array.
- An empty Security Requirement Object (`{}`) is an anonymous alternative.
- Query parameters named like API keys or tokens are flagged as a transport risk, not proof that a live credential exists.
- Rate-limit controls are not reported as missing. OpenAPI's lack of a rate-limit declaration does not prove that runtime rate limiting is absent.
- Duplicate JSON keys are rejected; local and remote `$ref` references are not resolved, so referenced parameters or security schemes may be outside the analyzer's view.

## Limits

- JSON only. YAML OpenAPI documents are unsupported to keep the baseline dependency-free and deterministic.
- No DAST, endpoint probing, authentication bypass testing, CORS preflight testing, TLS handshake inspection, rate-limit testing, CVE lookup, or cloud/API control-plane access.
- JSON files are bounded by 2 MB; discovery is bounded to 2,000 files and 50,000 configuration nodes.
- Symlink files are rejected and symlink directories are not traversed. File-system race resistance beyond these checks is not claimed.
- An empty result is not proof that an API is secure.

## Safe validation

Use synthetic OpenAPI and JSON fixtures in the repository test suite. Only test deployed APIs when the owner has provided explicit written authorization and a narrowly defined scope. This module itself never performs network activity.
