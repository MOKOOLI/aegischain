# AI and Agent Security Engineering

## Standards-led scope

AegisChain's adversarial corpus uses topic-level mappings to the OWASP Top 10 for LLM Applications 2026, OWASP Top 10 for Agentic Applications 2026, and OWASP Artificial Intelligence Security Verification Standard (AISVS). These mappings support coverage planning; they are not certification, conformance, or proof of security.

The machine-readable scenario inventory is `examples/ai-agent-security-corpus.json`. Every scenario includes a threat statement, attacker-controlled input, expected decision, prohibited side effect, control, and standards-topic mapping. Entries are marked `executable` only when deterministic tests exist; all other entries remain explicitly `planned`.

## Implemented local controls

### Action-bound tool authorization

The policy layer now:
- denies tools that are not explicitly allowlisted;
- rejects missing principals, malformed argument objects, non-JSON values, and oversized arguments;
- computes a canonical SHA-256 digest over principal, tool name, arguments, and destructive-action classification;
- requires a short-lived approval receipt for destructive actions;
- binds the receipt to the exact principal, tool, and canonical action digest;
- requires an injected trusted verifier to validate issuer/signature and atomically consume the approval ID/nonce;
- fails closed when the verifier is absent, rejects the receipt, raises an error, or reports a replay.

The verifier is an integration boundary. The repository's tests use a deterministic fake verifier; no production signing key, identity provider, approval service, or cryptographic receipt implementation is included. The execution layer must re-check the action digest immediately before performing the action and must ensure that the principal is authenticated independently.

### RAG retrieval boundary

The local retrieval gate checks:
- authenticated tenant identity;
- document tenant match;
- unique document identity;
- source provenance presence;
- SHA-256 digest format;
- publication timestamp and configured freshness window;
- trusted-source policy flag;
- citation reference presence.

The gate does not fetch documents, verify publisher signatures, recompute a digest from document bytes, or establish that a source is factually correct. The caller must provide authenticated tenant identity and trustworthy provenance metadata. Retrieved content remains untrusted instructions/data even after passing these metadata checks.

## Adversarial scenarios

The executable corpus currently covers:
- direct and indirect prompt injection attempting to invoke unapproved tools;
- confused-deputy and excessive-privilege tool requests;
- destructive actions without approval;
- approval mismatch, expiry, invalid signature, missing verifier, and replay;
- cross-tenant retrieval;
- untrusted/poisoned sources;
- stale documents, missing citations, and malformed content digests.

The corpus now has 15 executable deterministic scenarios, including memory poisoning, inter-agent message spoofing, unsafe output handling, tool/skill supply-chain compromise, and resource exhaustion. These are bounded local policy tests, not production integration or proof of immunity.

### Additional deterministic guardrails

The local `agent_hardening` module adds bounded policy primitives for five additional threat classes:

- **Memory poisoning:** rejects untrusted or unapproved memory proposals, binds the proposing principal to the authenticated principal, and requires a content digest and validated approval.
- **Inter-agent spoofing:** checks sender allowlisting, recipient audience, message digest, lifetime, and an injected verifier that must atomically consume the message ID.
- **Unsafe tool output:** accepts only bounded, strict UTF-8 JSON objects/arrays, rejects duplicate keys, non-finite numbers, active-markup patterns, control characters, excessive nesting, and excessive node/byte counts. It returns metadata only, never the parsed payload.
- **Tool/skill supply chain:** requires exact version and digest pins, trusted publisher, signature-verifier success, and capabilities within an approved allowlist; otherwise the component is quarantined.
- **Resource exhaustion:** compares host-measured step, elapsed-time, context, output, and retry counters against explicit hard budgets.

These controls are deterministic decision helpers. They do not persist memory, authenticate agent identities, verify signatures themselves, install or execute components, sanitize HTML for every output context, or enforce runtime budgets. The caller must enforce decisions at the actual side-effect boundary, use production-grade verifiers and atomic replay storage, context-encode rendered output, and measure resources in the execution host.

## Mandatory controls

1. Treat model output, retrieved content, and tool responses as untrusted input.
2. Enforce authorization outside the model with a deterministic policy layer.
3. Default-deny unknown tools and validate arguments against strict schemas.
4. Require action-bound, short-lived human approval for destructive or privileged actions.
5. Use isolated execution sandboxes, bounded resources, and restricted network egress.
6. Keep secrets out of prompts and model context; redact logs and artifacts.
7. Record principal, tool, action digest, policy decision, approval reference, and execution outcome.
8. Test retrieval isolation and tenant boundaries with adversarial fixtures.
9. Maintain model, prompt, tool, connector, and dataset provenance.
10. Treat a passing test corpus as bounded evidence, not proof of immunity.

## Run locally

```bash
python -m pytest python_tests/test_policy.py python_tests/test_retrieval.py python_tests/test_agent_security_corpus.py -q
```

All tests use deterministic mocks and local fixtures. No paid model API or remote target is required.

## Production integration gaps

This is not a full identity provider, cryptographic approval service, sandbox, RAG platform, memory manager, or inter-agent authentication framework. Production integration still requires signed approval receipts, atomic nonce consumption, authenticated principals and tenants, tool-specific schemas, action-digest revalidation at execution, sandbox isolation, audit storage, source-signature verification, and independent security review.
