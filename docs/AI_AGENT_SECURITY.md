# AI and Agent Security Engineering

## Standards-led scope

AegisChain's AI security module will map tests to the OWASP Top 10 for LLM Applications, OWASP Top 10 for Agentic Applications, and OWASP Artificial Intelligence Security Verification Standard (AISVS). Framework mappings are references for coverage, not claims of certification.

## Threat classes to test

- Direct and indirect prompt injection, including instructions embedded in retrieved documents, code comments, web pages, and tool output.
- Excessive agency: tools with permissions broader than the user's intent.
- Broken tool authorization, confused-deputy behavior, and missing action-level approval.
- RAG data leakage, cross-tenant retrieval, poisoned or stale sources, and citation mismatch.
- Insecure output handling, unsafe deserialization, and code execution paths.
- Agent memory poisoning, untrusted state transitions, and inter-agent message spoofing.
- Model denial of service, resource exhaustion, and sensitive information disclosure.
- Supply-chain risks in models, plugins, skills, MCP servers, tools, prompts, and datasets.

## Mandatory controls

1. Treat model output, retrieved content, and tool responses as untrusted input.
2. Enforce authorization outside the model with a deterministic policy layer.
3. Default-deny unknown tools and validate arguments against strict schemas.
4. Require explicit human approval for destructive, financial, publication, or privilege-changing actions.
5. Use isolated execution sandboxes, bounded resources, and restricted network egress.
6. Keep secrets out of prompts and model context; redact logs and artifacts.
7. Record principal, tool, arguments (safely redacted), policy decision, approval, and execution outcome.
8. Test retrieval isolation and tenant boundaries with adversarial fixtures.
9. Maintain model, prompt, tool, connector, and dataset provenance.
10. Treat a passing test corpus as bounded evidence, not proof of immunity.

## Initial code boundary

The Python policy primitive is a fail-closed authorization helper for allowlisted tools and destructive-action approval. It is not a full identity provider, schema validator, sandbox, or execution gateway. Production integration must add authenticated principals, tool-specific schemas, isolation, rate limits, audit storage, and independent security review.

## Test corpus design

Every scenario should include:
- Attacker-controlled input and trust-boundary description.
- Expected policy decision and prohibited side effect.
- Reproducible fixture and test identifier.
- Control mapping and remediation guidance.
- Regression test for any fixed weakness.
