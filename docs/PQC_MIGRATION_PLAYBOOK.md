# PQC migration playbook

This playbook turns local cryptographic inventory signals into a reviewable migration record. It is intentionally separate from vulnerability severity: an algorithm can be a migration concern without being an exploitable vulnerability in the observed component.

## Start with evidence, not an algorithm label

The crypto inventory is bounded source/config text inspection. A match for RSA, ECDSA, X25519, TLS, OpenSSL, AES, or SHA is a low-confidence, unverified signal. It does not prove runtime use, key size, negotiated cipher suite, vulnerable configuration, or impact. First confirm the component owner, source commit, call path, protocol role, and whether the reference is active code, test code, documentation, or dead configuration.

Never copy private keys, certificates containing sensitive private material, passwords, seed phrases, or other secrets into the workbook. The inventory intentionally omits matched source-line contents.

## Use standards by cryptographic role

| Reference | Standardized role | Questions before adoption |
|---|---|---|
| NIST FIPS 203 / ML-KEM | Key encapsulation / shared-secret establishment | Which protocol carries it? Do peers and libraries support it? Is hybrid transition required? |
| NIST FIPS 204 / ML-DSA | Digital signatures | Are signature size, verification cost, certificate formats, and peer support acceptable? |
| NIST FIPS 205 / SLH-DSA | Stateless hash-based digital signatures | Can the system accommodate larger signatures and operational costs? |
| NIST IR 8547 | Transition planning guidance | Which systems and data lifetimes should be prioritized, and what transition milestones apply? |

These are standards references, not drop-in replacements or a substitute for threat modeling. Do not select an algorithm without understanding its role, the protocol, ecosystem support, and deployment constraints.

## Seven-step review

1. **Validate the signal.** Confirm source location, target commit, owner, and whether the match reflects actual code or merely a mention.
2. **Map the role.** Separate key establishment, signatures, symmetric encryption, hashing, MAC/KDF, and protocol negotiation.
3. **Assess data lifetime.** Consider confidentiality duration, exposure, and capture-now-decrypt-later relevance.
4. **Record constraints.** Include provider versions, peer support, certificates, HSMs, hardware, embedded/mobile clients, latency, throughput, and message-size budgets.
5. **Choose a transition design.** Cite the relevant standard and document hybrid/staged transition assumptions where appropriate. A token match alone must never trigger replacement.
6. **Pilot safely.** Use non-production systems; test interoperability, performance, observability, key lifecycle, rollback, and failure modes.
7. **Approve and track.** Record the human approval, owner, evidence, status, and next review. Exceptions require a rationale and expiry date.

## Status model

- `not_assessed`: inventory signal exists but its actual role or impact is not yet confirmed.
- `planned`: an approved migration plan exists, but no pilot is complete.
- `pilot`: a bounded non-production trial is underway or has completed.
- `deployed`: production transition is supported by retained deployment evidence and approval.
- `exception`: an explicit, time-bounded exception is approved with an owner and review date.

Keep this status separate from severity. A migration can be planned for strategic reasons while the current finding remains informational and unverified.

## Machine-readable template

Start from [the PQC migration workbook](../examples/pqc-migration-workbook.json). It provides a schema version, standards role map, blank assessment fields, seven evidence-gated workflow steps, and safety rules. It is a template, not an assessment of any particular repository or deployment.

## Current implementation boundary

AegisChain does not currently parse certificates or private keys, inspect binaries, resolve transitive dependencies, observe live TLS negotiation, validate HSMs, or determine runtime algorithm use. The workbook is a human-reviewed planning artifact; it does not automate migration or alter cryptographic configuration.
