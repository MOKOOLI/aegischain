# Contributing

Thanks for helping improve AegisChain.

## Before opening a pull request

1. Read [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
2. Keep changes scoped to one coherent concern.
3. Add or update tests for behavior changes.
4. Never add secrets, live credentials, seed phrases, or production data.
5. Explain the evidence supporting any security claim.

## Development

- Solidity tests: `forge test -vvv`
- Formatting: `forge fmt --check`
- Review the diff for accidental artifacts: `git diff --check`

## Security findings

A scanner alert alone is not proof. Include affected code, preconditions, impact, a minimal reproduction, and a regression test where possible. Clearly distinguish confirmed findings from hypotheses and false positives.

## Pull requests

Describe the threat addressed, design trade-offs, tests executed, and any remaining limitations. Do not claim tests passed unless they were actually run.
