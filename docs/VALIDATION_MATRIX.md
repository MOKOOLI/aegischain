# Validation Matrix

This document distinguishes implemented test cases from CI-verified results. Update the status only from an observed workflow run for the current branch head.

| Area | Test / evidence | Expected result | Status |
|---|---|---|---|
| Reentrancy | Vulnerable vault local attacker fixture | Drain reproduced | CI passed on foundation run |
| Reentrancy | CEI vault with same attacker pattern | Revert; victim funds preserved | CI passed on foundation run |
| Oracle | Vulnerable consumer with stale answer | Stale answer accepted by intentionally vulnerable fixture | CI passed on expanded run |
| Oracle | Secure consumer with stale answer | Revert | CI passed on expanded run |
| Oracle | Secure consumer with zero answer | Revert | CI passed on expanded run |
| Oracle | Secure consumer with incomplete round | Revert | CI passed on expanded run |
| Oracle | Secure consumer with future timestamp | Revert | Added after last Foundry run; pending CI |
| Python | Finding normalization and stable fingerprint | Valid normalized finding; deterministic identity | CI passed |
| Python | SARIF 2.1.0 export | Valid structure and preserved unverified state | CI passed |
| Agent policy | Unknown tool / missing principal / oversized arguments | Deny | CI passed |
| Agent policy | Destructive action without approval | Approval required | CI passed |
| Slither | Pinned static analysis | Generate raw JSON and normalized evidence artifact | Detector output observed; successful CI artifact upload pending |
| Formatting | `forge fmt --check` | No diff | Corrected after the last formatting failure; pending fresh CI |

## Interpretation

- A passing test validates only the property and fixture it exercises.
- Intentionally vulnerable fixtures are expected to trigger scanner findings.
- Scanner exit codes must be configured so expected findings are captured as evidence rather than confused with analyzer execution failure.
- Imported findings remain unverified until independently reproduced and reviewed.
- Never mark a row as CI-passed based on a different commit than the current branch head.
