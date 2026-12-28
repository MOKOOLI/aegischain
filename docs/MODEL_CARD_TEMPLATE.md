# Model Card: [Model Name]

> Status: Draft / Research / Internal Evaluation / Approved for a bounded use
> Model version: [immutable version or artifact digest]
> Evaluation date: [UTC date]
> Owner: [team or accountable person]

## 1. Summary

- Model family and task:
- Intended output:
- Intended users:
- Decision supported:
- Human review required:

## 2. Intended use and prohibited use

### Intended use

- [Specific, bounded use case]

### Out of scope

- Autonomous security enforcement or blocking.
- Attribution of criminal intent from anomaly scores.
- Decisions about people without separately approved governance and validation.
- Production use outside the evaluated population and environment.

## 3. Data provenance and governance

- Dataset identifier and immutable digest:
- Collection source and authorization:
- Collection period and timezone:
- Label definition and labeler process:
- Known missingness, sampling bias, and class imbalance:
- Personal or sensitive data review:
- Retention and access controls:

Do not publish raw records, secrets, direct identifiers, or sensitive labels in this card.

## 4. Evaluation design

- Training/validation/test separation:
- Split strategy: random / group-aware / chronological / other
- Group or entity leakage controls:
- Duplicate and near-duplicate handling:
- Preprocessing fitted only on training data:
- Threshold selection performed on validation data:
- Final test set remained untouched during model selection: yes / no

## 5. Metrics

| Metric | Result | Interpretation / limitation |
|---|---:|---|
| Precision | [value] | Depends on threshold and prevalence |
| Recall | [value] | Depends on threshold and prevalence |
| Specificity | [value] | |
| F1 | [value] | |
| Balanced accuracy | [value] | Null if one class is absent |
| ROC AUC | [value] | Ranking discrimination, not calibration |
| Brier score | [value] | Lower is better for comparable probability tasks |

Include class counts, confusion matrix, threshold, uncertainty intervals, and subgroup metrics where appropriate.

## 6. Robustness and security

- Missing, malformed, and out-of-range input behavior:
- Distribution-shift evaluation:
- Adversarial evasion and poisoning tests:
- Model/data supply-chain integrity:
- Reproducibility seed and tool versions:
- Known failure modes:

## 7. Limitations and residual risks

- Population and environment boundaries:
- Known false-positive and false-negative patterns:
- Unmeasured subgroups:
- Calibration limitations:
- Monitoring gaps:

## 8. Monitoring and change management

- Drift indicators and alert thresholds:
- Re-evaluation trigger:
- Model rollback criteria:
- Approval and sign-off:
- Next review date:

## 9. Evidence

- Source commit:
- Dataset digest:
- Model artifact digest:
- Evaluation report:
- Test run:
- Independent reviewer:
