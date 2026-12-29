# Model Evaluation

## Purpose

AegisChain includes a deterministic, dependency-free evaluation utility for binary classifiers. It evaluates already-produced labels and probability-like scores; it does not train a model or claim that a model is safe for deployment.

## Implemented metrics

- Confusion matrix: true positives, false positives, true negatives, false negatives.
- Precision, recall, specificity, and F1 at an explicit threshold.
- Balanced accuracy when both classes are present.
- Tie-aware ROC AUC using average ranks.
- Brier score for probability quality.

## Example

\`\`\`python
from aegischain.model_evaluation import evaluate_binary_classifier

result = evaluate_binary_classifier(
    y_true=[0, 0, 1, 1],
    y_score=[0.05, 0.20, 0.80, 0.95],
    threshold=0.50,
)
print(result.to_dict())
\`\`\`

## Unified assessment adapter\n\nThe local adapter recognizes a CSV containing `y_true` and `y_score` columns. It uses a fixed threshold of 0.5 and places the resulting metrics in the unified assessment execution metadata. The adapter evaluates only the first eligible dataset in sorted path order; multiple datasets are reported as partial coverage rather than silently aggregated.\n\nExample: `examples/datasets/synthetic-classifier.evaluation.csv`\n\n```bash\naegis validate-manifest --manifest examples/local-model-evaluation.json\naegis run-assessment --manifest examples/local-model-evaluation.json --workspace-root . --output-dir build/model-evaluation-report\n```\n\n## Paired score robustness\n\nA second adapter recognizes a CSV containing `y_true`, `clean_score`, and `perturbed_score`. It reports prediction flip rate, mean and maximum absolute score shift, clean/perturbed accuracy, and ROC AUC delta. The perturbed scores must be supplied by the user; the tool does not generate adversarial examples or attack a model endpoint.\n\n```bash\naegis validate-manifest --manifest examples/local-model-robustness.json\naegis run-assessment --manifest examples/local-model-robustness.json --workspace-root . --output-dir build/model-robustness-report\n```\n\nThis is a sensitivity evaluation, not a formal robustness certificate. A small score shift can still flip decisions near the threshold; a large shift may not change predictions. Interpret both continuous shifts and thresholded outcomes.\n\n## Interpretation

- ROC AUC measures ranking discrimination and does not establish probability calibration.
- Brier score is a mean squared probability error; lower is better for comparable datasets.
- Precision and recall depend on the chosen threshold and class prevalence.
- Balanced accuracy and ROC AUC are undefined for a single-class evaluation sample and are returned as null.
- Threshold selection must be performed on validation data, not tuned against the final test set.
- Evaluation data must be separated from training data. For related entities, use group-aware splits; for time-dependent data, use chronological splits. Avoid entity, transaction, or time-window leakage.
- Report confidence intervals and subgroup performance before making consequential decisions; those capabilities are not implemented here.

## Safety and scope

The evaluator accepts at most 100,000 samples, rejects non-finite/out-of-range scores, and performs no network access. It does not choose a threshold, infer labels, train models, run adversarial attacks, or automate security decisions.
