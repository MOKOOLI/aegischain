# Data Intelligence: ML and Data Science

## Purpose

The \`data_science_ml\` domain adds privacy-aware, local-first dataset analysis to AegisChain. It is designed to support security telemetry, blockchain event exports, application logs, and other explicitly authorized datasets without uploading data to an external service.

## Implemented capabilities

- Bounded UTF-8 CSV parsing with limits on file size, row count, column count, and cell length.
- Data-quality signals for high missingness, duplicate rows, and constant numeric features.
- Conservative column-name signals for possible credentials or personal data; values are not inspected for this rule.
- Population Stability Index (PSI) comparisons between the first and second ordered dataset halves.
- Robust median/MAD anomaly baseline when scikit-learn is unavailable.
- Optional local scikit-learn Isolation Forest with fixed random seed and single-thread execution.
- Normalized, unverified findings with source-row locations and bounded evidence descriptions.
- Explicit partial/skipped coverage when inputs are malformed or no eligible CSV is present.

## Installation

Core AegisChain remains dependency-free. To enable the optional Isolation Forest implementation:

\`\`\`bash
python -m pip install -e ".[dev,ml]"
python -m pytest
\`\`\`

The optional scikit-learn dependency is pinned in \`pyproject.toml\`. Without it, the adapter uses the robust MAD baseline.

## Example manifest

\`\`\`json
{
  "schema_version": "1.0",
  "assessment_id": "local-data-review",
  "authorization": {
    "authorized": true,
    "scope_description": "Locally owned synthetic or explicitly authorized CSV datasets"
  },
  "targets": [
    {"kind": "repository", "path": "examples/datasets"}
  ],
  "modules": {
    "data_science_ml": true
  }
}
\`\`\`

The \`datasets\` directory must exist inside the workspace root. Only CSV files are currently considered.

## Interpretation

- An anomaly score is a prioritization signal, not proof of fraud, compromise, or malicious intent.
- PSI is sensitive to sample size, binning, seasonality, and ordering. The adapter compares ordered halves; users must validate that the split is meaningful.
- Missingness, duplicates, and constant features may be expected in a valid dataset.
- All findings remain \`unverified\`; a human must validate context before making operational decisions.
- No supervised prediction, automatic model training pipeline, retraining, model deployment, or automated blocking is implemented.

## Privacy and safety boundaries

- No network access or external data upload.
- Input files are opened read-only using descriptor-relative, no-follow traversal when invoked through an assessment context; symlinked parent components and final-file symlinks are rejected.
- The standalone CSV parser retains a compatibility path for direct in-process tests; production assessment adapters always supply the validated workspace root.
- Raw cell values and complete sensitive column names are not copied into findings.
- Findings include only bounded summary statistics and relative file/row locations.
- CSV parser limits constrain local resource use, but this adapter is not a hardened sandbox for hostile files.
- Do not use production personal data, credentials, private keys, or regulated records in public test fixtures.

## Planned research directions

1. Temporal cross-validation and drift evaluation.
2. Graph-based features for transaction and dependency networks.
3. Adversarial ML fixtures for data poisoning, evasion, and leakage.
4. Explainability and calibration for supervised risk models.
5. Model cards, dataset cards, and reproducible evaluation artifacts.
