"""Local-first data profiling, drift analysis, and unsupervised anomaly detection.

CSV inputs are treated as untrusted data. The adapter is read-only, bounded,
network-free, and never includes raw cell values in findings or metadata.
Scikit-learn is optional; a robust median/MAD baseline remains available.
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass
import math
from pathlib import Path
import statistics

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .finding import EvidenceLocation, Finding, stable_fingerprint
from .secure_io import SecureIOError, read_workspace_file

MAX_DATASET_BYTES = 5 * 1024 * 1024
MAX_DATASETS = 20
MAX_ROWS = 5_000
MAX_COLUMNS = 64
MAX_CELL_CHARS = 4_096
MAX_FINDINGS_PER_DATASET = 50
_SENSITIVE_NAME_PARTS = (
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "email", "phone", "ssn", "social_security", "passport",
)


class DatasetInputError(ValueError):
    """A dataset was malformed or exceeded a declared safety bound."""


@dataclass(frozen=True, slots=True)
class Dataset:
    path: Path
    headers: tuple[str, ...]
    rows: tuple[dict[str, str], ...]


def _read_csv(path: Path, *, workspace_root: Path | None = None) -> Dataset:
    if workspace_root is None and (path.is_symlink() or not path.is_file()):
        raise DatasetInputError("dataset is not a regular file")
    try:
        if workspace_root is None:
            if path.stat().st_size > MAX_DATASET_BYTES:
                raise DatasetInputError("dataset exceeds byte limit")
            raw = path.read_bytes()
            if len(raw) > MAX_DATASET_BYTES:
                raise DatasetInputError("dataset exceeds byte limit")
        else:
            raw = read_workspace_file(path, workspace_root, max_bytes=MAX_DATASET_BYTES)
        text = raw.decode("utf-8-sig")
    except (OSError, UnicodeError, SecureIOError):
        raise DatasetInputError("dataset cannot be read as bounded UTF-8 without following symlinks") from None
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        headers = reader.fieldnames
        if not headers or len(headers) > MAX_COLUMNS:
            raise DatasetInputError("dataset has no header or too many columns")
        if len(set(headers)) != len(headers) or any(not item.strip() for item in headers):
            raise DatasetInputError("dataset headers are empty or duplicated")
        rows: list[dict[str, str]] = []
        for index, row in enumerate(reader):
            if index >= MAX_ROWS:
                raise DatasetInputError("dataset exceeds row limit")
            if None in row:
                raise DatasetInputError("dataset rows contain extra columns")
            normalized: dict[str, str] = {}
            for header in headers:
                value = row.get(header)
                if value is None:
                    value = ""
                if len(value) > MAX_CELL_CHARS:
                    raise DatasetInputError("dataset cell exceeds character limit")
                normalized[header] = value.strip()
            rows.append(normalized)
    except csv.Error:
        raise DatasetInputError("dataset CSV structure is malformed") from None
    if not rows:
        raise DatasetInputError("dataset contains no data rows")
    return Dataset(path=path, headers=tuple(headers), rows=tuple(rows))


def _numeric_columns(dataset: Dataset) -> dict[str, list[float | None]]:
    output: dict[str, list[float | None]] = {}
    for header in dataset.headers:
        values: list[float | None] = []
        nonempty = 0
        numeric = 0
        for row in dataset.rows:
            raw = row[header]
            if not raw:
                values.append(None)
                continue
            nonempty += 1
            try:
                value = float(raw)
            except ValueError:
                values.append(None)
                continue
            if math.isfinite(value):
                values.append(value)
                numeric += 1
            else:
                values.append(None)
        if nonempty and numeric / nonempty >= 0.9:
            output[header] = values
    return output


def _robust_scores(values: list[float]) -> list[float]:
    """Modified z-scores using MAD, with an IQR/zero-MAD fallback."""
    median = statistics.median(values)
    deviations = [abs(value - median) for value in values]
    mad = statistics.median(deviations)
    if mad > 0:
        return [0.67448975 * (value - median) / mad for value in values]
    ordered = sorted(values)
    if len(ordered) >= 4:
        q1 = statistics.median(ordered[: len(ordered) // 2])
        q3 = statistics.median(ordered[(len(ordered) + 1) // 2 :])
        iqr = q3 - q1
        if iqr > 0:
            return [(value - median) / (iqr / 1.349) for value in values]
    return [math.copysign(10.0, value - median) if value != median else 0.0 for value in values]


def _population_stability_index(reference: list[float], current: list[float]) -> float:
    combined = reference + current
    low, high = min(combined), max(combined)
    if low == high:
        return 0.0
    bins = 10
    width = (high - low) / bins

    def proportions(values: list[float]) -> list[float]:
        counts = [0] * bins
        for value in values:
            index = min(bins - 1, int((value - low) / width))
            counts[index] += 1
        return [(count + 0.5) / (len(values) + 0.5 * bins) for count in counts]

    expected = proportions(reference)
    actual = proportions(current)
    return sum((a - e) * math.log(a / e) for e, a in zip(expected, actual))


def _finding(
    *,
    path: str,
    row: int | None,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    evidence: str,
    remediation: str,
) -> Finding:
    locations = (EvidenceLocation(
        source_file=path,
        start_line=(row + 2) if row is not None else 1,
        end_line=(row + 2) if row is not None else 1,
        element_type="dataset_row" if row is not None else "dataset",
    ),)
    return Finding(
        schema_version="1.0",
        fingerprint=stable_fingerprint("data_intelligence", rule_id, title, locations),
        analyzer="data_intelligence",
        analyzer_version="0.1.0",
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        verification="unverified",
        locations=locations,
        evidence=(evidence,),
        remediation=remediation,
    )


def analyze_dataset(
    dataset: Dataset, workspace_root: Path, method_tracker: set[str] | None = None
) -> tuple[Finding, ...]:
    relative = dataset.path.resolve().relative_to(workspace_root.resolve()).as_posix()
    findings: list[Finding] = []
    row_count = len(dataset.rows)

    for header in dataset.headers:
        missing = sum(not row[header] for row in dataset.rows)
        rate = missing / row_count
        if rate >= 0.30:
            findings.append(_finding(
                path=relative, row=None, rule_id="DATA-QUALITY-MISSINGNESS",
                title="High missing-value rate",
                description="A column has a high proportion of missing values; downstream model behavior may be biased.",
                severity="medium" if rate >= 0.60 else "low",
                confidence="high",
                evidence=f"Column has {missing} missing values across {row_count} rows ({rate:.1%}); raw values omitted.",
                remediation="Review collection and missingness mechanisms; define an explicit, validated imputation policy.",
            ))
        if any(part in header.lower() for part in _SENSITIVE_NAME_PARTS):
            findings.append(_finding(
                path=relative, row=None, rule_id="DATA-GOVERNANCE-SENSITIVE-COLUMN-NAME",
                title="Potential sensitive-data column",
                description="A column name suggests credentials or personal data; this is a name-based signal, not proof that the values contain sensitive information.",
                severity="medium", confidence="low",
                evidence="Column name matched a conservative sensitive-data keyword rule; values were not inspected or emitted.",
                remediation="Confirm lawful purpose, minimize collection, restrict access, and avoid using secrets or direct identifiers as model features.",
            ))

    unique_rows = {tuple(row[header] for header in dataset.headers) for row in dataset.rows}
    duplicate_count = row_count - len(unique_rows)
    if duplicate_count and duplicate_count / row_count >= 0.05:
        findings.append(_finding(
            path=relative, row=None, rule_id="DATA-QUALITY-DUPLICATE-ROWS",
            title="Duplicate records detected",
            description="Repeated rows may distort training, evaluation, and aggregate statistics.",
            severity="low", confidence="high",
            evidence=f"{duplicate_count} duplicate rows detected among {row_count} rows; row contents omitted.",
            remediation="Determine whether duplicates are valid repeated events; deduplicate using a documented stable record key when appropriate.",
        ))

    numeric = _numeric_columns(dataset)
    for header, values in numeric.items():
        present = [value for value in values if value is not None]
        if len(present) >= 4 and len(set(present)) == 1:
            findings.append(_finding(
                path=relative, row=None, rule_id="DATA-QUALITY-CONSTANT-FEATURE",
                title="Constant numeric feature",
                description="A numeric feature has no observed variation and may add no predictive information.",
                severity="informational", confidence="high",
                evidence=f"Numeric feature has {len(present)} observed values and one distinct value; raw values omitted.",
                remediation="Check whether the feature is incorrectly populated or should be excluded from model training.",
            ))

    if row_count >= 20:
        midpoint = row_count // 2
        for header, values in numeric.items():
            first = [value for value in values[:midpoint] if value is not None]
            second = [value for value in values[midpoint:] if value is not None]
            if len(first) >= 8 and len(second) >= 8:
                psi = _population_stability_index(first, second)
                if psi >= 0.20:
                    findings.append(_finding(
                        path=relative, row=None, rule_id="DATA-DRIFT-PSI",
                        title="Potential numeric feature drift",
                        description="The feature distribution differs between the first and second dataset segments; temporal ordering and context must be validated.",
                        severity="medium" if psi >= 0.25 else "low",
                        confidence="medium",
                        evidence=f"Population Stability Index={psi:.3f} across two ordered halves; raw values omitted.",
                        remediation="Validate time ordering, segment comparability, upstream schema changes, and model performance before retraining.",
                    ))

    complete_indices = [
        index for index in range(row_count)
        if numeric and all(values[index] is not None for values in numeric.values())
    ]
    headers = tuple(numeric)
    if len(headers) and len(complete_indices) >= 8:
        matrix = [[float(numeric[header][index]) for header in headers] for index in complete_indices]
        labels: list[int] | None = None
        scores: list[float] = []
        method = "robust_mad"
        try:
            from sklearn.ensemble import IsolationForest  # type: ignore[import-not-found]

            model = IsolationForest(
                n_estimators=100,
                contamination="auto",
                random_state=42,
                max_samples=min(256, len(matrix)),
                n_jobs=1,
            )
            labels = model.fit_predict(matrix).tolist()
            scores = (-model.score_samples(matrix)).tolist()
            method = "isolation_forest"
        except ImportError:
            labels = None
        except (ValueError, FloatingPointError):
            labels = None

        if labels is None:
            per_column = [_robust_scores([row[column] for row in matrix]) for column in range(len(headers))]
            scores = [max(abs(per_column[column][index]) for column in range(len(headers))) for index in range(len(matrix))]
            labels = [-1 if score >= 3.5 else 1 for score in scores]
        if method_tracker is not None:
            method_tracker.add(method)

        anomalous = [
            (complete_indices[position], scores[position])
            for position, label in enumerate(labels) if label == -1
        ]
        for row_index, score in anomalous[:MAX_FINDINGS_PER_DATASET]:
            findings.append(_finding(
                path=relative, row=row_index, rule_id="ML-UNSUPERVISED-ANOMALY",
                title="Unusual multivariate record",
                description="An unsupervised model or robust statistical baseline marked this record as unusual relative to the supplied dataset; this is not evidence of fraud or malicious activity.",
                severity="medium", confidence="low",
                evidence=f"Method={method}; anomaly score={score:.6f}; features={len(headers)}; raw values omitted.",
                remediation="Review source context and data quality; validate with domain rules and independent evidence before taking action.",
            ))

    return tuple(findings[:MAX_FINDINGS_PER_DATASET])


class DataIntelligenceAdapter(SecurityAdapter):
    """Bounded CSV profiling and optional Isolation Forest analysis."""

    name = "data-intelligence"
    version = "0.1.0"
    domain = "data_science_ml"
    supported_target_kinds = frozenset({"repository", "source", "config", "artifact"})

    def analyze(self, context: AdapterContext) -> AdapterResult:
        candidates: set[Path] = set()
        for target in context.target_paths:
            if target.is_file() and target.suffix.lower() == ".csv":
                candidates.add(target)
            elif target.is_dir():
                for path in target.rglob("*.csv"):
                    if path.is_symlink():
                        continue
                    try:
                        resolved = path.resolve(strict=True)
                    except (OSError, RuntimeError):
                        continue
                    if resolved.is_relative_to(context.workspace_root):
                        candidates.add(resolved)
                    if len(candidates) >= MAX_DATASETS + 1:
                        break

        findings: list[Finding] = []
        failures = 0
        rows_analyzed = 0
        feature_count = 0
        methods: set[str] = set()
        for path in sorted(candidates)[:MAX_DATASETS]:
            try:
                dataset = _read_csv(path, workspace_root=context.workspace_root)
                rows_analyzed += len(dataset.rows)
                feature_count += len(_numeric_columns(dataset))
                dataset_findings = analyze_dataset(dataset, context.workspace_root, methods)
                findings.extend(dataset_findings)
            except DatasetInputError:
                failures += 1

        status = (
            AdapterStatus.SKIPPED if not candidates
            else AdapterStatus.PARTIAL if failures or len(candidates) > MAX_DATASETS
            else AdapterStatus.COMPLETED
        )
        limitations = [
            "CSV only; Parquet, Arrow, Excel, image, text embeddings, and streaming sources are not analyzed.",
            "Isolation Forest is used only when the optional scikit-learn extra is installed; otherwise a robust MAD baseline is used.",
            "No supervised prediction, label inference, automated retraining, model deployment, or decision automation.",
            "Anomaly and drift signals are unverified and require domain review; they do not establish fraud, attack, or causation.",
            "Raw dataset values are not copied into findings or execution metadata; source files are read-only.",
            "No network access, external data upload, or automatic remediation.",
        ]
        if failures:
            limitations.append(f"{failures} CSV file(s) were malformed or exceeded parser bounds; coverage is partial.")
        if not candidates:
            limitations.append("No eligible CSV datasets were found in the selected local targets.")
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=status,
            findings=tuple(findings),
            limitations=tuple(limitations),
            execution_metadata={
                "mode": "local_static_data_analysis",
                "network": "disabled",
                "datasets_considered": str(min(len(candidates), MAX_DATASETS)),
                "rows_analyzed": str(rows_analyzed),
                "features_analyzed": str(feature_count),
                "anomaly_method": ",".join(sorted(methods)) if methods else "not_run",
            },
        )
