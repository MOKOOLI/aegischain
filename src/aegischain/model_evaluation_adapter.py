"""Unified adapter for evaluating local, explicitly scoped model score CSV files."""
from __future__ import annotations

from pathlib import Path

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .data_intelligence import Dataset, DatasetInputError, _read_csv
from .model_evaluation import evaluate_binary_classifier

MAX_MODEL_EVALUATION_FILES = 10


class ModelEvaluationAdapter(SecurityAdapter):
    """Evaluate one bounded CSV containing y_true and y_score columns."""

    name = "model-evaluation"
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
                    if len(candidates) >= MAX_MODEL_EVALUATION_FILES + 1:
                        break

        eligible: list[tuple[Path, Dataset]] = []
        failures = 0
        for path in sorted(candidates)[:MAX_MODEL_EVALUATION_FILES]:
            try:
                dataset = _read_csv(path, workspace_root=context.workspace_root)
            except DatasetInputError:
                if ".evaluation." in path.name:
                    failures += 1
                continue
            if {"y_true", "y_score"}.issubset(dataset.headers):
                eligible.append((path, dataset))

        if not eligible:
            status = AdapterStatus.PARTIAL if failures else AdapterStatus.SKIPPED
            return AdapterResult(
                adapter_name=self.name,
                adapter_version=self.version,
                domain=self.domain,
                status=status,
                evidence_artifacts=(path.relative_to(context.workspace_root).as_posix(),) if eligible else (),
                limitations=(
                    "Expected one local CSV with y_true and y_score columns; no eligible evaluation dataset was found.",
                    "No model training, threshold optimization, data splitting, or deployment is performed.",
                ),
                execution_metadata={
                    "mode": "local_binary_model_evaluation",
                    "network": "disabled",
                    "evaluation_status": "not_run",
                    "evaluation_dataset_count": "0",
                },
            )

        path, dataset = eligible[0]
        labels: list[int] = []
        scores: list[float] = []
        try:
            for row in dataset.rows:
                raw_label = row["y_true"]
                if raw_label not in {"0", "1"}:
                    raise ValueError("evaluation labels must be 0 or 1")
                labels.append(int(raw_label))
                scores.append(float(row["y_score"]))
            metrics = evaluate_binary_classifier(labels, scores)
        except (ValueError, OverflowError):
            return AdapterResult(
                adapter_name=self.name,
                adapter_version=self.version,
                domain=self.domain,
                status=AdapterStatus.PARTIAL,
                limitations=(
                    "The selected evaluation dataset contains invalid labels or scores; no metrics were emitted.",
                    "Expected y_true values 0 or 1 and finite y_score values between 0 and 1.",
                ),
                execution_metadata={
                    "mode": "local_binary_model_evaluation",
                    "network": "disabled",
                    "evaluation_status": "invalid_input",
                    "evaluation_dataset_count": str(len(eligible)),
                },
            )

        limitations = [
            "Metrics describe supplied labels and scores only; they do not establish deployment readiness or security.",
            "The adapter does not verify that the data is held out from training or that entity/time leakage is absent.",
            "Threshold is fixed at 0.5; threshold selection, confidence intervals, subgroup analysis, and calibration curves are not implemented.",
        ]
        status = AdapterStatus.COMPLETED
        if failures or len(eligible) > 1 or len(candidates) > MAX_MODEL_EVALUATION_FILES:
            status = AdapterStatus.PARTIAL
            limitations.append(
                "Only the first eligible evaluation dataset in sorted path order was evaluated; malformed or additional files require separate assessments."
            )

        def metric(value: float | None) -> str:
            return "undefined" if value is None else f"{value:.6f}"

        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=status,
            evidence_artifacts=(path.relative_to(context.workspace_root).as_posix(),),
            limitations=tuple(limitations),
            execution_metadata={
                "mode": "local_binary_model_evaluation",
                "network": "disabled",
                "evaluation_status": "evaluated",
                "evaluation_dataset_count": str(len(eligible)),
                "evaluation_samples": str(metrics.sample_count),
                "evaluation_threshold": metric(metrics.threshold),
                "evaluation_precision": metric(metrics.precision),
                "evaluation_recall": metric(metrics.recall),
                "evaluation_specificity": metric(metrics.specificity),
                "evaluation_f1": metric(metrics.f1),
                "evaluation_balanced_accuracy": metric(metrics.balanced_accuracy),
                "evaluation_roc_auc": metric(metrics.roc_auc),
                "evaluation_brier_score": metric(metrics.brier_score),
            },
        )
