"""Unified adapter for local paired clean/perturbed classifier score datasets."""
from __future__ import annotations

from pathlib import Path

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .data_intelligence import Dataset, DatasetInputError, _read_csv
from .model_robustness import evaluate_score_robustness

MAX_ROBUSTNESS_FILES = 10


class ModelRobustnessAdapter(SecurityAdapter):
    """Measure score sensitivity from CSV columns y_true, clean_score, perturbed_score."""

    name = "model-robustness"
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
                    if len(candidates) >= MAX_ROBUSTNESS_FILES + 1:
                        break

        eligible: list[tuple[Path, Dataset]] = []
        failures = 0
        required = {"y_true", "clean_score", "perturbed_score"}
        for path in sorted(candidates)[:MAX_ROBUSTNESS_FILES]:
            try:
                dataset = _read_csv(path, workspace_root=context.workspace_root)
            except DatasetInputError:
                if ".robustness." in path.name:
                    failures += 1
                continue
            if required.issubset(dataset.headers):
                eligible.append((path, dataset))

        if not eligible:
            return AdapterResult(
                adapter_name=self.name,
                adapter_version=self.version,
                domain=self.domain,
                status=AdapterStatus.PARTIAL if failures else AdapterStatus.SKIPPED,
                limitations=(
                    "Expected a local CSV with y_true, clean_score, and perturbed_score columns.",
                    "No adversarial examples are generated and no model endpoint is accessed.",
                ),
                execution_metadata={
                    "mode": "local_paired_score_robustness",
                    "network": "disabled",
                    "robustness_status": "not_run",
                    "robustness_dataset_count": "0",
                },
            )

        path, dataset = eligible[0]
        try:
            labels = []
            clean_scores = []
            perturbed_scores = []
            for row in dataset.rows:
                if row["y_true"] not in {"0", "1"}:
                    raise ValueError("labels must be 0 or 1")
                labels.append(int(row["y_true"]))
                clean_scores.append(float(row["clean_score"]))
                perturbed_scores.append(float(row["perturbed_score"]))
            metrics = evaluate_score_robustness(labels, clean_scores, perturbed_scores)
        except (ValueError, OverflowError):
            return AdapterResult(
                adapter_name=self.name,
                adapter_version=self.version,
                domain=self.domain,
                status=AdapterStatus.PARTIAL,
                evidence_artifacts=(path.relative_to(context.workspace_root).as_posix(),),
                limitations=(
                    "The paired score dataset contains invalid labels or scores; no robustness metrics were emitted.",
                    "Scores must be finite values between 0 and 1.",
                ),
                execution_metadata={
                    "mode": "local_paired_score_robustness",
                    "network": "disabled",
                    "robustness_status": "invalid_input",
                    "robustness_dataset_count": str(len(eligible)),
                },
            )

        def metric(value: float | None) -> str:
            return "undefined" if value is None else f"{value:.6f}"

        limitations = [
            "This is a paired score sensitivity assessment, not a formal adversarial robustness certificate.",
            "Perturbed scores are supplied by the user; no evasion, poisoning, extraction, or prompt attack is generated.",
            "Only the first eligible dataset in sorted path order is evaluated; additional datasets require separate assessments.",
            "The default threshold is 0.5; results depend on threshold and evaluation population.",
        ]
        status = AdapterStatus.PARTIAL if failures or len(eligible) > 1 or len(candidates) > MAX_ROBUSTNESS_FILES else AdapterStatus.COMPLETED
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=status,
            evidence_artifacts=(path.relative_to(context.workspace_root).as_posix(),),
            limitations=tuple(limitations),
            execution_metadata={
                "mode": "local_paired_score_robustness",
                "network": "disabled",
                "robustness_status": "evaluated",
                "robustness_dataset_count": str(len(eligible)),
                "robustness_samples": str(metrics.sample_count),
                "robustness_flip_count": str(metrics.prediction_flip_count),
                "robustness_flip_rate": metric(metrics.prediction_flip_rate),
                "robustness_mean_score_shift": metric(metrics.mean_absolute_score_shift),
                "robustness_max_score_shift": metric(metrics.max_absolute_score_shift),
                "robustness_clean_accuracy": metric(metrics.clean_accuracy),
                "robustness_perturbed_accuracy": metric(metrics.perturbed_accuracy),
                "robustness_accuracy_delta": metric(metrics.accuracy_delta),
                "robustness_clean_auc": metric(metrics.clean_roc_auc),
                "robustness_perturbed_auc": metric(metrics.perturbed_roc_auc),
                "robustness_auc_delta": metric(metrics.roc_auc_delta),
            },
        )
