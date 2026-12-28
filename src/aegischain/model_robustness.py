"""Paired clean-versus-perturbed score robustness evaluation.

The module measures the effect of externally supplied perturbed scores. It
does not generate adversarial examples, attack models, or access model APIs.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .model_evaluation import MAX_EVALUATION_SAMPLES, evaluate_binary_classifier


@dataclass(frozen=True, slots=True)
class ScoreRobustness:
    """Descriptive sensitivity metrics for paired classifier score vectors."""

    sample_count: int
    threshold: float
    prediction_flip_count: int
    prediction_flip_rate: float
    mean_absolute_score_shift: float
    max_absolute_score_shift: float
    clean_accuracy: float
    perturbed_accuracy: float
    accuracy_delta: float
    clean_roc_auc: float | None
    perturbed_roc_auc: float | None
    roc_auc_delta: float | None

    def to_dict(self) -> dict[str, object]:
        return {
            "sample_count": self.sample_count,
            "threshold": self.threshold,
            "prediction_flip_count": self.prediction_flip_count,
            "prediction_flip_rate": self.prediction_flip_rate,
            "mean_absolute_score_shift": self.mean_absolute_score_shift,
            "max_absolute_score_shift": self.max_absolute_score_shift,
            "clean_accuracy": self.clean_accuracy,
            "perturbed_accuracy": self.perturbed_accuracy,
            "accuracy_delta": self.accuracy_delta,
            "clean_roc_auc": self.clean_roc_auc,
            "perturbed_roc_auc": self.perturbed_roc_auc,
            "roc_auc_delta": self.roc_auc_delta,
        }


def evaluate_score_robustness(
    y_true: Sequence[int],
    clean_score: Sequence[float],
    perturbed_score: Sequence[float],
    *,
    threshold: float = 0.5,
) -> ScoreRobustness:
    """Compare clean and externally supplied perturbed scores at one threshold."""
    if len(clean_score) != len(perturbed_score):
        raise ValueError("clean and perturbed scores must have equal lengths")
    clean = evaluate_binary_classifier(y_true, clean_score, threshold=threshold)
    perturbed = evaluate_binary_classifier(y_true, perturbed_score, threshold=threshold)
    clean_predictions = [score >= threshold for score in clean_score]
    perturbed_predictions = [score >= threshold for score in perturbed_score]
    flips = sum(left != right for left, right in zip(clean_predictions, perturbed_predictions))
    shifts = [abs(float(right) - float(left)) for left, right in zip(clean_score, perturbed_score)]
    clean_accuracy = (clean.true_positive + clean.true_negative) / clean.sample_count
    perturbed_accuracy = (perturbed.true_positive + perturbed.true_negative) / perturbed.sample_count
    auc_delta = (
        perturbed.roc_auc - clean.roc_auc
        if perturbed.roc_auc is not None and clean.roc_auc is not None
        else None
    )
    return ScoreRobustness(
        sample_count=clean.sample_count,
        threshold=clean.threshold,
        prediction_flip_count=flips,
        prediction_flip_rate=flips / clean.sample_count,
        mean_absolute_score_shift=sum(shifts) / len(shifts),
        max_absolute_score_shift=max(shifts),
        clean_accuracy=clean_accuracy,
        perturbed_accuracy=perturbed_accuracy,
        accuracy_delta=perturbed_accuracy - clean_accuracy,
        clean_roc_auc=clean.roc_auc,
        perturbed_roc_auc=perturbed.roc_auc,
        roc_auc_delta=auc_delta,
    )
