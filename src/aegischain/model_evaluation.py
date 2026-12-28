"""Deterministic, dependency-free evaluation metrics for binary classifiers.

This module evaluates already-produced labels and probability-like scores. It
does not train models, choose thresholds, split datasets, or infer causality.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Sequence

MAX_EVALUATION_SAMPLES = 100_000


@dataclass(frozen=True, slots=True)
class BinaryEvaluation:
    """Immutable aggregate of thresholded and ranking-based metrics."""

    sample_count: int
    positive_count: int
    negative_count: int
    threshold: float
    true_positive: int
    false_positive: int
    true_negative: int
    false_negative: int
    precision: float
    recall: float
    specificity: float
    f1: float
    balanced_accuracy: float | None
    roc_auc: float | None
    brier_score: float

    def to_dict(self) -> dict[str, int | float | None]:
        return {
            "sample_count": self.sample_count,
            "positive_count": self.positive_count,
            "negative_count": self.negative_count,
            "threshold": self.threshold,
            "confusion_matrix": {
                "true_positive": self.true_positive,
                "false_positive": self.false_positive,
                "true_negative": self.true_negative,
                "false_negative": self.false_negative,
            },
            "precision": self.precision,
            "recall": self.recall,
            "specificity": self.specificity,
            "f1": self.f1,
            "balanced_accuracy": self.balanced_accuracy,
            "roc_auc": self.roc_auc,
            "brier_score": self.brier_score,
        }


def _roc_auc(labels: list[int], scores: list[float]) -> float | None:
    positives = sum(labels)
    negatives = len(labels) - positives
    if not positives or not negatives:
        return None

    ordered = sorted(zip(scores, labels), key=lambda item: item[0])
    positive_rank_sum = 0.0
    position = 0
    while position < len(ordered):
        end = position + 1
        while end < len(ordered) and ordered[end][0] == ordered[position][0]:
            end += 1
        average_rank = ((position + 1) + end) / 2.0
        positive_rank_sum += average_rank * sum(
            label for _, label in ordered[position:end]
        )
        position = end

    return (
        positive_rank_sum - positives * (positives + 1) / 2.0
    ) / (positives * negatives)


def evaluate_binary_classifier(
    y_true: Sequence[int],
    y_score: Sequence[float],
    *,
    threshold: float = 0.5,
) -> BinaryEvaluation:
    """Evaluate binary labels against scores in [0, 1] using a fixed threshold.

    ROC AUC uses average ranks for tied scores. It is undefined when the
    evaluation sample contains only one class and is returned as None.
    """
    if not isinstance(y_true, Sequence) or isinstance(y_true, (str, bytes)):
        raise ValueError("y_true must be a sequence of binary labels")
    if not isinstance(y_score, Sequence) or isinstance(y_score, (str, bytes)):
        raise ValueError("y_score must be a sequence of numeric scores")
    if len(y_true) != len(y_score):
        raise ValueError("y_true and y_score must have equal lengths")
    if not y_true:
        raise ValueError("evaluation data must not be empty")
    if len(y_true) > MAX_EVALUATION_SAMPLES:
        raise ValueError("evaluation data exceeds sample limit")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise ValueError("threshold must be numeric")
    threshold = float(threshold)
    if not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be finite and between 0 and 1")

    labels: list[int] = []
    scores: list[float] = []
    for label, score in zip(y_true, y_score):
        if isinstance(label, bool):
            normalized_label = int(label)
        elif isinstance(label, int) and label in (0, 1):
            normalized_label = label
        else:
            raise ValueError("labels must contain only integer 0 or 1 values")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise ValueError("scores must be numeric")
        normalized_score = float(score)
        if not math.isfinite(normalized_score) or not 0.0 <= normalized_score <= 1.0:
            raise ValueError("scores must be finite and between 0 and 1")
        labels.append(normalized_label)
        scores.append(normalized_score)

    tp = fp = tn = fn = 0
    brier_total = 0.0
    for label, score in zip(labels, scores):
        predicted = int(score >= threshold)
        brier_total += (score - label) ** 2
        if label == 1 and predicted == 1:
            tp += 1
        elif label == 0 and predicted == 1:
            fp += 1
        elif label == 0 and predicted == 0:
            tn += 1
        else:
            fn += 1

    positives = tp + fn
    negatives = tn + fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / positives if positives else 0.0
    specificity = tn / negatives if negatives else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if precision + recall else 0.0
    balanced = (recall + specificity) / 2.0 if positives and negatives else None

    return BinaryEvaluation(
        sample_count=len(labels),
        positive_count=positives,
        negative_count=negatives,
        threshold=threshold,
        true_positive=tp,
        false_positive=fp,
        true_negative=tn,
        false_negative=fn,
        precision=precision,
        recall=recall,
        specificity=specificity,
        f1=f1,
        balanced_accuracy=balanced,
        roc_auc=_roc_auc(labels, scores),
        brier_score=brier_total / len(labels),
    )
