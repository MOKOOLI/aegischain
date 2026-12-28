import pytest

from aegischain.model_robustness import evaluate_score_robustness


def test_score_robustness_detects_prediction_flips_and_auc_degradation():
    result = evaluate_score_robustness(
        [0, 0, 1, 1],
        [0.1, 0.2, 0.8, 0.9],
        [0.1, 0.7, 0.4, 0.9],
    )
    assert result.prediction_flip_count == 2
    assert result.prediction_flip_rate == 0.5
    assert result.clean_accuracy == 1.0
    assert result.perturbed_accuracy == 0.5
    assert result.accuracy_delta == -0.5
    assert result.clean_roc_auc == 1.0
    assert result.perturbed_roc_auc == 0.75
    assert result.roc_auc_delta == -0.25
    assert result.max_absolute_score_shift == pytest.approx(0.4)


def test_identical_scores_have_zero_shift_and_no_flips():
    scores = [0.1, 0.2, 0.8, 0.9]
    result = evaluate_score_robustness([0, 0, 1, 1], scores, scores)
    assert result.prediction_flip_rate == 0.0
    assert result.mean_absolute_score_shift == 0.0
    assert result.max_absolute_score_shift == 0.0
    assert result.accuracy_delta == 0.0
    assert result.roc_auc_delta == 0.0


def test_robustness_rejects_mismatched_score_vectors():
    with pytest.raises(ValueError, match="equal lengths"):
        evaluate_score_robustness([0, 1], [0.1, 0.9], [0.2])


def test_robustness_returns_undefined_auc_delta_for_single_class():
    result = evaluate_score_robustness([1, 1], [0.8, 0.9], [0.7, 0.8])
    assert result.clean_roc_auc is None
    assert result.perturbed_roc_auc is None
    assert result.roc_auc_delta is None
