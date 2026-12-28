import pytest

from aegischain.model_evaluation import evaluate_binary_classifier


def test_binary_evaluation_perfect_classifier_metrics():
    result = evaluate_binary_classifier(
        [0, 0, 1, 1],
        [0.05, 0.20, 0.80, 0.95],
    )
    assert result.true_positive == 2
    assert result.false_positive == 0
    assert result.true_negative == 2
    assert result.false_negative == 0
    assert result.precision == 1.0
    assert result.recall == 1.0
    assert result.specificity == 1.0
    assert result.f1 == 1.0
    assert result.balanced_accuracy == 1.0
    assert result.roc_auc == 1.0
    assert result.brier_score == pytest.approx(0.02625)


def test_auc_uses_average_ranks_for_tied_scores():
    result = evaluate_binary_classifier([0, 1, 0, 1], [0.5, 0.5, 0.1, 0.9])
    assert result.roc_auc == pytest.approx(0.875)


def test_threshold_changes_confusion_matrix_without_changing_auc():
    low = evaluate_binary_classifier([0, 1, 0, 1], [0.4, 0.6, 0.7, 0.9], threshold=0.5)
    high = evaluate_binary_classifier([0, 1, 0, 1], [0.4, 0.6, 0.7, 0.9], threshold=0.8)
    assert low.roc_auc == high.roc_auc
    assert low.true_positive == 2
    assert high.true_positive == 1
    assert high.false_negative == 1


def test_single_class_data_returns_undefined_auc_and_balanced_accuracy():
    result = evaluate_binary_classifier([1, 1, 1], [0.2, 0.8, 0.9])
    assert result.roc_auc is None
    assert result.balanced_accuracy is None
    assert result.positive_count == 3
    assert result.negative_count == 0


@pytest.mark.parametrize(
    ("labels", "scores", "threshold", "message"),
    [
        ([], [], 0.5, "must not be empty"),
        ([0, 1], [0.2], 0.5, "equal lengths"),
        ([0, 2], [0.2, 0.8], 0.5, "only integer 0 or 1"),
        ([0, 1], [0.2, float("nan")], 0.5, "finite and between"),
        ([0, 1], [0.2, 1.2], 0.5, "finite and between"),
        ([0, 1], [0.2, 0.8], float("inf"), "threshold must be finite"),
        ([0, 1], [0.2, 0.8], -0.1, "threshold must be finite"),
    ],
)
def test_invalid_evaluation_inputs_fail_closed(labels, scores, threshold, message):
    with pytest.raises(ValueError, match=message):
        evaluate_binary_classifier(labels, scores, threshold=threshold)


def test_evaluation_serialization_is_stable_and_structured():
    result = evaluate_binary_classifier([0, 1], [0.1, 0.9])
    payload = result.to_dict()
    assert payload["confusion_matrix"] == {
        "true_positive": 1,
        "false_positive": 0,
        "true_negative": 1,
        "false_negative": 0,
    }
    assert payload["roc_auc"] == 1.0
