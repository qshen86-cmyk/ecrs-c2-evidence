import numpy as np

from experiments.round167_external_somid_label_evaluation.evaluate167 import (
    auc_rank,
    average_precision,
    operational_metrics,
)


def test_rank_metrics_are_defined_without_threshold_selection():
    y = np.asarray([0, 1, 0, 1])
    scores = np.asarray([-2.0, 3.0, -1.0, 4.0])
    assert auc_rank(y, scores) == 1.0
    assert average_precision(y, scores) == 1.0


def test_operational_metrics_use_explicit_external_threshold():
    y = np.asarray([0, 1, 0, 1])
    scores = np.asarray([0.0, 3.0, 2.0, 4.0])
    result = operational_metrics(y, scores, 2.5)
    assert result["TP"] == 2
    assert result["FP"] == 0
    assert result["recall"] == 1.0
    assert result["FPR"] == 0.0
