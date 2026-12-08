import numpy as np

from experiments.round180_cross_source_training import confidence295 as audit


def test_metrics_preserve_denominator_and_report_selective_counts():
    result = audit.metrics(np.array([1, 0, 1, 0], dtype=bool), np.array([.9, .2, .6, .1]))
    assert result['events'] == 4
    assert result['hits'] == 2
    assert result['t0.500_shown'] == 2
    assert result['t0.500_shown_hits'] == 2
    assert result['t0.500_coverage'] == .5


def test_calibrators_are_bounded_and_handle_single_class():
    p = np.array([.05, .2, .4, .7, .95])
    y = np.array([0, 0, 0, 1, 1], dtype=bool)
    calibrators = audit.fit_calibrators(p, y)
    for calibrator in calibrators.values():
        calibrated = audit.apply_calibrator(calibrator, p)
        assert np.all((calibrated >= 0) & (calibrated <= 1))
    only_positive = audit.fit_calibrators(p, np.ones(len(p), dtype=bool))
    assert set(only_positive) == {'source_prior', 'quantile_bins'}
    assert np.all(audit.apply_calibrator(only_positive['source_prior'], p) == 1)


def test_ece_zero_for_perfect_binary_predictions():
    y = np.array([0, 1, 0, 1], dtype=bool)
    assert audit.ece(y, y.astype(float)) == 0
