import numpy as np
import pytest

from experiments.round180_cross_source_training import selective296 as audit


def test_fold_tail_counts_count_ties_and_handle_absent_class():
    counts, totals = audit.tail_counts(([.2, .5, .5], [1, 0, 1]), [.1, .5, .9])
    np.testing.assert_array_equal(counts, [[0, 2, 2], [1, 1, 0]])
    np.testing.assert_array_equal(totals, [2, 1])
    counts, totals = audit.tail_counts(([.5], [1]), [.5])
    assert (1 + counts[1, 0]) / (1 + totals[1]) == 1


def test_singletons_and_abstentions_are_disjoint():
    sets = audit.label_set([.9, .1, .1, .9], [.1, .9, .1, .9], .2)
    result = audit.selective_metrics(np.array([1, 0, 1, 0], dtype=bool), sets)
    assert result['shown'] == result['shown_hits'] == result['negative_only'] == 1
    assert result['abstained'] == result['empty_set'] + result['both_labels'] == 2
    assert result['shown'] + result['negative_only'] + result['abstained'] == result['events']
    assert result['decision_error'] == result['miss_risk'] == 0


def test_ranking_preserves_ties_and_full_coverage():
    scores = [.1, .1, .2, .3]
    assert audit.rank_mask(scores, .25).sum() == 2
    result = audit.display_metrics([1, 0, 1, 0], audit.rank_mask(scores, 1.))
    assert result['coverage'] == 1
    assert result['hit_precision'] == result['miss_risk'] == .5


def test_misaligned_arrays_are_rejected():
    with pytest.raises(ValueError):
        audit.tail_counts(([.2], [True, False]), [.5])
    with pytest.raises(ValueError):
        audit.display_metrics([1, 0], [True])


def test_fit_fold_withholds_reference_groups_and_strips_target_labels():
    def row(x, label):
        return dict.fromkeys(audit.FEATURES, x) | {'gnn_hit': label}

    def predictor(train, test, columns):
        assert all(set(item) == set(columns) for item in test)
        if len(train) == 1:
            assert test[0][columns[0]] != train[0][0][columns[0]]
        return np.array([t[columns[0]] for t in test])

    groups = {'a': [row(.2, 'True')], 'b': [row(.5, 'True')]}
    prediction, receipt = audit.fit_fold(groups, [row(.7, 'unreadable')], predictor)
    assert receipt['reference_misses'] == 0
    assert prediction['conformal_negative_pvalue'][0] == 1
    assert prediction['ensemble_std'][0] == 0
    assert prediction['calibrated_score'][0] == 1


def test_tqh_cells_group_by_publication_interval():
    assert audit.source_group('TQH-D/sensitivity', 'D_i1800_j0') == audit.source_group(
        'TQH-D/sensitivity', 'D_i1800_j70')
    assert audit.source_group('TQH-D/sensitivity', 'D_i30_j0') != audit.source_group(
        'TQH-D/sensitivity', 'D_i1800_j0')
