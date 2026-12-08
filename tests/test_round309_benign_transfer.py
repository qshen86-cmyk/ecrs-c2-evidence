from pathlib import Path
import sys

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/round302'))
from audit_benign_transfer import cutoff10, load_scores, rate, replay
from benign_only_transfer import METHODS


@pytest.mark.parametrize('values, cutoff, alarms', [
    (np.arange(9), 8, 0),
    (np.arange(10), 8, 1),
    (np.r_[np.arange(8), 9, 9], 9, 0),
    (np.arange(21), 18, 2),
])
def test_strict_empirical_budget(values, cutoff, alarms):
    assert cutoff10(values) == cutoff
    assert np.count_nonzero(values > cutoff) == alarms


@pytest.mark.parametrize('values', [np.array([]), np.array([np.nan]), np.array([np.inf])])
def test_cutoff_rejects_missing_scores(values):
    with pytest.raises(ValueError, match='finite scores'):
        cutoff10(values)


def test_score_loading_checks_archive_and_coverage(tmp_path):
    keys = np.array([(6,), (17,)], dtype=[('proto', 'i1')])
    np.save(tmp_path / 'event_keys.npy', keys)
    path = tmp_path / 'short_scores.npz'
    np.savez(path, **{m: [0., 1.] for m in METHODS})
    _, _, hashes = load_scores(tmp_path)
    np.savez(path, **{m: [0., np.nan] for m in METHODS})
    with pytest.raises(ValueError, match='archive mismatch'):
        load_scores(tmp_path, hashes)
    with pytest.raises(ValueError, match='one finite score'):
        load_scores(tmp_path)


def test_replay_protocol_thresholds_and_mixed_denominators():
    keys = np.array([(6,), (17,), (6,), (17,)], dtype=[('proto', 'i1')])
    labels = np.array([2, 1, 3, 1])
    scores = {m: np.array([.8, .8, .9, .4]) for m in METHODS}
    cuts = {m: {'TCP': dict(round308=.5, conservative=.85),
                'UDP': dict(round308=.3, conservative=.8)} for m in METHODS}
    rows = replay(keys, scores, labels, cuts)['GRU']
    assert rows['round308']['pooled']['tp'] == 1
    assert rows['round308']['pooled']['fp'] == 2
    assert rows['conservative']['pooled']['tp'] == rows['conservative']['pooled']['fp'] == 0
    assert rows['conservative']['pooled']['mixed'] == 1
    assert rows['conservative']['pooled']['negatives'] == 2
    assert not rows['conservative']['passed']
    assert rate(0, 0)['wilson95_iid'] is None
