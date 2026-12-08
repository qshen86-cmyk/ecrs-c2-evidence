from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/round302'))
from near_evidence import balanced_sample, exact_three
from near_shortlist import compare, diagnose


def test_exact_top_three_skips_invalid_slots_and_checks_every_subset():
    seen = []

    def rescore(remove):
        seen.extend(map(tuple, remove))
        return np.where(remove[:, [2, 3, 5]].all(axis=1), -1, 1)

    best, slots, count = exact_three(np.array([1, 0, 1, 1, 1, 1]), rescore, chunk_size=3)
    assert best == -1
    np.testing.assert_array_equal(slots, [2, 3, 5])
    assert count == len(set(seen)) == 10
    assert all(not row[1] and sum(row) == 3 for row in seen)


def test_endpoint_sample_balances_nonempty_pools():
    ids = np.arange(14)
    sources = np.repeat([100, 200, 300], [1, 7, 6])
    chosen = balanced_sample(ids, sources, np.random.default_rng(4), limit=7)
    np.testing.assert_array_equal(np.unique(sources[chosen], return_counts=True)[1], [1, 3, 3])
    assert len(balanced_sample(ids[:0], sources, np.random.default_rng(4))) == 0


def test_two_proposal_shortlist_uses_same_budget_and_enforces_a_precision_buffer():
    report = compare(np.ones(2), np.zeros(2), .01, np.array([-.1, .2]), np.array([.2, -.005]),
                     np.tile([0., -.1], (12, 1)), np.array([-.2, -.2]))
    assert (report['IG']['revoked'], report['GNN']['revoked']) == (0, 1)
    assert (report['IG+GNN']['revoked'], report['IG+GNN']['trials']) == (1, 2)
    assert (report['IG+Random']['revoked'], report['IG+Random']['trials']) == (12, 24)
    assert report['Exhaustive']['revoked'] == 2


def test_diagnosis_separates_budget_failure_ranking_failure_and_precision_boundary():
    report = diagnose(np.zeros(4), .01, np.array([-.2, -.1, -.005, .02]),
                      np.array([-.1, .2, 0., .03]), np.array([.3, .1, .01, .04]),
                      np.tile([.2, -.03, 0., .1], (12, 1)), np.array([-.5, .2, .3, -.5]))
    assert (report['reachable'], report['boundary'], report['insufficient']) == (2, 1, 1)
    assert report['insufficient_but_full_history_removal_revokes'] == 1
    assert report['by_selector']['GNN'] == dict(found=1, missed=1, trials=2)
    assert report['by_selector']['IG+Random'] == dict(found=12, missed=12, trials=24)
