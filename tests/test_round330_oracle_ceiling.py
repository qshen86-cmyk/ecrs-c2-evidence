import numpy as np
import pytest
from experiments.round330_selective_ceiling.run import metrics

def test_oracle_ceiling_recall_coverage_and_no_fpr_are_separated():
    row = metrics(np.array([1, 1, 0, 0, -1]), np.array([.9, .1, .99, 0., .8]), .2)
    assert row['tp_oracle_ceiling'] == 1
    assert row['recall_ceiling'] == .5
    assert row['fp_by_oracle_definition'] == 0
    assert row['fpr_by_oracle_definition'] == 0
    assert row['coverage'] == .75
    assert row['mixed_or_unknown'] == 1

def test_ceiling_rejects_misalignment_nonfinite_and_single_class():
    with pytest.raises(ValueError): metrics([1, 0], [.5], .2)
    with pytest.raises(ValueError): metrics([1, 0], [.5, float('nan')], .2)
    with pytest.raises(ValueError): metrics([1, 1], [.5, .8], .2)
