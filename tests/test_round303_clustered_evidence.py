import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/round301'))
from clustered_evidence import audit


def test_extended_baseline_reports_signed_and_absolute_removal_separately(tmp_path):
    np.save(tmp_path / 'event_keys.npy', np.array([(0, 1), (60, 1)], dtype=[('bin', 'i8'), ('src', 'i4')]))
    group = dict(sampled=2, eligible=2, population=3, methods={'Random': {}, 'Direct-GRU-Shapley': {}})
    (tmp_path / 'evidence.json').write_text(json.dumps(dict(capture='test', groups={'TP': group})), encoding='utf-8')
    np.savez(tmp_path / 'evidence_cases.npz', **{'TP:ids': np.array([0, 1]), 'TP:baseline': np.array([5., 5.]),
        'TP:Random_removed': np.array([[4., 4.], [6., 6.]]),
        'TP:Direct-GRU-Shapley_removed': np.array([[7., 3.]])})

    _, absolute = audit(tmp_path, tmp_path, np.random.default_rng(302))
    _, signed = audit(tmp_path, tmp_path, np.random.default_rng(302), signed=True)
    method = 'Direct-GRU-Shapley'
    assert absolute['TP']['methods'][method]['event_mean'] == 1.
    assert signed['TP']['methods'][method]['event_mean'] == 0.
    assert signed['TP']['methods'][method]['minute']['clusters'] == 2
    assert signed['TP']['methods'][method]['endpoint']['bootstrap_95pct'] is None
