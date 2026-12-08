from __future__ import annotations

import csv
import gzip
from collections import Counter

import numpy as np
import pytest
import torch

from experiments.round399_standardized_training import data, evaluation, models, run


def write_capture(path, rows, name='test-capture'):
    identity = ['source', 'family', name, name]
    keys = (*data.IDENTITY, 'packet_ordinal', 'label', 'label_binary', *data.FIELDS,
            'src_endpoint_id', 'dst_endpoint_id')
    with gzip.open(path, 'wt', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(keys)
        writer.writerows(rows)
    return dict(zip(data.IDENTITY, identity, strict=True)) | {
        'rows': len(rows), 'label_counts': dict(Counter(row[5] for row in rows))}


def packet(ordinal, label='benign', category='ipv4', source='left', destination='right', name='test-capture'):
    return ['source', 'family', name, name, str(ordinal), label, data.LABELS[label][1],
            '100', '1', 'ethernet', category, source, destination]


@pytest.mark.parametrize(('column', 'value', 'expected'), [
    (0, 'other-source', 'identity'), (2, 'other-parent', 'identity'),
    (4, '2', 'ordinal'), (6, '1', 'Label encoding'), (8, '', 'common features'),
])
def test_loader_rejects_invalid_rows(tmp_path, column, value, expected):
    path = tmp_path / 'capture.csv.gz'
    row = packet(1)
    row[column] = value
    manifest = write_capture(path, [row])
    with pytest.raises(ValueError, match=expected):
        data.load_capture(path, manifest, [{}, {}, {}])


def test_unknowns_preserve_context_and_edges_are_causal_local(tmp_path):
    path = tmp_path / 'capture.csv.gz'
    rows = [packet(1, 'unknown'), packet(2, 'attack'), packet(3, 'mixed'),
            *[packet(n, source='', destination='') for n in range(4, 33)], packet(33)]
    manifest = write_capture(path, rows)
    capture = data.load_capture(path, manifest, [{}, {}, {}])
    assert capture.labels[0, :4].tolist() == [-1, 1, -1, 0]
    assert capture.known[:2].tolist() == [1, 3]
    assert capture.known[-1] == 32
    assert capture.previous[0, :4].tolist() == [[-1, -1], [0, -1], [1, -1], [-1, -1]]
    assert capture.previous[1, 0].tolist() == [-1, -1]
    for index in range(data.BLOCK):
        assert np.all(capture.previous[:, index] < index)


def test_train_only_vocabulary_excludes_outer_categories(tmp_path):
    vocab = [{}, {}, {}]
    outer_file = tmp_path / 'outer.csv.gz'
    train_file = tmp_path / 'train.csv.gz'
    outer = data.load_capture(outer_file, write_capture(outer_file, [packet(1, category='outer-only')]), vocab)
    train = data.load_capture(train_file, write_capture(train_file, [packet(1, category='train-only')]), vocab)
    transform = data.fit_transform([train], vocab)
    assert transform['categories'][-1] == ['train-only']
    assert data.encode(outer.raw, transform, vocab)[0, 0, -1] == 0
    assert data.encode(train.raw, transform, vocab)[0, 0, -1] == 1


def test_future_features_cannot_change_previous_logits():
    torch.manual_seed(17)
    features = torch.rand((1, 5, 4))
    edges = torch.as_tensor([[[-1, -1], [0, -1], [1, -1], [2, 0], [3, -1]]])
    model = models.SequenceModel(4, graph=True, hidden_width=16).eval()
    original = model(features, edges)
    features[:, 3:] = -123
    assert torch.equal(model(features, edges)[:, :3], original[:, :3])


def test_topology_control_and_all_four_prediction_orders(tmp_path):
    settings = data.read_json(run.CONFIG)
    device = torch.device('cpu')
    torch.set_num_threads(2)
    vocab = [{}, {}, {}]
    path = tmp_path / 'capture.csv.gz'
    rows = [packet(i, ('unknown' if i % 3 == 0 else ('attack' if i % 2 else 'benign')))
            for i in range(1, 76)]
    capture = data.load_capture(path, write_capture(path, rows), vocab)
    transform = data.fit_transform([capture], vocab)
    x, edges, y = models.batch(capture, slice(None), transform, vocab, device, 'graph_gru')
    ctrl_x, ctrl_edges, ctrl_y = models.batch(capture, slice(None), transform, vocab, device, 'graph_gru_no_edges')
    assert torch.equal(x, ctrl_x) and torch.equal(y, ctrl_y)
    assert torch.any(edges >= 0) and torch.all(ctrl_edges == -1)
    known = capture.known.copy()
    fingerprint = data.instance_fingerprint(capture)
    for arm in models.ARMS:
        fitted = models.fit(arm, 'unweighted', 17, [capture], transform, vocab, device, settings, 'pilot')
        vector = models.predict(arm, fitted, capture, transform, vocab, device, settings)
        if arm == 'lightgbm':
            expected = fitted.predict(models.tabular(capture, transform, vocab), raw_score=True, num_threads=4)
        else:
            used_edges = ctrl_edges if arm == 'graph_gru_no_edges' else edges
            expected = fitted(x, used_edges).detach().numpy().ravel()[known]
        np.testing.assert_allclose(vector, expected)
        assert vector.dtype == np.float64
        assert data.instance_fingerprint(capture) == fingerprint


def test_threshold_does_not_admit_float32_ties():
    y = np.array([0] * 10 + [1, 1], dtype=np.int8)
    scores = np.array([0] * 8 + [0.5, 0.5, 0.5, 1], dtype=np.float32)
    policy = evaluation.select_policy([(y, scores)], data.read_json(run.CONFIG)['policy'])
    assert policy['threshold'] == np.nextafter(np.float64(0.5), np.inf)
    result = evaluation.evaluate(y, scores, policy)
    assert result['fpr'] == 0 and result['recall'] == 0.5
    assert result['meets_gate'] is False


@pytest.mark.parametrize(('targets', 'recall', 'fpr'), [([], None, None), ([1, 1], 1.0, None), ([0, 0], None, 1.0)])
def test_missing_denominators_are_undefined(targets, recall, fpr):
    y = np.asarray(targets, dtype=np.int8)
    settings = data.read_json(run.CONFIG)
    policy = evaluation.select_policy([(np.array([0, 1]), np.array([0., 1.]))], settings['policy'])
    outcome = evaluation.evaluate(y, np.ones(len(y)), policy)
    assert outcome['recall'] == recall
    assert outcome['fpr'] == fpr
    assert outcome['average_precision'] is None and outcome['meets_gate'] is None
