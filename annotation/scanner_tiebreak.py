"""Scanner percentile tie-break for ECRS (v2.1 candidate).

The v2 scanner score is `max(pct(ports_out), pct(peers_out))` against a local
benign empirical CDF. When many entities sit at the benign maximum, all get
score 1.0 (or 0.99), so a benign budget cannot choose among them: the ROC has
one huge tie block and the operating point jumps from ~39% to ~100% recall.

v2.1 adds a small, label-free secondary term:

    scanner = base + w * pct(flows_out)

`flows_out` is the number of outbound flows in the window. Among equally
extreme fanout ties, the entity doing more work is ranked first. The term is
small enough not to change the role formula for non-tied rows; weights in
[0.04, 0.05] form a stable plateau on UWF 2024 (see ROUND503).
"""
from __future__ import annotations

import numpy as np

FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow', 'flows_out']
DEFAULT_TIE_BREAK = 0.045


def fnum(row, key):
    try:
        value = row[key] if isinstance(row, dict) else getattr(row, key)
        return float(value) if value not in ('', None) else 0.0
    except (KeyError, TypeError, ValueError, AttributeError):
        return 0.0


def _has(row, key):
    return isinstance(row, dict) and key in row


def features(row):
    flows = max(fnum(row, 'flows_out'), 1.0)
    bytes_out = max(fnum(row, 'bytes_out'), 1.0)
    ext_ratio = (fnum(row, 'ext_ratio') if _has(row, 'ext_ratio')
                 else fnum(row, 'ext_bytes_out') / bytes_out)
    resp_ratio = (fnum(row, 'resp_ratio') if _has(row, 'resp_ratio')
                  else fnum(row, 'bytes_in') / bytes_out)
    dir_ratio = (fnum(row, 'dir_ratio') if _has(row, 'dir_ratio')
                 else fnum(row, 'flows_in') / flows)
    return {
        'ports_out': fnum(row, 'ports_out'),
        'peers_out': fnum(row, 'peers_out'),
        'peers_in': fnum(row, 'peers_in'),
        'in_ports': fnum(row, 'in_ports'),
        'ext_ratio': ext_ratio,
        'resp_ratio': resp_ratio,
        'repeat_max': fnum(row, 'repeat_max'),
        'repeat_cv': fnum(row, 'repeat_cv'),
        'dir_ratio': dir_ratio,
        'bytes_out': fnum(row, 'bytes_out'),
        'bytes_per_flow': fnum(row, 'bytes_out') / flows,
        'flows_out': fnum(row, 'flows_out'),
    }


class BenignRef:
    """Empirical CDF of benign window features for one environment."""

    def __init__(self, rows):
        feats = [features(r) for r in rows]
        self.values = {k: np.sort(np.asarray([f[k] for f in feats]))
                       for k in FEATS}
        self.n = len(feats)

    def pct(self, key, value):
        arr = self.values[key]
        if len(arr) == 0:
            return 0.5
        return float(np.searchsorted(arr, value, side='left')) / len(arr)


def scanner_score(row, ref, tie_break=DEFAULT_TIE_BREAK):
    """Works on raw CSV rows or on dicts returned by `features`."""
    base = max(ref.pct('ports_out', fnum(row, 'ports_out')),
               ref.pct('peers_out', fnum(row, 'peers_out')))
    if tie_break:
        base += tie_break * ref.pct('flows_out', fnum(row, 'flows_out'))
    return base


def budget_threshold(benign_scores, budget):
    """Largest threshold whose benign exceedance is at most `budget`.

    Uses strict `>` at scoring time, so the returned value is the benign score
    just above the k-th largest, with k = round(budget * n).
    """
    scores = np.sort(np.asarray(benign_scores, dtype=float))
    if len(scores) == 0:
        return 0.0
    k = max(int(round(budget * len(scores))), 1)
    if k >= len(scores):
        return float(scores[0])
    return float(scores[-k - 1])


def evaluate(benign_scores, positive_scores, budgets):
    benign = np.asarray(benign_scores, dtype=float)
    positive = np.asarray(positive_scores, dtype=float)
    out = {}
    for budget in budgets:
        thr = budget_threshold(benign, budget)
        fpr = float((benign > thr).mean()) if len(benign) else None
        recall = float((positive > thr).mean()) if len(positive) else None
        out[str(budget)] = {
            'threshold': round(thr, 4),
            'recall': None if recall is None else round(recall, 4),
            'benign_alert': None if fpr is None else round(fpr, 5),
        }
    return out


def auc(positive_scores, benign_scores):
    from scipy.stats import rankdata
    positive = np.asarray(positive_scores, dtype=float)
    benign = np.asarray(benign_scores, dtype=float)
    if len(positive) == 0 or len(benign) == 0:
        return None
    ranks = rankdata(np.concatenate([positive, benign]))
    return float((ranks[:len(positive)].sum()
                  - len(positive) * (len(positive) + 1) / 2)
                 / (len(positive) * len(benign)))
