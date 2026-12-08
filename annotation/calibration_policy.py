"""Role-specific online calibration policy (label-free, causal).

Evidence from 2026-12-03 experiments:
  * scanner  : high-margin scores -> median location-shift anchor
               (UWF 2024: recall/FPR identical to fixed q)
  * flooder  : smooth scores -> previous-period 95th percentile
               (IoT-SFC: FPR error 4.70pp -> 2.31pp)
  * exfil    : skewed scores -> previous-period 99th percentile
               (UWF: recall close to fixed; location shift fails)

Usage:
    policy = CalibrationPolicy(base_scores)   # initial benign period
    for period_scores in stream:              # {role: [scores]}
        thr = policy.thresholds()
        ...
        policy.update(period_scores)

`period_scores` must contain all observed entity scores for that period
(including alerts). No labels are used.
"""
from __future__ import annotations

from typing import Dict, List

import numpy as np

try:
    from warmup_admissibility import admissibility
except ImportError:  # imported as annotation.calibration_policy
    from annotation.warmup_admissibility import admissibility

TARGETS = {'scanner': 0.95, 'flooder': 0.95, 'exfil': 0.99}
METHOD = {'scanner': 'median_shift', 'flooder': 'median_shift',
          'exfil': 'median_shift'}


class CalibrationPolicy:
    def __init__(self, base_scores: Dict[str, List[float]],
                 targets: Dict[str, float] | None = None,
                 prior_thresholds: Dict[str, float] | None = None,
                 expected_alert: float = 0.05,
                 admissibility_factor: float = 2.0):
        self.targets = dict(TARGETS)
        if targets:
            self.targets.update(targets)
        self.prior_thresholds = dict(prior_thresholds or {})
        self.base_median = {}
        self.base_thr = {}
        self.guard = {}
        self.calibratable = {}
        for role, vals in base_scores.items():
            a = np.asarray(vals, dtype=float)
            self.base_median[role] = float(np.median(a))
            self.base_thr[role] = float(
                np.quantile(a, self.targets.get(role, 0.95)))
            verdict = admissibility(
                a, self.prior_thresholds.get(role),
                expected_alert, admissibility_factor)
            self.guard[role] = verdict
            self.calibratable[role] = verdict['verdict'] == 'admissible'
        self.prev = None

    def thresholds(self) -> Dict[str, float]:
        out = {}
        for role, base in self.base_thr.items():
            target = self.targets.get(role, 0.95)
            if not self.calibratable.get(role, False):
                out[role] = self.prior_thresholds.get(role, base)
                continue
            if METHOD.get(role) == 'median_shift' and self.prev is not None:
                med = float(np.median(self.prev.get(role, [self.base_median[role]])))
                out[role] = base + (med - self.base_median[role])
            elif (self.prev is not None and role in self.prev
                  and len(self.prev[role]) > 0):
                out[role] = float(np.quantile(self.prev[role], target))
            else:
                out[role] = base
        return out

    def update(self, period_scores: Dict[str, List[float]]) -> None:
        self.prev = {k: np.asarray(v, dtype=float) for k, v in
                     period_scores.items()}

    def describe(self) -> Dict[str, dict]:
        return {role: {'method': METHOD.get(role, 'prev_quantile'),
                       'target_fpr': round(1 - t, 4),
                       'base_threshold': round(self.base_thr[role], 4),
                       'calibratable': self.calibratable.get(role),
                       'admissibility': self.guard.get(role)}
                for role, t in self.targets.items()}
