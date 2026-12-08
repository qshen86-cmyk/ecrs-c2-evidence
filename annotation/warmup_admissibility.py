"""Warmup admissibility guard for online calibration (Round 504).

A benign warmup is a precondition for label-free threshold calibration. This
guard tests the warmup against an *external* pilot threshold (e.g. 0.95 from a
reference environment) and a nominal benign budget (5%).

If the warmup's exceedance rate is far above the budget, the warmup is not a
benign sample; the caller must not auto-calibrate and should report
`uncalibrated` or fall back to the external prior.

The check cannot establish purity without a prior threshold. With no prior,
the verdict is `undetermined`.
"""
from __future__ import annotations

import numpy as np

DEFAULT_THRESHOLD = 0.95
DEFAULT_EXPECTED = 0.05
DEFAULT_FACTOR = 2.0


def admissibility(scores, prior_threshold=DEFAULT_THRESHOLD,
                  expected=DEFAULT_EXPECTED, factor=DEFAULT_FACTOR):
    values = np.asarray(list(scores), dtype=float)
    if len(values) == 0 or prior_threshold is None:
        return {'verdict': 'undetermined', 'observed': None,
                'expected': expected, 'ratio': None,
                'n': int(len(values))}
    observed = float(np.mean(values >= prior_threshold))
    ratio = observed / expected if expected > 0 else float('inf')
    if ratio <= factor:
        verdict = 'admissible'
    else:
        verdict = 'not_admissible'
    return {'verdict': verdict, 'observed': round(observed, 4),
            'expected': expected, 'ratio': round(ratio, 3),
            'n': int(len(values))}
