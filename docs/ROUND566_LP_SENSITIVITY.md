# Round 566: LP sensitivity to source-error assumptions

Date: 2026-12-10; updated 2026-12-13.

## Scope

The partial-identification bound is conditional on the anchor and second-source
TPR/FPR assumptions. The paper fixes anchor TPR >= 0.85 / FPR <= 0.10
(`a1=0.15`, `b1=0.10`) and second-source TPR >= 0.70 / FPR <= 0.30
(`a2=0.30`, `b2=0.30`). This round recomputes the UWF scanner and exfil 2x2
tables and sweeps the assumptions.

## Protocol

- Same UWF rows, same reference half-day, same two sources as Rounds 547/562.
- Grid: anchor `a1` in {0.05, 0.10, 0.15, 0.20, 0.30} (TPR >= 0.95 ... 0.70);
  anchor `b1` in {0.05, 0.10, 0.15, 0.20}; second-source `a2` in
  {0.20, 0.30, 0.40} (TPR >= 0.80 ... 0.60); `b2` in
  {0.20, 0.30, 0.40, 0.50, 0.60, 0.70}.
- For each combination, solve the same LP as Round 540 and report the lower
  bound for the agreement cell `(S1=1, S2=1)`.
- 360 combinations per role (5 x 4 x 3 x 6). The extended `b2` range covers
  the lab's `b2=0.60` choice.

## Results

| Role | n | Empirical agreement | Baseline LP lower | Grid min | Grid max | Certified at 0.9 |
|---|---:|---:|---:|---:|---:|---:|
| scanner | 39,731 | 0.6848 | 0.5738 | 0.0411 | 0.7981 | 0/360 |
| exfil | 34,213 | 0.0839 | 0.0000 | 0.0000 | 0.0235 | 0/360 |

Anchor-only sweep at `a2=0.30, b2=0.30` (scanner LP lower bound):

| a1 \ b1 | 0.05 | 0.10 | 0.15 | 0.20 |
|---|---:|---:|---:|---:|
| 0.05 | 0.7981 | 0.5738 | 0.3231 | 0.0411 |
| 0.10 | 0.7981 | 0.5738 | 0.3231 | 0.0411 |
| 0.15 | 0.7981 | 0.5738 | 0.3231 | 0.0411 |
| 0.20 | 0.7981 | 0.5738 | 0.3231 | 0.0411 |
| 0.30 | 0.7981 | 0.5738 | 0.3231 | 0.0411 |

## Interpretation

- The scanner lower bound never reaches 0.9 in the tested grid, even under
  the strictest assumptions (`a1=0.05, b1=0.05, a2=0.20, b2=0.20` gives
  0.7981). The refusal at epsilon=0.1 is robust over this grid.
- The anchor FPR bound `b1` is the binding assumption; the TPR error `a1` has
  no effect in this range. Moving `b1` from 0.05 to 0.20 lowers the scanner
  bound from 0.7981 to 0.0411.
- The exfil bound stays between 0 and 0.0235; the `[0,1]` result is vacuous
  under every tested setting. The "not certified" verdict there is trivial,
  as the review notes.
- Extending `b2` from 0.40 to 0.70 does not change either range, so the
  refusal is not an artifact of truncating the grid below the lab's 0.60.

## Reproduction

- `annotation/round566_lp_sensitivity.py`
- `results/round566_lp_sensitivity/summary.json`
- `results/round566_lp_sensitivity/summary.md`
- `docs/ROUND566_LP_SENSITIVITY_GRID.csv` (per-point bounds, 360 rows per
  role)
