# Round 565: PairFlow-style adapted supervised baseline

Date: 2026-12-09.

## Scope

EarlyCrow/PairFlow (Alageel & Maffeis, ISC 2022; arXiv 2502.05367) is the
closest supervised pair-level C2 baseline. The published model uses APT
captures and the PairFlow contextual summary; this project has C&C flow labels
for IoT-23 and CTU-34 but no APT-level pair truth. This round therefore runs a
bounded adaptation and labels it as such.

## Protocol

- Unit: pair-window (source, destination, destination port, protocol,
  5-minute window).
- Positives: pair-windows with at least one C&C-labelled flow.
- Negatives: pair-windows with only Benign-labelled flows from the same
  held-out capture. CTU-IDSEVAL benign pair-windows are training-only; they
  are not in the test set, so the model cannot separate C2 from benign by
  dataset identity.
- Features (13): log flow count, log orig bytes, log response bytes, log
  unique source ports, cumulative active windows, log cumulative flows,
  flows per active window, bytes per flow, response bytes per flow, response/
  orig ratio, window gap, log destination port, protocol code.
- Model: balanced logistic regression on standardised features. This is a
  linear adaptation, not the published neural PairFlow model.
- Split: leave-one-capture-out over IoT-23 36-1/48-1/49-1. Train on
  CTU-IDSEVAL benign plus the other two captures; test on the held-out
  capture's C&C and Benign pair-windows.
- Threshold: set on the held-out capture's benign scores at 0.74% FPR, the
  operating point reported for EarlyCrow.

## Results

| Held-out | n test | n positive | n negative | FPR | Recall | Macro-F1 | AUROC | AP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| IoT-23 36-1 | 1,587 | 289 | 1,298 | 0.77% | 1.000 | 0.990 | 1.000 | 1.000 |
| IoT-23 48-1 | 2,837 | 46 | 2,791 | 0.75% | 0.957 | 0.894 | 0.989 | 0.960 |
| IoT-23 49-1 | 3,714 | 89 | 3,625 | 0.08% | 1.000 | 0.992 | 0.999 | 0.900 |

## Interpretation and caveats

- The adapted supervised classifier separates C&C from benign pair-windows
  very well on these captures. This is expected: the features include
  persistence (active windows, cumulative flows, window gap), which is the
  main C2 signal in IoT-23.
- The result is a supervised upper bound on this label set, not a replication
  of the published EarlyCrow APT result. The published number uses unseen APT
  captures and the PairFlow representation; neither is available here.
- Positive counts are small (46--289). The 48-1 cell has 46 positives, so its
  macro-F1 is the least stable.
- The test negatives are same-capture benign pair-windows. This is the fair
  cross-capture test; an earlier run that mixed IDSEVAL benign into the test
  set produced AUROC 1.0 for the wrong reason (dataset identity), and was
  discarded.
- The comparison with the label-free rule is not head-to-head: the
  supervised model uses attack labels from other captures and a benign
  calibration set, while the rule uses only a local benign reference. The
  paper's claim is about the label-free operating point, not about beating a
  supervised model trained with labels.

## Reproduction

- `annotation/round565_pairflow_adapted.py`
- `results/round565_pairflow_adapted/summary.json`
- `results/round565_pairflow_adapted/summary.md`
