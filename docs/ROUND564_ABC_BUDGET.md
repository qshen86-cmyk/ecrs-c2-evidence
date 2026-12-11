# Round 564: ABC-style supervised comparator

Date: 2026-12-09.

## Scope

The second review names Alarm-Budget Calibration (ABC; Almalawi, *Symmetry*
18(12):2016, 2026) as the closest published operating-point method: a
supervised classifier whose threshold is set from local benign traffic under a
stated false-alarm budget. This round runs an adapted ABC-style comparator on
the same entity-window rows, the same 12 features, and the same budgets as
Round 510.

The comparator is a balanced logistic regression, not the authors' released
implementation. It is reported as a supervised reference, not as a
like-for-like replacement for the label-free ECRS protocol.

## Protocol

- Features: the 12 ECRS entity-window features.
- Threshold: `scanner_tiebreak.budget_threshold`, the largest threshold whose
  benign exceedance is at most the budget (strict `>` at scoring time).
- `in_dataset_cv`: 5-fold stratified out-of-fold predictions on the dataset's
  own benign + positive rows. This is a supervised in-dataset upper bound.
- `leave_one_dataset_out` (LODO): train on the other datasets' benign +
  positive rows for the same role, set the threshold on the held-out site's
  benign rows, and evaluate on its positives. This is the ABC-style cross-site
  protocol: the model is supervised elsewhere, the budget is local.
- Seeds: classifier 564; folds shuffled with seed 564.

## Results

### In-dataset 5-fold out-of-fold

| Dataset | Role (budget) | Recall | Benign alert | AUC | n benign | n positive |
|---|---|---:|---:|---:|---:|---:|
| UWF | scanner (1%) | 0.9996 | 1.00% | 0.9991 | 44,682 | 5,629 |
| UWF | exfil (1%) | 1.000 | 1.00% | 0.9999 | 44,682 | 111 |
| CIC-IDS2017 | flooder (5%) | 1.000 | 5.00% | 1.000 | 63,108 | 24 |
| CIC-IDS2017 | scanner (1%) | 0.889 | 0.87% | 0.9554 | 63,108 | 9 |
| CTU-IDSEVAL | scanner (1%) | 1.000 | 0.76% | 0.9999 | 9,496 | 4 |

### Leave-one-dataset-out (scanner)

| Held-out | Train datasets | Recall | Benign alert | AUC | n positive |
|---|---|---|---:|---:|---:|---:|
| UWF | CICIDS + CTU | 0.000 | 1.00% | 0.8255 | 5,629 |
| CIC-IDS2017 | CTU + UWF | 0.000 | 0.00% | 0.4897 | 9 |
| CTU-IDSEVAL | CICIDS + UWF | 0.500 | 0.81% | 0.8017 | 4 |

## Interpretation

- The supervised in-dataset model is a strong upper bound, as expected: with
  labels from the same environment it reaches 0.889--1.000 recall at the
  stated budget.
- The same model does not transfer. On the strongest LODO cell (UWF, 5,629
  positives), recall is 0.000 at a 1.00% local benign alert. The CICIDS and
  CTU cells have only 9 and 4 positives, so their point estimates are
  unstable; they are reported with n, not as precise rates.
- This is the contrast the paper needs: in-domain supervision is not the
  hard part; carrying the operating point to another environment is. Local
  calibration and role evidence are the paper's answer, not detection SOTA.
- The ECRS reference on the same UWF scanner task is 0.392 at 1% (v2) and
  0.743 with the 0.045 tie-break (v2.1). The supervised in-dataset number is
  higher; the cross-site number is lower. Both are reported.

## Reproduction

- `annotation/round564_abc_budget.py`
- `results/round564_abc_budget/summary.json`
- `results/round564_abc_budget/table_body.tex`
