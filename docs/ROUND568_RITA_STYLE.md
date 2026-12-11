# Round 568: RITA-style score on the CTU-13 pair set

> **Superseded by Round 570.** This round used non-default weights
> (0.45/0.35/0.20), omitted the histogram term, and used total bytes as the
> data-size input. It is not a faithful RITA v5 comparison. Use
> `docs/ROUND570_RITA_REPRO.md` for the official-function result
> (AUC 0.4216; 0/8 at 0.5-1% FPR).

Date: 2026-12-11.

## Scope

The review asks for a same-pair-set comparison with RITA v5.x, Yilmaz et al.
2026, and Mahboubi et al. 2025. RITA's beacon scoring core is public in
`activecm/rita` (`analysis/beacons.go`). This round ports the timestamp,
data-size, and duration components to the same CTU-13 pair set used by Round
553. It is a **RITA-style component port**, not the full RITA v5
ingestion/ClickHouse stack.

## Ported components

- Timestamp score: consecutive deltas; require at least 4 timestamps and 3
  positive intervals; `(skewScore + madScore)/2`, where
  `skewScore = 1 - |(Q1 + Q3 - 2*Q2)/(Q3 - Q1)|` and
  `madScore = (median - MAD)/median`.
- Data-size score: the same statistical score over per-flow `TotBytes`.
- Duration score: coverage and longest-run consistency over hourly bins,
  with RITA's minimum-6-hour guard; `max(coverage, consistency)`.
- Final: `0.45*ts + 0.35*ds + 0.20*dur`, rounded to three decimals. The
  histogram term is omitted, as in the `flowscope` reimplementation. The
  full RITA weights are config-supplied; we state the weights used here.

## Data

- CTU-13 scenario 1 (`capture20110810.binetflow`), 6.12 hours.
- Pair set: 293,172 pairs with at least two active 5-minute windows.
- Positives: 16 pairs with a C&C-labelled flow. Negatives: 293,156.

## Results

| Score | AUC | AP | Recall @ 0.5% FPR | @ 0.74% | @ 1% |
|---|---:|---:|---:|---:|---:|
| RITA-style full (ts+ds+dur) | 0.564 | 7.6e-05 | 0/16 | 0/16 | 0/16 |
| Timestamp only | 0.596 | 7.6e-05 | 0/16 | 0/16 | 0/16 |
| Timestamp + data size | 0.562 | 8.9e-05 | 0/16 | 0/16 | 1/16 at 1% |

At the matched FPR thresholds, the RITA-style score has zero true positives.
The duration component is zero for most positive pairs because the capture
spans 6.12 hours and RITA's minimum is six hourly bars; many C&C pairs have
fewer than four timestamps and receive a zero timestamp score.

## Comparison with the paper's C2 evidence

- The paper's rule: 0/16 C&C pairs at 0.7, AUC 0.385 (all 16 positives gated;
  15 benign pairs above 0.7). The corrected value replaces the earlier 0.219,
  which came from a `TotPkts`/`TotBytes` column-index bug in Round 553.
- The learned supervised baseline (Round 553, corrected): AUC 0.794; 13/16 at
  0.5 but 51,647 false pairs (17.6% of the audit sample). It has ranking
  signal, not a deployable low-FPR operating point.
- RITA-style: AUC 0.564, 0/16 at 0.5--1% FPR.

The low-FPR gap on CTU-13 is not unique to the paper's rule. The honest
reading is that the C2 rule is a label-free candidate generator with a
cadence/payload boundary, not a low-FPR detector; the RITA-style port does not
rescue the low-FPR regime on this pair set.

## Caveats

- Not the official RITA v5 stack; the histogram term and ClickHouse ingestion
  are omitted.
- CTU-13 is a binetflow export, not Zeek; RITA normally consumes Zeek logs.
- The duration guard zeroes many short pairs; this is faithful to the stated
  six-hour minimum but makes the duration component uninformative on a
  6.12-hour capture.
- Sixteen positives make the recall estimate coarse.
- Yilmaz et al. 2026 and Mahboubi et al. 2025 were not run; their code was not
  available. They remain published operating-point references, not
  same-pair-set comparisons.

## Reproduction

- `annotation/round568_rita_style_ctu13.py`
- `results/round568_rita_style_ctu13/summary.json`
- `results/round568_rita_style_ctu13/summary.md`
