# Round 563: entity-window recall@k

Date: 2026-12-09.

## Scope

Rounds 560--561 measured the benign side of the entity-window policy: a fixed
0.7 pair threshold alerts 30.7% of CIDDS benign entity windows, a top-1 or
top-5% cap lowers the held-out rate to 8.6--12.4%, and a cumulative rank
budget reaches 5.00% by construction. Those runs did not measure whether the
cap retains the labelled C2 source.

This round scores all active entities on labelled C2 captures and asks one
question: when the policy keeps the top-k positive-score entities per
five-minute window, is the labelled C2 source in the retained set?

The unit is the entity-window (source, 5-min window). The score is the frozen
C2 v2 persistent-pair score, with the same payload and cadence gates used in
the paper. A window is a hit when at least one labelled C2 source for that
window is retained. This is a **retention** metric, not attack-detection
recall and not a ranking test when only one entity has a positive score.

## Protocol

- Captures: CTU-IoT-Malware-Capture-34-1 (C&C `det_label`), IoT-23 36-1,
  48-1, and 49-1 (C&C flow label).
- All active sources are scored; the earlier Round 519 evaluation streamed
  only C&C sources for speed and could not rank a window.
- Per window, rank by score and keep the top-k with a strictly positive
  score (k = 1, 3, 5). Ties are broken by source address.
- Compare with fixed score thresholds 0.5/0.7/0.9 on the same windows.
- Missing Zeek numeric fields (`-`, `(empty)`) are treated as 0.0; skipping
  them would drop most single-packet reconnaissance rows.

## Results

| Capture | GT windows | Mean candidates/window | recall@1 | recall@3 | recall@5 | τ=0.5 | τ=0.7 | τ=0.9 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CTU-34 | 160 | 1.00 | 1.000 | 1.000 | 1.000 | 0.925 | 0.9125 | 0.8938 |
| IoT-23 36-1 | 289 | 2.29 | 1.000 | 1.000 | 1.000 | 0.9689 | 0.955 | 0.9412 |
| IoT-23 48-1 | 45 | 20.77 | 1.000 | 1.000 | 1.000 | 0.800 | 0.7111 | 0.6222 |
| IoT-23 49-1 | 89 | 19.37 | 1.000 | 1.000 | 1.000 | 0.8989 | 0.8539 | 0.809 |
| **Total** | **583** | — | **1.000** | **1.000** | **1.000** | — | — | — |

The score is sparse: the mean number of entities with a strictly positive
score is exactly 1.0 in every capture. Consequently top-1, top-3, and top-5
retain the same single positive candidate. The result says the cap does not
discard the C2 source; it does not establish discrimination among several
positive candidates. CTU-34 has only one active candidate per window, so it
is a sanity check rather than a ranking test.

## Benign side

From Rounds 560--561 on held-out CIDDS weeks:

| Dataset | Test windows | fixed 0.7 | top-1 cap | top-5% cap | cumulative 5% budget |
|---|---:|---:|---:|---:|---:|
| CIDDS-001 | 23,478 | 24.95% | 8.59% | 8.77% | 5.00% |
| CIDDS-002 | 16,395 | 27.36% | 12.28% | 12.35% | 5.00% |

The threshold policy remains uncalibrated; the top-k cap is the display
policy; the cumulative rank budget reaches 5% by construction.

## Not run

IoT-23 33-1 was not scored. Its `conn.log.labeled` is 7.4 GB; the all-source
pass is outside the experiment budget. Its pair-level 0.7 threshold boundary
is already reported in the paper. The 36-1 pass required about 87 s for
13.6 M flows; 33-1 is roughly four times larger and would need a streaming
window buffer rather than a full in-memory sort.

## Reproduction

- `annotation/round563_entity_window_recall.py`
- `results/round563_entity_window_recall/summary.json`
- `results/round563_entity_window_recall/summary.md`
