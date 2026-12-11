# Baseline compatibility and scope

Date: 2026-12-09.

This note is the structured answer to the second review's missing-baseline
list. It separates three cases: a baseline we can run on the same unit and
budget, a baseline that needs a different protocol, and a baseline that is
cited but not run. It is not a claim of head-to-head comparison where the
protocol is not shared.

## Summary

| Method | Venue / year | Task and unit | Supervision | Status in this revision |
|---|---|---|---|---|
| Alarm-Budget Calibration (ABC) | Almalawi, *Symmetry* 18(12):2016, 2026 | classifier + local benign budget | supervised | **Adapted run (Round 564)** |
| EarlyCrow / PairFlow | Alageel & Maffeis, ISC 2022; arXiv 2502.05367 | host–destination pair C2 | supervised | **Adapted run (Round 565)** |
| RITA v5.x | Active Countermeasures, 2025 | beacon scoring over Zeek/NetFlow | unsupervised | **RITA-style port run (Round 568)**; full stack not run |
| Yilmaz et al. | 2026 | same Zeek metadata, label-free C2 | unsupervised | Not run; scoring code not obtained |
| Amara Korba et al. | 2024 | IoT-23 stealth C2, flow-based | supervised | Not run; flow-level unit, code not obtained |
| NetVAD | Fürst, Levi, Steindl, IEEE ISI 2026; arXiv 2606.01452 | identifier-free benign-only VAE | benign-only | Not run; different information regime |
| NetSight | Mousavipour, Dimanchev, Ghaderi, arXiv 2508.15100, 2025 | online shift + selective pseudo-label + KD | semi-supervised | Not run; claim scoped to our update rule |
| Mahboubi et al. | *JNCA* 2025 | unsupervised beaconing | unsupervised | Cited; implementation/data not obtained; not compared |
| Sefati et al. | *JNCA* 2026 | label-efficient botnet detection | weak supervision | Cited and positioned |
| CEDAR | ACM MobiHoc 2026 | one-class, source–destination context | benign-only | Cited; medium priority, not run |
| ConFID | *Internet of Things* 2026 | conformal one-class IoT detection | benign-only | Cited; medium priority, not run |

## What was run

### ABC-style comparator (Round 564)

- Same 12 entity-window features and the same budgets as Round 510.
- Balanced logistic regression; threshold selected on local benign rows with
  `scanner_tiebreak.budget_threshold`.
- In-dataset 5-fold out-of-fold: UWF scanner 0.9996, UWF exfil 1.000, CICIDS
  flooder 1.000, CICIDS scanner 0.889, CTU scanner 1.000.
- Leave-one-dataset-out scanner: UWF 0.000 (5,629 positives), CICIDS 0.000
  (9 positives), CTU 0.500 (4 positives).
- Interpretation: in-domain supervision is an upper bound; it does not carry
  the operating point across environments. This supports the paper's local
  calibration claim, not a detection-SOTA claim.

### PairFlow-style comparator (Round 565)

- Unit: pair-window (source, destination, destination port, protocol,
  5-minute window).
- Positives: pair-windows with a C&C-labelled flow. Negatives: benign
  pair-windows from the same held-out capture; IDSEVAL benign rows are
  training-only.
- Features: 13 PairFlow-style contextual summaries (persistence, bytes,
  ports, gap, destination port, protocol); balanced logistic regression.
- Leave-one-capture-out over IoT-23 36-1/48-1/49-1, threshold at 0.74% FPR:
  macro-F1 0.990/0.894/0.992; AUROC 1.000/0.989/0.999; positive counts
  289/46/89.
- This is an adapted supervised upper bound, not the published APT result.
  The label-free rule uses no attack labels at fit time, so the comparison is
  not head-to-head. The high separation is expected because the features
  include persistence, the main C2 signal in these captures.

### RITA-style port (Round 568)

- Ports the public `activecm/rita` `analysis/beacons.go` timestamp and
  data-size statistics and the duration coverage/longest-run terms to the same
  CTU-13 pair set. Weights 0.45/0.35/0.20; histogram omitted as in the
  `flowscope` reimplementation.
- Result: AUC 0.564; 0/16 C&C pairs at 0.5%, 0.74%, and 1% FPR; timestamp-only
  AUC 0.596. Not the full RITA v5 stack and not a favorable comparison.
- Interpretation: the low-FPR gap on CTU-13 is not unique to the paper's rule;
  the learned supervised baseline is the only comparator with ranking signal
  (AUC 0.782) at 18.9% alerts at 0.5.

## What was not run, and why

### RITA v5.x (full stack)

- RITA is a beacon-scoring tool with its own Zeek/NetFlow ingestion, state
  store, and scoring stack. The pair table in this project is a derived
  analysis table, not a RITA database.
- Running the full stack would require installing RITA, replaying the captures
  through it, and mapping its host/pair scores back to our pair-window set.
- Status: the scoring components are ported and run (Round 568); the full
  ingestion/ClickHouse stack is not run. The port is labelled as such.

### Yilmaz et al. 2026

- Same Zeek metadata, label-free C2 scoring; the review reports recall 1.00 at
  FPR 0.056.
- The scoring code and the exact feature construction were not obtained in
  this revision. Re-implementing from the abstract would not be the published
  method.
- Status: not run. We cite the result as an external reference point and do
  not claim a head-to-head comparison.

### Amara Korba et al. 2024

- Unit: flow-level stealth C2 on IoT-23, 94% at 1.53% FPR. The present rule is
  pair/entity-window level; a flow-level comparison would not test the same
  claim.
- The code was not obtained.
- Status: not run. It is a different unit, not a drop-in baseline.

### Mahboubi et al. 2025 (JNCA)

- Unsupervised beaconing; the paper cites it and positions the pair rule as a
  different operating point.
- The implementation and data were not obtained, so the citation is not a
  comparison.
- Status: cited but not compared. This is the venue's own recent work and
  remains the most visible missing comparison.

### EarlyCrow / PairFlow (published protocol)

- Unit: host–destination pair. The paper's C2 rule is also pair-level, so
  this is the closest baseline by unit.
- The published evaluation uses unseen APT captures and the PairFlow
  representation. This project has C&C flow labels for CTU-34 and IoT-23, but
  no APT-level pair truth, so the adapted run above is not a replication of
  the published number.
- Reporting the published 93.02% macro-F1 at 0.74% FPR without that caveat
  would overstate the comparison. The paper cites it and states that the
  operating point differs (supervised pair-level detector versus label-free
  candidate generator).

### NetVAD

- Unit: flow, identifier-free, benign-only VAE; evaluated on ToN-IoT and
  IoT-23. It does not use IP or port identity.
- The present protocol uses entity and pair identifiers, so the two methods
  see different information. A like-for-like comparison would require an
  identifier-free variant of the present features, which is a different
  experiment.
- Status: not run. Cited as a different information regime and as a
  per-class failure-boundary reference.

### NetSight

- NetSight combines supervised initial training, online shift detection,
  sample selection, and knowledge distillation. The present paper's negative
  result is about a specific naive rule: append windows with no alert as
  benign.
- The contradiction is therefore about the update rule, not about
  pseudo-labelling in general. The paper states that scope explicitly.
- A reconciliation experiment would add a selective, shift-gated update
  variant. It is a reasonable next step but not a baseline run: it changes
  the protocol under test.
- Status: not run. Cited and scoped.

## What would make each run comparable

| Method | Minimum additional input |
|---|---|
| EarlyCrow / PairFlow | Pair-level C2 labels with APT or capture-level truth; PairFlow feature table; agreed FPR denominator |
| NetVAD | Identifier-free feature table; per-class labels on ToN-IoT/IoT-23; released model or a specified VAE architecture |
| NetSight | A supervised initial detector; a shift detector; a selective pseudo-label rule; a KD teacher |
| ABC | A site-local labelled training set and a benign calibration window (the adapted run uses cross-dataset labels) |

## Response boundary

The paper does not claim that these baselines would lose. It claims that the
present contribution is a label-free evidence protocol with explicit
operating points, and that the missing comparisons are either different
information regimes or different update protocols. Where a same-unit
adaptation is possible (ABC), it is run; where it is not (EarlyCrow, NetVAD,
NetSight), the gap is stated rather than filled with an incomparable number.
