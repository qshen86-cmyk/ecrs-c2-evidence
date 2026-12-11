# Round 570: RITA v5 official scoring reproduction on CTU-13

Date: 2026-12-11.

## What was reproduced

The **official RITA v5 Go scoring functions** from `activecm/rita`
(`analysis/beacons.go`) were executed on a CTU-13 host-pair table. The
official Go test suite for the beacon functions passes:

- `TestGetTimestampScore`
- `TestGetDataSizeScore`
- `TestGetHistogramScore`
- `TestGetDurationScore`
- `TestGetBeaconScore`
- `TestCalculateBowleySkewness`
- `TestComputeHistogramBins`
- `TestCreateHistogram`

The full RITA ClickHouse ingestion/UI stack was **not** run. This is a
scoring-function reproduction, not an end-to-end RITA deployment.

## Configuration

RITA v5 defaults from `config/config.go`:

| Parameter | Value |
|---|---:|
| Timestamp score weight | 0.25 |
| Data-size score weight | 0.25 |
| Duration score weight | 0.25 |
| Histogram score weight | 0.25 |
| Unique connection threshold | 4 |
| Duration min hours seen | 6 |
| Duration ideal consistent hours | 12 |
| Histogram mode sensitivity | 0.05 |
| Histogram bimodal outlier removal | 1 |
| Histogram bimodal min hours | 11 |
| Histogram span | 24 h |

Data-size input uses RITA's `src_ip_bytes_list` (source bytes), not total
connection bytes.

## Data

- CTU-13 scenario 1 (`capture20110810.binetflow`), 2011-08-10 09:46:53 to
  15:54:07.
- Host-pair unit: `(src,dst)`, because RITA scores host pairs rather than
  `(src,dst,dport)`.
- 697,518 host pairs; 22 positive host pairs (any `-CC<n>-` flow).
- 86,713 pairs satisfy RITA's minimum (unique timestamps >= 4, count < 86,400).
- 8 positive pairs are scoreable; **14 positive pairs are unscored** because
  they have fewer than 4 unique timestamps.

## Results

### Matched benign FPR

| Score | AUC | AP | Recall @0.5% FPR | @0.74% | @1% |
|---|---:|---:|---:|---:|---:|
| RITA v5 official functions | 0.4216 | 0.000143 | 0/8 | 0/8 | 0/8 |
| Paper rule, host-pair aggregate | 0.3989 | 0.000092 | 0/8 | 0/8 | 0/8 |

### RITA raw thresholds

| Raw score | Recall | Benign FPR |
|---:|---:|---:|
| 0.3 | 6/8 | 81.33% |
| 0.4 | 2/8 | 43.01% |
| 0.5 (Base 50) | 2/8 | 18.43% |
| 0.6 | 2/8 | 10.09% |
| 0.7 | 0/8 | 4.76% |
| 0.75 (Low 75) | 0/8 | 3.47% |
| 0.8 | 0/8 | 2.63% |
| 0.9 (Med 90) | 0/8 | 0.74% |

The paper rule gives 0/8 at every raw threshold because all eight scoreable
C&C host pairs have bytes/flow above the 200-byte gate.

### IoT-23 host-pair recall

Each capture has one C&C host pair, so recall is 0/1 or 1/1. The CTU-13
thresholds are those calibrated at 0.5%/0.74%/1% benign FPR.

| Capture | Pair | RITA | ts | ds | dur | hist | >0.5 | >0.7 | >0.9 | >CTU-13 0.74% (0.9) |
|---|---|---:|---:|---:|---:|---:|:---:|:---:|:---:|:---:|
| 36-1 | 192.168.1.198 -> 185.130.215.13 | 0.833 | 0.833 | 0.500 | 1.000 | 1.000 | Y | Y | N | N |
| 49-1 | 192.168.1.193 -> 134.209.72.171 | 0.992 | 0.967 | 1.000 | 1.000 | 1.000 | Y | Y | Y | Y |
| 48-1 | 192.168.1.200 -> 167.99.182.238 | 0.607 | 0.929 | 0.500 | 1.000 | 0.000 | Y | N | N | N |

At RITA's Base 0.5 threshold, all three IoT-23 C2 host pairs are detected.
At the CTU-13 0.74% FPR threshold (0.9), only 49-1 is detected; 36-1 (0.833)
and 48-1 (0.607) are missed. The Base threshold has 18.4% benign FPR on
CTU-13, so 3/3 recall is not a low-FPR operating point.

The paper's rule at its native `(src,dst,dport)` unit detects 0.955/0.865/0.711
on 36-1/49-1/48-1 at 0.7, but its benign denominators are shared or weak and
the unit differs. This is not a like-for-like comparison; it is context for
the candidate-generator claim.

## Interpretation

- Official RITA v5 scoring **does not rescue the low-FPR C2 regime** on this
  CTU-13 host-pair set: 0/8 at 0.5-1% FPR.
- At RITA's Base 50 threshold (raw 0.5), recall is 2/8 with 18.4% benign FPR;
  at Low 75 and Med 90, recall is 0/8.
- The paper's rule also gets 0/8. The low-FPR gap is not unique to the paper's
  rule; both the paper's rule and official RITA scoring are weak here.
- RITA's minimum of four unique timestamps excludes 14 of 22 C&C host pairs;
  this is a coverage boundary, not a performance result.
- The earlier Round 568 "RITA-style" port used 0.45/0.35/0.20 weights, omitted
  histogram, and used total bytes; it is **not** a faithful RITA comparison.
  The official RITA result is AUC 0.4216, 0/8 at 0.5-1% FPR. The manuscript's
  current RITA-style paragraph should be replaced or removed after the code
  and data are locked.

## Reproduction artifacts

- `annotation/round570_build_rita_input.py`
- `annotation/round570_rita_compare.py`
- `papers_external/rita_src/rita-main/analysis/zz_rita_repro_test.go`
- `results/round570_rita_repro/ctu13_host_pairs.json`
- `results/round570_rita_repro/ctu13_rita_scores.json`
- `results/round570_rita_repro/comparison.json`
- `results/round570_rita_repro/comparison.md`

## Caveats

- Scoring-function reproduction, not the full RITA ingestion/ClickHouse stack.
- Host-pair unit; the paper's rule is native at `(src,dst,dport)`. The
  host-pair rule is a re-aggregation for a common unit.
- CTU-13 binetflow, not Zeek; RITA normally consumes Zeek logs.
- Only 8 scoreable positives; confidence intervals on recall are wide.
- No IoT-23 run yet; IoT-23 Zeek logs are available if the full stack or a
  second host-pair comparison is added.
