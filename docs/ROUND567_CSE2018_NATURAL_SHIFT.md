# Round 567: CIC-IDS2017 -> CSE-CIC-IDS2018 natural-shift test

Date: 2026-12-10; updated 2026-12-13.

## Scope

The review asks for the canonical next-year counterpart to CIC-IDS2017. The
Avalanche CICFlowMeter CSVs do not carry IP fields, but the CNS2022-revised
CSE-CIC-IDS2018 flow table used in Round 107 does: `Src IP`, `Dst IP`,
`Src Port`, `Dst Port`, `Timestamp`, byte counts, and `Label`. This round
builds five-minute entity windows from that table and runs a flooder
natural-shift test.

## Data

- Day: 2018-02-15, 5,410,102 flows, 12:23:15 to 01:14:55 next day.
- Labels: BENIGN 5,372,471; DoS GoldenEye 22,560; DoS Slowloris 8,490;
  attempted variants 4,301/2,280.
- Entity windows: 182,954; 17 DoS windows and 182,937 BENIGN windows.
- Local calibration uses the first benign hour (22,777 windows). Those windows
  are excluded from the held-out benign denominator, which is **160,160**.
- The table is the CNS2022-revised flow table (Round 107), not the original
  CSE-CIC-IDS2018 CICFlowMeter CSV. It is the same day; the revised table adds
  IP fields and labels. This provenance is a caveat, not a claim that the
  original CSV has IPs.

## Protocol

- Reference: CIC-IDS2017 benign entity windows (63,108 rows), flooder score
  `0.6*pct(repeat_max) + 0.4*pct(bytes_out)`, 5% budget.
- Cross-year: threshold selected on the 2017 reference, applied unchanged to
  2018.
- Local calibration: first benign hour of 2018 (22,777 windows) as the
  reference, threshold applied to the remaining 2018 windows.
- Positives: entity windows with at least one DoS flow. Negatives: windows
  with only BENIGN flows. Attempted-only and mixed windows are excluded
  (none in this day after aggregation).

## Results

| Calibration | Threshold | DoS recall | Benign alert |
|---|---:|---:|---:|
| 2017 reference, 5% | 0.9518 | 0.9412 [0.7302, 0.9895] | 7.066% [6.95%, 7.18%] |
| 2018 first benign hour, 5% | 0.9586 | 0.9412 [0.7302, 0.9895] | 5.16% [5.05%, 5.27%] |

The local row uses the 160,160 held-out benign windows; the 22,777-window
calibration prefix is excluded. 5.16% is near the 5% target but its interval
excludes 5.0, so this is not an exact budget match.

Per label at both the 2017 and local thresholds:

| Label | Windows | Recall |
|---|---:|---:|
| DoS GoldenEye | 8 | 0.875 [0.529, 0.978] |
| DoS Slowloris | 9 | 1.000 [0.701, 1.000] |

## Interpretation

- Recall transfers across the year: 16/17 DoS windows are detected with the
  2017 threshold. The confidence interval is wide because the day has only 17
  positive windows.
- The benign budget does not transfer exactly: the 2017 threshold alerts
  7.07% of 2018 benign windows against a 5% budget. Local calibration on the
  first benign hour reduces the held-out rate to 5.16%, just above the 5%
  budget, with unchanged recall. This is a near-budget result, not an exact
  restoration.
- Only the flooder role is evaluated. The day has no scanner/exfil labels,
  and the revised table lacks the inbound-flow fields used by those scores.
  This is a one-role natural-shift test, not a full replication of every role
  claim.

## Reproduction

- `annotation/round567_cse2018_natural_shift.py`
- `results/round567_cse2018_natural_shift/summary.json`
- `results/round567_cse2018_natural_shift/summary.md`
