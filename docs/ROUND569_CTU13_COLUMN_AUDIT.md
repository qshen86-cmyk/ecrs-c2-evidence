# Round 569: CTU-13 byte-column audit and corrected C2 baseline

Date: 2026-12-11.

## Finding

Round 553's CTU-13 builder used:

```python
tot_b = float(row[11])   # header: row[11] = TotPkts
src_b = float(row[13])   # row[13] = SrcBytes
rb = max(tot_b - src_b, 0)
```

The binetflow header is:

```
StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,
TotPkts,TotBytes,SrcBytes,Label
```

so the correct response bytes are `TotBytes - SrcBytes` (`row[12] - row[13]`),
not `TotPkts - SrcBytes`. The error changed the C2 rule's response-byte gate
and the learned baseline's response features.

## Impact

| Metric | Buggy (Round 553 old) | Corrected |
|---|---:|---:|
| C2 rule AUC | 0.219 | **0.385** |
| C2 rule @0.7 | 0/16, 124 FP | **0/16, 15 FP** |
| Learned AUC (5-fold) | 0.782 | **0.794** |
| Learned @0.5 | 12/16, 55,299 FP (18.9%) | **13/16, 51,647 FP (17.6%)** |

The qualitative conclusion does not change: the rule detects 0/16 CTU-13 C&C
pairs at 0.7, and the learned model has ranking signal but no usable low-FPR
operating point.

## Why the rule AUC is below 0.5

All 16 C&C pairs are gated:

- bytes/flow: min 312.67, median 593.05, max 116,701.11 (gate >= 200);
- response/flow: min 227.33, median 558.00, max 123,173.56 (gate >= 100);
- flow rate: 12--68 flows/h (below the 84 flows/h floor at 0.7).

Every positive therefore has score 0. Fifteen benign pairs score above 0.7.
With all positives tied at zero, the AUC is determined by the fraction of
negatives at zero; the value 0.385 is a gate boundary, not a ranking signal.
The earlier 0.219 was inflated by the column bug, which left many benign
pairs non-gated.

## Corrected artifacts

- `annotation/round569_ctu13_column_audit.py` — side-by-side audit.
- `annotation/round553_ctu13_beacon.py` — corrected to `row[12]`.
- `results/round553_ctu13_beacon/summary.json` — corrected run.
- `results/round553_ctu13_beacon/summary_buggy.json` — preserved old run.
- `results/round569_ctu13_column_audit/summary.json` — audit output.

The manuscript's C2 paragraph and Table 9 now use 0.385/0/16/15 and
0.794/13/16/51,647.
