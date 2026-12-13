# Round 571: capacity-sized role-queue precision

Date: 2026-12-13.

## Scope

The paper calls the role layer a candidate queue. The review asked for a
capacity-sized precision measure, not only the attribution precision in the
role table. This round ranks evaluation windows by the ECRS role score and
measures what a fixed-size queue would contain.

## Protocol

- Score: the ECRS role formulas (scanner, exfil, flooder) computed as
  percentiles against a local benign reference.
- Reference/evaluation split:
  - UWF: first half of 2024-10-27 benign windows as reference; all other UWF
    windows as evaluation.
  - CICIDS: Monday benign windows as reference; Tuesday--Friday as evaluation.
  - CTU: first half of the benign user-traffic capture as reference; the
    second half plus the malicious captures as evaluation.
- For each role, rank evaluation windows by the role score and take the top
  $K$ windows. Precision@K is the fraction whose label is the role.
- $K=50,100,500$. This is a queue audit, not a detector benchmark; the
  reference and evaluation rows are not a production traffic mix.

## Results

| Task | Eval n | Positives | Base rate | P@50 | P@100 | P@500 |
|---|---:|---:|---:|---:|---:|---:|
| UWF scanner | 39,731 | 5,629 | 14.168% | 1.000 | 1.000 | 1.000 |
| UWF exfil | 34,213 | 111 | 0.324% | 1.000 | 1.000 | 0.204 |
| CICIDS flooder | 47,445 | 24 | 0.051% | 0.240 | 0.180 | 0.042 |
| CICIDS scanner | 47,430 | 9 | 0.019% | 0.100 | 0.050 | 0.010 |
| CTU scanner | 5,215 | 4 | 0.077% | 0.080 | 0.040 | 0.008 |

Enrichment over the base rate is 7x for UWF scanner, 309x for UWF exfil at
K=100, 356x for CICIDS flooder, 264x for CICIDS scanner, and 52x for CTU
scanner.

## Interpretation

- The queue is strongly enriched, but precision at a fixed capacity is low for
  the sparse CICIDS and CTU roles. A 100-slot queue for CICIDS flooder would
  contain about 18 true flooder windows; for CICIDS scanner about 5.
- UWF exfil is the exception at K=100 because the positive set is 111 windows
  and the score ranks them first; at K=500 precision falls to 0.204, close to
  the attribution precision reported in the role table.
- Queue precision is not attribution precision. The former counts the top-K
  ranked windows for one role; the latter counts all windows assigned to that
  role. The paper now reports both and labels them separately.
- This supports the paper's wording: the role layer is a candidate generator
  for analyst review, not a triage verdict.

## Reproduction

- `annotation/round571_queue_precision.py`
- `results/round571_queue_precision/summary.json`
- `results/round571_queue_precision/summary.md`
