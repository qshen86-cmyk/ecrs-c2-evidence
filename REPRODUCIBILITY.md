# Reproducibility note

This file consolidates the constants, data layout, commands, and known
caveats for the manuscript *Environment-Calibrated Roles and Persistent-Pair
C2 Evidence*. The code is code-only; raw datasets are not redistributed.
See `DATASETS.md` for links and local paths.

## Environment

The reported runs used:

| Package | Version |
|---|---|
| Python | 3.11 |
| numpy | 1.26.4 |
| scipy | 1.11.4 |
| scikit-learn | 1.2.2 |
| pyarrow | 14.0.2 |
| matplotlib | 3.8.0 |
| SciencePlots | installed |

`pip install -r requirements.txt` is the intended install. The exact versions
above are the ones used for the final audit; newer NumPy 2.x builds may be
ABI-incompatible with scikit-learn 1.2.x.

## Consolidated hyperparameters

| Component | Parameter | Value |
|---|---|---|
| Windows | window length | 300 s |
| Windows | minimum flows per entity-window | 3 |
| ECRS | scanner score | `max(pct(ports_out), pct(peers_out))` |
| ECRS | flooder score | `0.6*pct(repeat_max) + 0.4*pct(bytes_out)` |
| ECRS | exfil score | `0.5*pct(bytes_out) + 0.3*pct(bytes_per_flow) + 0.2*(1-pct(resp_ratio))` |
| ECRS | victim score | `0.5*pct(peers_in) + 0.3*(1-pct(in_ports)) + 0.2*pct(dir_ratio)` |
| ECRS | infected score | `0.4*(1-pct(repeat_cv)) + 0.3*pct(repeat_max) + 0.3*pct(ext_ratio)` |
| ECRS | nominal q, scanner/flooder | 0.95 |
| ECRS | nominal q, exfil/victim/infected | 0.99 |
| ECRS | role margin | 0.05 |
| ECRS-v2.1 | scanner tie-break weight | 0.045 (`0.045*pct(flows_out)`) |
| C2 | active-hour cap | 1.667 h |
| C2 | flow-rate cap | 120 flows/h |
| C2 | bytes-per-flow gate | < 200 |
| C2 | response-bytes-per-flow gate | < 100 |
| C2 | fixed threshold (comparison) | 0.7 |
| Calibration | split-conformal alpha | 0.05 |
| Calibration | bootstrap B | 10,000 (role intervals), 1,000 (partial-ID cluster) |
| Calibration | bootstrap seeds | 551 (role intervals), 562 (partial-ID cluster) |
| Partial ID | epsilon | 0.1 |
| Partial ID | anchor TPR / FPR | >= 0.85 / <= 0.10 (alpha=0.15, beta=0.10) |
| Partial ID | second-source TPR / FPR | >= 0.70 / <= 0.30 (alpha=0.30, beta=0.30) |
| Learned baseline | k-NN k | 10 |
| Learned baseline | logistic-regression L2 | 0.01 |
| Baselines | Isolation Forest trees | 100 |
| Baselines | One-Class SVM calibration rows | 500 |
| Baselines | LOF calibration rows / neighbours | 1,000 / 20 |
| Partial ID | source-error sweep | anchor TPR 0.70-0.95, FPR 0.05-0.20; second TPR 0.60-0.80, FPR 0.20-0.40 |
| ABC adaptation | model / calibration | balanced logistic regression; 5-fold out-of-fold; local benign budget |
| PairFlow adaptation | unit / features / threshold | pair-window; 13 features; 0.74% FPR |
| Streaming | capture / runs / host | UWF 2024, 255,443 flows; 5 runs; 28-CPU, 68.5 GB RAM host |
| TQH-C2 | beacon intervals / jitter | 30, 300, 1800, 3600 s / 0, 30, 70% |

## Data layout

Scripts resolve data relative to the repository root:

```
data/external_public/<dataset>/
```

The main directories are listed in `DATASETS.md`. Raw datasets are not in the
repository. The entity table used by the role and partial-ID experiments is
`annotation/entity_gt_windows.csv`, built by
`annotation/entity_gt_windows.py` from UWF/CTU/CICIDS raw files. A full rebuild
on 2026-12-08 reproduced the same row counts, label counts, and SHA256
(`316422226beb484da1dd395b2edec3641f6d2368120f89df1899f8c7038641da`).

## Minimum commands

```bash
# 1. entity table (UWF/CTU/CICIDS raw data required)
python -I annotation/entity_gt_windows.py

# 2. role scores and attribution
python -I annotation/ecrs_role_q_sweep.py
python -I annotation/local_calibrated_roles.py
python -I annotation/round510_baselines.py
python -I annotation/round515_role_priority.py

# 3. C2 evidence
python -I annotation/round519_iot23_blind_c2.py 36-1 49-1 33-1 48-1 39-1
python -I annotation/round545_cidds_window_fpr.py --help
python -I annotation/round551_cluster_intervals.py --boot 10000 --seed 551
python -I annotation/round553_ctu13_beacon.py
python -I annotation/round556_tqh_c2.py
python -I annotation/round558_tqh_all_profiles.py
python -I annotation/round560_entity_window_calibration.py
python -I annotation/round561_entity_budget_policy.py

# 4. calibration / statistics / review follow-up
python -I annotation/round539_conformal_aci.py
python -I annotation/round540_partial_id.py
python -I annotation/round541_partial_id_uwf.py
python -I annotation/round562_partial_id_cluster.py --boot 1000 --seed 562
python -I annotation/round563_entity_window_recall.py --captures 34-1 36-1 48-1 49-1
python -I annotation/round564_abc_budget.py
python -I annotation/round565_pairflow_adapted.py
python -I annotation/round566_lp_sensitivity.py
python -I annotation/round567_cse2018_natural_shift.py
python -I annotation/round568_rita_style_ctu13.py
python -I annotation/round569_ctu13_column_audit.py
python -I annotation/round570_build_rita_input.py
python -I annotation/round570_build_rita_iot23.py --captures 36-1 49-1 48-1
# then run rita_repro/zz_rita_repro_test.go against official RITA v5 source
python -I annotation/round570_rita_compare.py
python -I annotation/round570_rita_iot23_eval.py
python -I annotation/round571_queue_precision.py
python -I annotation/streaming_benchmark.py --runs 5

# 5. container lab
cd lab/chain_lab_20261205
docker compose build
bash run_scenario.sh A1 full
bash run_scenario.sh O2 lateral
bash run_scenario.sh O3 tls
```

## Known caveats

1. **CIDDS response gate.** CIDDS NetFlow exports total bytes but not response
   bytes. The CIDDS C2 rows apply `bytes/flow < 200`; the response-byte gate is
   not applied. This is stated in the paper.
2. **C2 evaluation scope.** `round519` streams only C&C source entities for
   evaluation efficiency. Its recall is a C&C-source window recall, not a
   full-population FPR; the benign side is the separate CTU-IDSEVAL denominator.
3. **Shared benign denominators.** IoT-23 36-1, 49-1, and 48-1 have no local
   benign labels; their benign side is the CTU-IDSEVAL 0/4,648 result, not an
   independent FPR.
4. **LLM labels.** Chain-step LLM labels are model-generated silver labels,
   not human ground truth. The validator rejects invented fields and the paper
   reports the LLM-only negative result.
5. **Lab data.** The three-host Docker lab is a controlled testbed, not
   production traffic.
6. **Partial-ID intervals.** The paper reports seven-day cluster bootstrap
   intervals. The earlier entity-window bootstrap intervals are descriptive and
   anti-conservative; they are superseded by `round562`.
7. **Results files.** JSON/Markdown outputs are analysis artifacts, not raw
   observations. LP bounds are worst-case intervals; bootstrap intervals are
   resampling estimates.
8. **Entity-window recall.** `round563` is a retention test, not a ranking
   test: exactly one entity per window had a strictly positive score on the
   four labelled captures, so top-1/top-3/top-5 retain the same candidate.
   IoT-23 33-1 was not scored because its 7.4 GB log is outside the experiment
   budget.
9. **Adapted baselines.** The ABC and PairFlow comparators are bounded
   adaptations, not the authors' released implementations. The published
   PairFlow result uses APT captures and the PairFlow representation, which are
   not available here.
10. **Throughput.** The end-to-end rates are 97k flows/s, 413 windows/s, and
    5,697 entity scores/s; the scoring stage alone is 69k entities/s. The older
    122k/286/6,849 triple used different denominators and tracing-inflated
    scoring, and is superseded.
11. **LP assumptions.** The LP bound is conditional on assumed source TPR/FPR.
    Round 566 sweeps them over 360 points: the UWF scanner lower bound is
    0.041-0.798 and never reaches 0.9; the exfil bound is 0.000-0.024 and
    remains vacuous. The grid spans b2=0.20-0.70, including the lab's 0.60.
    The assumptions are still assumptions, not measured calibration.
12. **CSE-CIC-IDS2018 shift.** Round 567 uses the CNS2022-revised 2018-02-15
    flow table (2.8 GB, IP fields), not the Avalanche CICFlowMeter CSV, which
    lacks IPs. It is a one-role (flooder) test with 17 positive windows. The
    local calibration prefix is 22,777 windows; the held-out benign denominator
    is 160,160. Recall is 0.941 [0.730,0.990] (GoldenEye 7/8, Slowloris 9/9);
    the 2017 threshold alerts 7.07% of 2018 benign windows, and local
    calibration gives 5.16%, near but not at the 5% budget. Scanner/exfil are
    not evaluated.
13. **RITA-style port.** Round 568 ports the public RITA v5
    timestamp/data-size/duration components to the CTU-13 pair set; it is not
    the full ingestion/ClickHouse stack. It reaches AUC 0.564 and 0/16 C&C
    pairs at 0.5-1% FPR; the result is not favorable and is reported as such.
14. **CTU-13 byte columns.** Round 553 originally used row[11] (TotPkts) as
    total bytes. The header puts TotBytes at row[12]. Round 569 corrects the
    audit: rule AUC 0.219 -> 0.385, rule FP at 0.7 124 -> 15; learned AUC
    0.782 -> 0.794, 12/16 -> 13/16, 55,299 -> 51,647 false pairs. The old
    summary is preserved as `results/round553_ctu13_beacon/summary_buggy.json`.
15. **RITA reproduction.** Round 570 executes the official `activecm/rita` v5
    scoring functions via `rita_repro/zz_rita_repro_test.go`; it is a
    scoring-function reproduction, not the full ClickHouse ingestion/UI.
    Config: 0.25/0.25/0.25/0.25, four-timestamp minimum, 24 h histogram.
    Result: 0/8 scoreable CTU-13 positives at 0.5-1% FPR; Base 50 is 2/8 with
    18.4% benign FPR. The old Round 568 RITA-style port is superseded.
16. **Queue precision.** Round 571 ranks evaluation windows by the ECRS role
    score against a local benign reference and measures P@50/100/500. At
    K=100, precision is 1.00/1.00 (UWF scanner/exfil), 0.18 (CICIDS flooder),
    0.05 (CICIDS scanner), and 0.04 (CTU scanner). The queue is enriched but
    sparse roles remain false-candidate heavy; this is a candidate generator,
    not a triage verdict.
