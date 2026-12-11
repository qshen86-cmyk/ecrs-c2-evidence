# End-to-end pipeline

This document maps the paper's data processing, fitting, inference, and
evaluation stages to the code in this repository.  The scripts expect the
dataset layout described in `DATASETS.md`.

## What is actually "trained"?

| Component | Fit/training | Where |
|---|---|---|
| ECRS role scores | No gradient training. Fit = sort benign reference values and take per-role quantiles. | `annotation/ecrs_role_q_sweep.py`, `annotation/local_calibrated_roles.py` |
| Role attribution | No training. Fixed priority rule over calibrated scores. | `annotation/round511_role_attribution.py` … `round515_role_priority.py` |
| Isolation Forest / OCSVM / LOF baselines | Fitted on benign entity windows, same 12 features, same benign budget. | `annotation/round510_baselines.py` |
| C2 pair score | No training. Cross-window pair memory + payload/response gates; local conformal threshold. | `annotation/c2_persistence_rule.py`, `annotation/round519_iot23_blind_c2.py`, `annotation/round522_c2_calibration.py` |
| Warmup guard / median anchor | No gradient training. Empirical median and admissibility test. | `annotation/calibration_policy.py`, `annotation/warmup_admissibility.py` |
| Partial identification | No training. Linear program over the observed source table. | `annotation/round540_partial_id.py`, `annotation/round541_partial_id_uwf.py` |
| LLM annotator | No training. Prompted inference; anchor-first, 3-role vote, validator. | `annotation/round527_llm_step_annotator.py` |
| Chain anchors | No training. Deterministic PID + auditd + Zeek join. | `annotation/round526_chain_truth_builder.py` |

So "training" in this paper means **fitting a local benign reference and
quantiles**, plus fitting the generic baselines for comparison.  There is no
neural model to train for the reported ECRS/C2/chain results.

## Stage 0 — install and download

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

python download_public.py --list
python download_public.py --dataset cidds001,cidds002,ugr_feature --extract
```

Form-gated datasets (UNB CIC, CICAPT, CIC-IDS2017, CIC-DDoS2019) must be
downloaded from the official pages in `DATASETS.md`; `download_public.py`
prints the links but does not bypass the forms.

Expected layout:

```
data/external_public/
├── uwf_zeekdata24_round294/
├── uwf_zeekdatasum25_2_round294/
├── ctu13_scan_round506/
├── ctu_idseval6_round73/
├── iot23_c2_blind_20261204/
├── iot_sfc_v2_round288/
├── ait_nds_6610489/
├── data4cyber_round307/
├── cidds001_download/
├── cidds002_download/
├── CICDDoS2019/
└── ...
```

## Stage 1 — entity windows and features

```bash
python -I annotation/entity_gt_windows.py
```

This reads the CTU/CICIDS/UWF inputs and writes
`annotation/entity_gt_windows.csv` (5-minute entity windows with the 12 ECRS
features and labels).  The script contains dataset-specific loaders; adjust
the paths at the top if your local layout differs.

Related feature-building helpers:

- `annotation/_build_annotation_package.py` — flow aggregation (`add_flow`,
  `new_stats`);
- `annotation/build_pct_inputs.py` — percentile inputs;
- `annotation/ecrs_role_q_sweep.py` — ECRS score computation.

## Stage 2 — fit the benign reference and score roles

```bash
python -I annotation/ecrs_role_q_sweep.py
python -I annotation/local_calibrated_roles.py
```

`ecrs_role_q_sweep.py` sorts the benign feature values, computes role
percentiles, and reports recall/benign-alert at multiple quantiles.
`local_calibrated_roles.py` applies the local calibration policy.

## Stage 3 — fit the generic baselines

```bash
python -I annotation/round510_baselines.py
```

Fits Isolation Forest (100 trees), One-Class SVM (RBF, 500 benign rows), and
LOF (20 neighbours, 1,000 benign rows) on the same 12 features and writes the
same-protocol comparison.  This is the only conventional model fitting in
the main paper.

## Stage 4 — role attribution

```bash
python -I annotation/round511_role_attribution.py
python -I annotation/round512_role_arbitration.py
python -I annotation/round513_gate_external.py
python -I annotation/round514_role_onesclass.py
python -I annotation/round515_role_priority.py
```

These produce the top-1, fixed-gate, and score-priority attribution tables
and the external gate failure.

## Stage 5 — C2 evidence

```bash
python -I annotation/round519_iot23_blind_c2.py 36-1 49-1 33-1 48-1 39-1
python -I annotation/round521_uwf_benign_c2_fpr.py
python -I annotation/round522_c2_calibration.py
```

The C2 scorer reads `conn.log.labeled`, keeps cross-window pair memory, and
reports window recall, pair recall, and pair attribution.  `round521` measures
the fixed-threshold FPR on UWF benign weeks; `round522` performs local
conformal calibration.

## Stage 6 — calibration, drift, warmup guard

```bash
python -I annotation/online_calibration_uwf.py
python -I annotation/round535_reset_harness.py --factor 1.5
python -I annotation/round539_conformal_aci.py --output results/round539_conformal_aci/summary.json
```

`online_calibration_uwf.py` streams weekly captures with a causal median
anchor; `round535` resets the reference at capture boundaries; `round539`
implements split conformal and ACI.

## Stage 7 — partial identification

```bash
python -I annotation/round540_partial_id.py
python -I annotation/round541_partial_id_uwf.py
python -I annotation/round547_partial_id_bootstrap.py --boot 200
```

`round540` builds the LP bounds for the lab's anchor/LLM table; `round541`
applies them to UWF; `round547` adds bootstrap intervals.  The formal
definition and proposition are in the paper's Section 3.4.

## Stage 7b — review experiments (cluster intervals, learned beaconing)

```bash
python -I annotation/round551_cluster_intervals.py \
  --boot 10000 --seed 551 \
  --output results/round551_cluster_intervals/summary.json
python -I annotation/round552_learned_beacon.py cache 49-1 36-1 33-1
python -I annotation/round553_ctu13_beacon.py
```

`round551` recomputes the UWF role intervals with capture days as clusters
(B=10,000, seed 551) and prints the descriptive Wilson interval beside them.
`round552` builds pair-level features from IoT-23 conn.log.labeled; add any
capture id to the `cache` command (48-1, 49-1, 36-1, 33-1 were used).
`round553` evaluates the learned beaconing
baseline on CTU-13 scenario 1 (16 C\&C pairs, 293,156 negatives) and applies
the CTU-13 model to the IoT-23 pair caches. The local scikit-learn build is
not required: the classifier is a NumPy/SciPy logistic regression.

Round 554--556 close the remaining review requests:

```bash
python -I annotation/round554_mondrian_conformal.py
python -I annotation/round555_sensitivity.py
python -I annotation/round556_tqh_c2.py
python -I annotation/round557_botiot_audit.py
python -I annotation/round558_tqh_all_profiles.py
python -I annotation/round559_tiebreak_disjoint.py
python -I annotation/round560_entity_window_calibration.py
python -I annotation/round561_entity_budget_policy.py
python -I annotation/round562_partial_id_cluster.py
python -I annotation/round563_entity_window_recall.py --captures 34-1 36-1 48-1 49-1
python -I annotation/round564_abc_budget.py
python -I annotation/round565_pairflow_adapted.py
python -I annotation/round566_lp_sensitivity.py
python -I annotation/round567_cse2018_natural_shift.py
python -I annotation/round568_rita_style_ctu13.py
python -I annotation/round569_ctu13_column_audit.py
python -I annotation/round570_build_rita_input.py
python -I annotation/round570_build_rita_iot23.py --captures 36-1 49-1 48-1
# copy rita_repro/zz_rita_repro_test.go into rita/analysis and run go test
python -I annotation/round570_rita_compare.py
python -I annotation/round570_rita_iot23_eval.py
python -I annotation/streaming_benchmark.py --runs 5
```

`round554` compares a label-free k-NN score under one marginal and two
per-role (Mondrian) conformal thresholds. `round555` sweeps q, margin, priority
order, and weight variants on UWF/CICIDS/CTU. `round556` reads the TQH-C2
profile C feature Parquet files (Zenodo 10.5281/zenodo.23905375) and reports
pair-level cadence results at 30/300/1800/3600 s. `round557` audits the Bot-IoT 5% sample and reports why it is not used for role or C2 claims (477 Normal flows in 25 windows, no C2 class). `round558` extends the TQH-C2 audit to all four encryption profiles (935 evaluable C&C pairs, 0/935). `round559` checks the scanner tie-break on disjoint attack weeks. `round560` calibrates the CIDDS entity-window C2 alarm policy (saturation and top-k capping). `round561` adds a causal cumulative rank budget that reaches a 5% FPR on held-out CIDDS weeks. `round562` replaces the window bootstrap for the partial-identification table with a seven-day cluster bootstrap. `round563` scores all entities on labelled C2 captures and reports top-k entity-window retention. `round564` runs an adapted ABC-style supervised comparator (in-dataset 5-fold and leave-one-dataset-out). `round565` runs an adapted PairFlow-style pair-window classifier at 0.74% FPR. `round566` sweeps the LP source-error assumptions and reports the agreement-cell bounds. `round567` runs the CIC-IDS2017 -> CSE-CIC-IDS2018 flooder natural-shift test on the CNS2022-revised 2018-02-15 flow table. `round568` ports the public RITA v5 beacon-scoring components to the CTU-13 pair set. `round569` audits the CTU-13 byte-column indexing and reports corrected rule/learned metrics. `round570` builds host-pair inputs and compares the official RITA v5 scoring functions; the Go harness is in `rita_repro/`. `streaming_benchmark` reports one end-to-end throughput per unit plus a stage breakdown and latency percentiles.

## Stage 8 — container chain lab

```bash
cd lab/chain_lab_20261205
docker compose build
bash run_scenario.sh A1 full
bash run_scenario.sh B1 heldout
bash run_scenario.sh O2 lateral
bash run_scenario.sh O3 tls
```

The lab requires Docker.  It generates `lab.pcap`, `conn.tsv`, `steps.csv`,
`auditd.csv`, `chain.json`, `samples.jsonl`, and label files under
`out/runs/<run_id>/`.  Then:

```bash
python -I annotation/round526_chain_truth_builder.py --steps ... --auditd ... --zeek ... --output chain.json --samples samples.jsonl
python -I annotation/round527_llm_step_annotator.py --samples samples.jsonl --output labels_llm.jsonl --model deepseek-flash
python -I annotation/round530_lab_chain_metrics.py --runs out/runs --output metrics.json
```

## Stage 9 — LLM annotation (no human review)

The LLM sees only a structured JSON candidate, never raw PCAP.  The annotator:

1. returns an anchor label when PID + auditd socket + Zeek 5-tuple agree
   within ±1 s;
2. otherwise asks three roles (`auditor`, `skeptic`, `timeline`);
3. validates the JSON: existing `flow_id`, existing evidence fields, valid
   decision, confidence in [0,1];
4. requires 2/3 consensus; on disagreement asks a judge;
5. abstains (`unknown`) instead of forcing a label.

```bash
python -I annotation/round527_llm_step_annotator.py \
  --samples lab/chain_lab_20261205/out/runs/O1/samples.jsonl \
  --output lab/chain_lab_20261205/out/runs/O1/labels_llm.jsonl \
  --model deepseek-flash
```

`round531` generates network-only candidates; `round532` applies the
rule-prefilter + LLM tie-breaker.  The paper reports the LLM-only negative
result: rule F1 0.973 vs LLM 0.865 on the network-only task.

## Stage 10 — tests

```bash
pytest -q tests/test_round526_chain_truth.py \
         tests/test_round527_llm_step_annotator.py \
         tests/test_round530_lab_parse.py \
         tests/test_round531_network_only.py \
         tests/test_round532_hybrid.py \
         tests/test_round533_jitter.py \
         tests/test_round534_one_sided.py \
         tests/test_round536_arbitrate.py \
         tests/test_round540_partial_id.py
```

## Minimum complete run

If you only want to reproduce the paper's core claims:

1. build `entity_gt_windows.csv` (Stage 1);
2. run `ecrs_role_q_sweep.py` and `round515_role_priority.py` (Stages 2/4);
3. run `round519` on IoT-23 and `round521` on UWF benign (Stage 5);
4. run `round535` and `round539` (Stage 6);
5. run `round540/541/547` (Stage 7);
6. run the container lab (Stage 8) and `round530` (metrics).

The generic baselines (Stage 3) are needed for the "not SOTA" comparison.
AIT-NDS, Data4Cyber, IoT-SFC and TON-IoT are needed for the full external
matrix but not for the minimum reproducibility check.
