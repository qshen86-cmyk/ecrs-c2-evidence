# Environment-Calibrated Roles and Persistent-Pair C2 Evidence

Code and experiment scripts for the paper:

> *Environment-Calibrated Roles and Persistent-Pair C2 Evidence: A Partial-Identification Study*

The paper studies a **label-free, streaming evidence protocol** for connection
logs. It outputs:

- behavioural role evidence for source entities (scanner, flooder, exfil,
  victim, infected) under per-role benign budgets;
- persistent external-pair C2 candidates with pair-level attribution;
- `identified` / `silver` / `candidate` chain evidence with LP bounds under
  source-error assumptions;
- explicit calibration guards and failure boundaries.

It is **not** a detection-SOTA claim, a universal C2 detector, or a full
attack-chain reconstructor.

## Repository layout

```
annotation/                  analysis, calibration, C2, partial-ID, LLM
lab/chain_lab_20261205/      Docker chain testbed (3 hosts, 7 steps, TLS/lateral)
tests/                       targeted pytest tests
_build_annotation_package.py, _tpt_net_round452.py,
_tpt_net_round485_dual_chain.py
                             internal flow/network helpers imported by the scripts
requirements.txt
DATASETS.md                  dataset links and local paths
PIPELINE.md                  stage-by-stage data/fit/inference/evaluation map
download_public.py           downloader for CIDDS/UGR feature data
```

Raw data is **not** included. See `DATASETS.md`.

## Installation

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

LLM annotation uses the Claude Code CLI:

```bash
claude --model deepseek-flash -p
```

Set a per-call timeout if needed:

```bash
export CLAUDE_TIMEOUT=90
```

No API key or credential is stored in this repository.

## Expected data layout

Scripts resolve data relative to the repository root:

```
data/external_public/<dataset>/
```

The original project used, for example:

```
data/external_public/uwf_zeekdata24_round294/
data/external_public/ctu13_scan_round506/
data/external_public/ctu_idseval6_round73/
data/external_public/iot23_c2_blind_20261204/
data/external_public/ait_nds_6610489/
data/external_public/data4cyber_round307/
data/external_public/iot_sfc_v2_round288/
data/external_public/cidds001_download/
data/external_public/cidds002_download/
data/external_public/CICDDoS2019/
```

Download links and licenses are in `DATASETS.md`.

## End-to-end pipeline

The full stage-by-stage map, including what is fitted/trained, is in
`PIPELINE.md`. Each script exposes `--help`; the commands below are the
intended entry points.

### 1. Download data

```bash
python download_public.py --list
python download_public.py --dataset cidds001,cidds002,ugr_feature --extract
```

Form-gated datasets (UNB CIC, CICAPT, CIC-IDS2017, CIC-DDoS2019) must be
downloaded from the official pages in `DATASETS.md`. Extract archives in place
and keep the directory names shown above; most scripts expect those names.

### 2. Entity windows and features

```bash
python -I annotation/entity_gt_windows.py --help
python -I annotation/ecrs_role_q_sweep.py --help
```

`annotation/entity_gt_windows.py` builds the 5-minute entity-window table
(`entity_gt_windows.csv`) used by role and partial-identification experiments.
`annotation/ecrs_role_q_sweep.py` computes the ECRS role scores.

### 3. Role scoring and attribution

```bash
python -I annotation/local_calibrated_roles.py --help
python -I annotation/scanner_tiebreak.py --help
python -I annotation/round511_role_attribution.py --help
python -I annotation/round512_role_arbitration.py --help
python -I annotation/round513_gate_external.py --help
python -I annotation/round515_role_priority.py --help
```

These produce the role evidence tables, the top-1/gate/score-priority
attribution comparison, and the external gate failure.

### 4. C2 evidence

```bash
python -I annotation/round519_iot23_blind_c2.py 36-1 49-1 33-1 48-1 39-1
python -I annotation/round521_uwf_benign_c2_fpr.py --help
python -I annotation/round522_c2_calibration.py --help
python -I annotation/round507_c2_external.py --help
```

`round519` is the frozen C2 v2 pair scorer and pair-level audit. `round521`
measures the fixed-threshold FPR on UWF benign weeks. `round522` performs
local conformal calibration.

### 5. Calibration, drift, and warmup guard

```bash
python -I annotation/online_calibration_uwf.py --help
python -I annotation/round535_reset_harness.py --factor 1.5
python -I annotation/round539_conformal_aci.py --output results/round539_conformal_aci/summary.json
```

`calibration_policy.py` and `warmup_admissibility.py` implement the causal
median anchor and the admissibility guard.

### 6. Partial identification

```bash
python -I annotation/round540_partial_id.py
python -I annotation/round541_partial_id_uwf.py
python -I annotation/round547_partial_id_bootstrap.py --boot 200
```

`round540` builds the lab LP bounds; `round541` applies them to UWF;
`round547` adds bootstrap intervals. The formal definition and proposition are
in the paper's Section 3.4.

### 7. Container chain lab

See `lab/chain_lab_20261205/README.md`.

```bash
cd lab/chain_lab_20261205
docker compose build
bash run_scenario.sh A1 full
bash run_scenario.sh B1 heldout
bash run_scenario.sh O2 lateral
bash run_scenario.sh O3 tls
```

The lab uses `strace -yy` on both sides and `tcpdump` on the victim. The
truth builder is `annotation/round526_chain_truth_builder.py`; the
anchor-first annotator is `annotation/round527_llm_step_annotator.py`.
Metrics are in `annotation/round530_lab_chain_metrics.py`.

### 8. LLM annotation (no human review)

```bash
python -I annotation/round527_llm_step_annotator.py \
  --samples lab/chain_lab_20261205/out/runs/O1/samples.jsonl \
  --output lab/chain_lab_20261205/out/runs/O1/labels_llm.jsonl \
  --model deepseek-flash
```

Protocol:

1. deterministic anchor first: PID + auditd socket + Zeek 5-tuple within ±1 s;
2. otherwise three roles (`auditor`, `skeptic`, `timeline`) vote on a JSON
   candidate;
3. validator rejects invented `flow_id`, invented evidence fields, invalid
   decisions, and out-of-range confidence;
4. 2/3 consensus -> `supports_step`/`not_support`; disagreement -> judge;
5. labels are a **silver standard**, not independent ground truth.

`round531` is the network-only candidate generator and `round532` is the
rule-prefilter + LLM tie-breaker. The paper reports the LLM-only negative
result: rule F1 0.973 vs LLM 0.865 on the network-only task.

### 9. Tests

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

## Key results and boundaries

- Scanner evidence transfers across seven environments; flooder across four;
  exfil across two.
- Score-priority attribution transfers at a 6.6–7.4% benign false-role cost.
- C2: 0.953/0.955/0.865/0.711 on four IoT-23 captures; 33-1 is a threshold
  boundary; IRCBot 39-1 is 0/63; TON-IoT is below the cadence floor and is
  not counted as benign evidence.
- The rule requires 84 flows/h at 0.7. On CTU-13 scenario 1 a learned
  beaconing model reaches AUC 0.782 but 0/16 C&C pairs at a usable precision;
  the rule is 0/16 at 0.7. The cadence ceiling is a design limit.
- TQH-C2 all four profiles (30/300/1800/3600 s) is 0/935 C&C pairs:
  the HTTP payloads exceed the 200/100 byte gates and the slow cells fall
  below the cadence floor.
- Bot-IoT 5% is audited but not used: 477 Normal flows in 25 windows and no
  C2/backdoor class, too sparse for a 5% benign budget.
- A label-free k-NN conformal baseline is competitive: marginal 4.61% FPR and
  1.000/1.000 recall, Mondrian 4.89%/4.92% per-role FPR and 0.999/0.946
  recall, ECRS 3.97%/5.24% and 0.999/0.928. ECRS is not SOTA.
- On 71,845 benign CIDDS entity windows, the fixed 0.7 score alerts 30.7%
  (95% CI 30.4–31.0); pair-level FPR is 0.2–0.5%.
- Partial identification: lab agreement-identified 1.000, UWF scanner 0.685
  [0.674, 0.697] with LP lower bound 0.574, UWF exfil 0.084 [0.068, 0.100]
  with LP bound [0,1]. At ε=0.1 only the lab cell is certified.
- The container lab is a controlled testbed, not a production network.

## Citation

Paper and author information are placeholders until the manuscript is
finalized. If you use the code, cite the paper and the datasets listed in
`DATASETS.md`.

## License

No repository-level license is declared. The datasets retain their original
licenses; see `DATASETS.md`. Do not redistribute dataset copies without
checking their terms.
