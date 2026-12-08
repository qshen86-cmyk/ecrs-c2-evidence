# Containerized chain lab (software-only testbed)

Date: 2026-12-05  
Purpose: generate real step-level network truth without physical hardware.

## Topology

```
attacker (10.77.250.20) --- docker bridge --- victim (10.77.250.10)
        |                                          |
   strace -f -yy                            tcpdump eth0 -> lab.pcap
   connect/getsockname/write/close/sendto   sshd, HTTP 8080, nc 4444
                                                   |
                                          victim2 (10.77.250.30)
                                          sshd, HTTP 8080
```

- `victim`: sshd, Python HTTP 8080, `nc -l 4444`, `tcpdump -w /out/lab.pcap`;
- steps run inside the container that owns them, under
  `strace -ttt -f -yy -e trace=connect,getsockname,write,close,sendto`;
- `-yy` annotates every fd with protocol and, once connected, the full
  5-tuple: `write(1<TCP:[10.77.250.20:40072->10.77.250.10:22]>, ...)`.
  This recovers the ephemeral port even for tools that never call
  `getsockname` (bash `/dev/tcp`, `nc -z`, hydra children).

## Scenarios

| id | order | side |
|---|---|---|
| `full` | recon -> ssh_brute -> c2_connect -> exfil_post -> reverse_shell -> dns_exfil | attacker then victim |
| `heldout` | dns_exfil -> recon -> reverse_shell -> c2_connect | victim-first, no brute/POST |
| `overlap` | recon **parallel** ssh_brute -> c2_connect -> exfil_post -> reverse_shell -> dns_exfil | both target port 22; windows overlap |
| `lateral` | recon -> ssh_brute -> c2_connect -> exfil_post -> **lateral_ssh** -> reverse_shell -> dns_exfil | victim1 SSH to victim2 10.77.250.30 |
| `tls` | recon -> ssh_brute -> **tls_c2** -> exfil_post -> reverse_shell -> dns_exfil | three TLS beacons to attacker:443 |

`full` is repeated 3 times (`A1`-`A3`); `heldout` 3 times (`B1`-`B3`).
`A0_degraded` is the earlier run with basic strace (no fd 5-tuple
annotation), kept as the LLM-fallback condition.

Techniques:
- `recon`: `nmap -sT -p 22,8080`;
- `ssh_brute`: `hydra` with `wrongpass,labpass`;
- `c2_connect`: `nc -zv victim 4444`;
- `exfil_post`: `curl -X POST` to HTTP 8080;
- `reverse_shell`: victim `bash` `/dev/tcp/attacker:5555`, sends marker;
- `dns_exfil`: victim sends 4 UDP/53 labels with hex-encoded secret chunks
  to a sinkhole on the attacker.

## Run

```bash
cd lab/chain_lab_20261205
bash run_scenario.sh A1 full
bash run_scenario.sh B1 heldout
python -I ../../annotation/round530_lab_chain_metrics.py \
  --runs out/runs \
  --exclude A0_degraded,A4_blind_sport,A5_blind_sport \
  --output out/runs/metrics_main.json \
  --markdown ../../docs/ROUND530_LAB_CHAIN_METRICS.md
python -I ../../annotation/round530_lab_chain_metrics.py \
  --runs out/runs --exclude A1,A2,A3,B1,B2,B3 \
  --output out/runs/metrics_ablations.json \
  --markdown ../../docs/ROUND530_LAB_CHAIN_ABLATIONS.md
python -I ../../annotation/round530_lab_chain_metrics.py \
  --runs out/runs --output out/runs/metrics_all.json \
  --dataset out/runs/lab_chain_dataset.jsonl
```

Per run `run_scenario.sh`:

1. recreates both containers and waits for tcpdump/sshd/HTTP;
2. executes the ordered steps under strace;
3. starts the reverse-shell listener and the UDP/53 sink on the attacker;
4. stops the victim (flushes pcap), then the attacker;
5. moves pcap/strace/payload logs into `out/runs/<run_id>/`;
6. runs `parse_lab.py`, Round526 truth builder, Round527 anchor labels.

## Result

### Main runs (6 runs, 2026-12-05)

| run | scenario | steps | identified | silver | candidate | unident. | anchor cov. | order | direction |
|---|---|---:|---:|---:|---:|---:|---:|---|---|
| A1 | full | 6 | 6 | 0 | 0 | 0 | 100% | ok | 10/10 |
| A2 | full | 6 | 6 | 0 | 0 | 0 | 100% | ok | 10/10 |
| A3 | full | 6 | 6 | 0 | 0 | 0 | 100% | ok | 10/10 |
| B1 | heldout | 4 | 4 | 0 | 0 | 0 | 100% | ok | 8/8 |
| B2 | heldout | 4 | 4 | 0 | 0 | 0 | 100% | ok | 8/8 |
| B3 | heldout | 4 | 4 | 0 | 0 | 0 | 100% | ok | 8/8 |

- **30/30 steps identified, 54/54 edges identified**;
- chain order 6/6, flow direction 54/54;
- 24 DNS chunks and 6 reverse-shell markers recovered;
- no LLM call needed: every step had a deterministic anchor;
- no human review at any point.

### Blind ablations (missing local port)

| run | blinded steps | steps | identified | silver | candidate | anchor cov. | order | direction |
|---|---|---:|---:|---:|---:|---:|---|---|
| A0_degraded | 2 of 4 (old protocol) | 4 | 2 | 2 | 0 | 50% | ok | 5/5 |
| A5_blind_sport | 3 of 6 | 6 | 3 | 2 | 1 | 50% | ok | 10/10 |
| A4_blind_sport | 5 of 6 | 6 | 1 | 2 | 3 | 17% | ok | 10/10 |

Ablation totals: 16 steps / 25 edges, 6 identified + 6 silver + 4
candidate at step level, order 3/3, direction 25/25.  The 3-role LLM
annotated 11 samples: 8 consensus, 3 abstentions, 1 invalid vote
rejected (consensus rate 72.7%).  `c2_connect` and `reverse_shell` are
recovered as silver; `ssh_brute` stays candidate because the step PID
covers one of three hydra attempts and the port-blinded candidate
matches four Zeek flows.

Combined (9 runs): 46 steps / 79 edges, 36 identified + 6 silver + 4
candidate; order 9/9, direction 79/79; 32 DNS chunks, 8 reverse-shell
markers.  Full details: `../../docs/ROUND530_LAB_CHAIN_RESULTS.md`.

### Network-only annotation (Round531, negative)

Without auditd/PID, the candidate pool is every flow in `+/-0.5 s` of the
step.  On A1 + B1-B3 (50 candidates, 36 true flows):

| method | precision | recall | F1 |
|---|---:|---:|---:|
| port + direction rule | **0.947** | **1.000** | **0.973** |
| 3-role LLM | 0.842 | 0.889 | 0.865 |

The LLM helps only in the A1 same-port recon/ssh ambiguity and recovers
two hydra flows the single-PID anchor misses; elsewhere it marks
adjacent-step opposite-direction flows as supports and misses one true
exfil flow.  Schema validation does not prevent semantic misbinding.
Details: `../../docs/ROUND531_NETWORK_ONLY.md`.

### Hybrid protocol (Round532)

Rule first, LLM only for genuine ambiguity:

1. direction/port mismatch -> `not_support`, no LLM;
2. same-port group entirely inside the step window -> `support`, no LLM;
3. only a same-direction/same-port group mixing in-window and
   out-of-window flows -> 3-role LLM.

| setting | truth | TP/FP/FN | F1 | LLM flows |
|---|---:|---|---:|---:|
| replay A1+B1-B3 | 36 | 36/0/0 | 1.000 | 6/50 |
| A2, window 0.5 | 12 | 12/0/0 | 1.000 | 0/14 |
| A2, window 0.8 | 12 | 12/0/0 | 1.000 | 6/20 |
| A3, window 0.8 | 12 | 12/0/0 | 1.000 | 6/21 |

Details: `../../docs/ROUND532_HYBRID.md`.

### Clock-skew robustness (Round533)

A `+0.3 s` common offset plus `+/-0.1 s` per-step jitter breaks an absolute
window tolerance: tolerance 0 sends every rule-positive flow to the LLM,
while tolerance 0.5 auto-accepts the adjacent same-port flow.  A
clock-skew-invariant span rule (same-port group first-packet span
`<= 0.25 s` -> accept; wider -> LLM) keeps precision:

| setting | truth | TP/FP/FN | precision | recall | F1 | LLM flows |
|---|---:|---|---:|---:|---:|---:|
| clean replay | 36 | 36/0/0 | 1.000 | 1.000 | 1.000 | 6 |
| A2 + skew | 12 | 10/0/2 | 1.000 | 0.833 | 0.909 | 7 |
| A3 + skew | 12 | 11/0/1 | 1.000 | 0.917 | 0.957 | 7 |

All misses are abstentions on true flows with negative relative time;
there are no false bindings.  Details: `../../docs/ROUND533_JITTER.md`.

### One-sided syscall (Round534)

Simulated by removing anchor availability on one side while keeping the
network-only hybrid labels:

| condition | identified | silver | resolved |
|---|---:|---:|---:|
| both | 6/6 | 0 | 1.00 |
| attacker_only (victim auditd dropped) | 4/6 | 2/6 | 1.00 |
| victim_only (attacker auditd dropped) | 2/6 | 4/6 | 1.00 |

No step becomes candidate or unidentifiable.  Under clock skew, 1--2 of
6 steps are partial (some true flows abstain), but resolved coverage stays
1.00.  Details: `../../docs/ROUND534_ONE_SIDED_CLEAN.md` and
`../../docs/ROUND534_ONE_SIDED_JITTER.md`.

### Overlapping steps (Round536)

`overlap` runs recon and SSH brute concurrently on port 22.  Ground truth
is the 10 chain-identified flows:

| policy | correct | missed | cross | ambiguous | resolved steps |
|---|---:|---:|---:|---:|---:|
| rule + span | 8 | 2 | 2 | 0 | 5/6 |
| + focused LLM | **10** | **0** | 2 | 0 | 6/6 |
| + anchor arbitration | **10** | **0** | **0** | 2 | 6/6 |

The rule misses the two overlapping 22-port flows and cross-assigns the
two 8080 flows (0.022 s apart).  The LLM recovers the 22-port pair; the
anchor marks the 8080 cross-side `ambiguous`.  Because `s01` overlaps
both `s02` and `s04`, a total step order is not identifiable.  Details:
`../../docs/ROUND536_OVERLAP.md`.

### Lateral movement (Round537)

`lateral` adds victim2 `10.77.250.30`; victim1 moves laterally over SSH
after the initial stage.

| metric | value |
|---|---:|
| steps | 7 |
| Zeek flows / auditd events | 13 / 13 |
| chain edges identified | **11/11** |
| steps resolved | **7/7** |
| network-only rule correct | 10/11 (miss: ssh 22 overlap) |
| lateral flow | `10.77.250.10:42384 -> 10.77.250.30:22` |

The lateral flow is recovered by the deterministic rule without an LLM.
Reverse shell and lateral are 0.43 s apart, so their relative order is not
identifiable; attribution is correct.  Details:
`../../docs/ROUND537_LATERAL.md`.

### Encrypted TLS C2 (Round538)

`tls` replaces the plaintext `nc` C2 with three TLS beacons to
attacker:443.

| metric | value |
|---|---:|
| steps | 6 |
| Zeek flows / auditd | 14 / 14 |
| chain edges identified | **12/12** |
| steps resolved | **6/6** |
| network-only rule | 8/12 (ssh and TLS spans exceed 0.25 s) |
| + focused LLM | 10/12, 6/6 resolved, 2 extra hydra attempts |
| TLS edges | 3, all identified by auditd + Zeek |

Encryption does not affect the two-source anchor; the network-only path
supports only 1/3 TLS beacons because the span rule is calibrated for
tight DNS-like clusters.  Details: `../../docs/ROUND538_TLS.md`.

## Files

| file | role |
|---|---|
| `Dockerfile` | Ubuntu 22.04 + nmap/hydra/nc/curl/tcpdump/strace/sshd |
| `docker-compose.yml` | attacker/victim on 10.77.250.0/24 |
| `attacker_steps.sh` | attacker-side step executor (step id, technique) |
| `victim_steps.sh` | victim-side reverse shell / DNS exfil |
| `dns_sink.py` | UDP/53 sinkhole that records exfil labels |
| `run_scenario.sh` | orchestration + parse + truth build |
| `parse_lab.py` | pcap -> Zeek TSV; strace -> steps/auditd CSV |
| `../../annotation/round526_chain_truth_builder.py` | step -> auditd -> Zeek join |
| `../../annotation/round527_llm_step_annotator.py` | anchor-first, 3-role LLM fallback |
| `../../annotation/round530_lab_chain_metrics.py` | partial-identification metrics + dataset |
| `../../annotation/round531_network_only_annotation.py` | no-PID network-only candidates + LLM |
| `../../annotation/round531_eval.py` | LLM vs port+direction rule |
| `../../annotation/round532_hybrid_annotation.py` | rule prefilter + LLM tie-breaker |
| `../../annotation/round532_hybrid_replay.py` | hybrid replay on existing records |
| `out/runs/<id>/` | pcap, conn.tsv, steps.csv, auditd.csv, chain.json, labels |
| `out/runs/lab_chain_dataset.jsonl` | step-level dataset (46 rows) with flows and status |
| `../../docs/ROUND530_LAB_CHAIN_RESULTS.md` | main + ablation narrative |
| `../../docs/ROUND530_LAB_CHAIN_METRICS.md` | generated main metrics table |
| `../../docs/ROUND530_LAB_CHAIN_ABLATIONS.md` | generated ablation metrics table |
| `../../docs/ROUND531_NETWORK_ONLY.md` | network-only LLM negative result |
| `../../docs/ROUND532_HYBRID.md` | hybrid protocol + unseen-run results |
| `../../docs/ROUND533_JITTER.md` | clock-skew robustness |
| `../../annotation/make_jitter_steps.py` | clock-skewed step view |
| `../../tests/test_round531_network_only.py` | 4 unit tests |
| `../../tests/test_round532_hybrid.py` | 4 unit tests |

## Limitations

- Container lab, not a production network; external validity limited.
- Only two hosts and six techniques; no lateral movement, no encrypted C2,
  no DNS response path (sinkhole records queries only).
- Deterministic anchors are strong because strace is available on both
  endpoints; a production deployment would not have endpoint syscalls.
  The LLM fallback exists for that case; under port blinding it recovers
  C2 and reverse-shell steps but not the multi-attempt SSH brute step.
- LLM votes are unstable across repeated calls on identical JSON; the
  3-role majority and validator make it conservative, not reliable.
- `A4_blind_sport` is harsher than intended: the +/-1 s window overlap
  removed the port from 5/6 steps, so it is reported as a stress test,
  not as the primary blind condition.
- `heldout` is held out from prompt/rule tuning, not from the scenario
  design; it is a different order and subset, not an unseen technique.

## Extend

Add lateral movement (victim -> second victim), TLS/DoH C2, and a
production-like condition where syscall truth is available for only one
side (the other side must be LLM-annotated). Round526/527 need no changes.
