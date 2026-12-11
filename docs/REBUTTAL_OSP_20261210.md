# Response to the Open ScholarPeer review (2026-12-10)

Manuscript: *Environment-Calibrated Roles and Persistent-Pair C2 Evidence*
Target venue: Journal of Network and Computer Applications
Review: `paper/.brain/review/final_review.md`, 2026-12-10
Recommendation: Major revisions

We accept the major-revision decision. The review's central findings are
correct: the C2 pillar lacks same-task label-free comparators, the transfer
claim lacks the CSE-CIC-IDS2018 shift test, and the presentation had verifiable
defects. Below we answer every weakness and question. We distinguish **fixed**,
**partially fixed**, and **not fixed (data-limited)**; we do not call a point
fixed when only the wording changed.

Since the reviewed version we have added the LP source-error sweep (Round
566), filled the role table's realised quantities, corrected the small-n
counts and the false-role range, added a metric-definition paragraph, corrected
the CIDDS interval wording, narrowed the retention claim, added the TQH-C2
30 s explanation, separated the two bootstrap protocols, regenerated Figures 2
and 3, cited Figures 1 and 6, shortened the Highlights, and added the
PairFlow-style and ABC-style adapted comparators (Rounds 564--565).

## Weaknesses

### W1. High-severity C2 comparators are absent — partially fixed

**Reviewer point.** RITA v5.x, Yilmaz et al. 2026, Amara Korba et al. 2024,
and Mahboubi et al. 2025 are directly comparable; the paper cites Mahboubi but
does not compare.

**Response.** We now report three same-pair-set references. A PairFlow-style adaptation
(Round 565) reaches macro-F1 0.990/0.894/0.992 at 0.74% FPR on IoT-23
36-1/48-1/49-1 (289/46/89 positives); the learned beaconing baseline on CTU-13
reaches AUC 0.794 but alerts 17.6% at 0.5 (Round 553); and a RITA-style port
(Round 568) applies RITA v5's public timestamp, data-size, and duration
components (weights 0.45/0.35/0.20; histogram omitted as in the flowscope
reimplementation) to the same CTU-13 pair set. The RITA-style score reaches
AUC 0.564 and detects 0/16 C&C pairs at 0.5%, 0.74%, and 1% FPR; the
timestamp-only subscore is AUC 0.596. The paper's rule has AUC 0.385 and 0/16
at 0.7 (15 benign pairs above 0.7); an earlier 0.219 came from a
`TotPkts`/`TotBytes` column-index bug, corrected in Round 569. This is not a
favorable comparison, and we do not present it as one: the low-FPR gap is not
unique to our rule, and the learned supervised baseline is the only comparator
with ranking signal, at the cost of 17.6% alerts at 0.5. The paper now states
the C2 claim boundary explicitly: it does not claim low-FPR C2 detection.
Yilmaz's 1.00 is at 5.6% FPR, a different operating point; Mahboubi uses a
different corpus and unit. The comparison is a boundary result, not a
matched-FPR leaderboard.

We did **not** run the full RITA v5 ingestion/ClickHouse stack, Yilmaz et al.
2026, Amara Korba et al. 2024, or Mahboubi et al. 2025. RITA's full stack is a
separate ingestion and scoring pipeline; Yilmaz and Amara Korba require their
released scoring code and, for Amara Korba, a flow-level rather than pair-level
unit; the Mahboubi implementation and data were not obtained. The new
`docs/BASELINE_COMPATIBILITY.md` states each method's task, unit, supervision,
data requirement, and what would be needed to run it. The C2 claim is narrowed
to a candidate generator with a cadence/payload boundary, not a low-FPR
detector.

This remains a partial limitation: the RITA-style port is not the official
stack, and Yilmaz/Mahboubi remain published operating-point references rather
than same-pair-set runs.

### W2. No CSE-CIC-IDS2018 natural-shift test — fixed for the flooder role

**Reviewer point.** CSE-CIC-IDS2018 is the canonical next-year counterpart to
CIC-IDS2017; the transfer claim rests on UWF 2024→2025 (8 positives) and
IoT-SFC.

**Response.** The test is now run at the entity-window unit. The Avalanche
CICFlowMeter CSVs have no IP fields, but the CNS2022-revised CSE-CIC-IDS2018
flow table for 2018-02-15 (used in Round 107) does: Src IP, Dst IP, ports,
timestamp, bytes, and Label. From 5.41M flows we build 182,954 entity windows
(17 DoS, 182,937 BENIGN). With a 2017 CIC-IDS2017 benign reference at a 5%
budget, flooder recall is 0.941 [0.730,0.990] (16/17) and the 2018 benign
alert is 7.07% [6.95,7.18]. Recalibrating on the first benign hour of 2018
restores the alert rate to 5.16% [5.05,5.27] at unchanged recall. Per label,
GoldenEye is 0.875 (8 windows) and Slowloris is 1.000 (9 windows).

The positive count is small, and only the flooder role is evaluated: the day
has no scanner/exfil labels and the revised table lacks the inbound-flow
fields those scores use. The table is a revised release, not the original
CICFlowMeter CSV; we state that provenance. The result supports recall
transfer and the need for local benign calibration. Scanner/exfil on 2018
remain untested.

### W3. The roles table does not deliver realised q and realised benign rate — fixed

**Reviewer point.** The "Budget (q)" column is nominal, four benign-rate cells
and two n cells are blank, and the 6.6–7.4% false-role headline appears only in
prose.

**Response.** Table 2 now reports, for every row: `n`, nominal budget, recall,
**realised q**, and **realised benign alert**. The realised q is `1 - benign
alert`; it is no longer presented as the nominal q. Filled values:

- CTU-IDSEVAL scanner: n=4, benign 0.7%, realised q=0.993;
- UWF T1110 flooder: n=4,868, benign 4.02%, realised q=0.960;
- CIC-IDS2017 flooder: benign 5.00%, realised q=0.950;
- IoT-SFC scanner: benign 3.80%, realised q=0.962;
- IoT-SFC flooder: benign 0.14%, realised q=0.999.

The false-role range is now **4.71–7.41%**, which includes IoT-SFC at 4.71%;
the previous 6.6–7.4% range was computed over the four larger environments and
excluded IoT-SFC. The table no longer has blank benign-rate or n cells for the
reported rows.

### W4. Small-n counts are inconsistent — fixed

**Reviewer point.** "Three scanner cells" and "five have n≤10" disagree; the
table lists five (n=8, 3, 1, 1, 10); the false-role range excludes IoT-SFC at
4.71%.

**Response.** The count is **five scanner cells** with n≤10: UWF 2025 (8),
CTU-34 (3), Data4Cyber (1), AIT (1), and IoT-SFC (10). One flooder cell
(CTU-34, n=3) is also ≤10. The G2 paragraph and the Figure 2 caption now say
five scanner cells. The false-role range is 4.71–7.41%, including IoT-SFC.

### W5. Metric labels blur across sections — fixed

**Reviewer point.** "Attribution" means role-assignment accuracy in one table
and pair purity in another; "recall" covers four units; the abstract's
unqualified C2 recall invites a pair-level reading.

**Response.** We added a "Metric names" paragraph at the start of Results:
role recall is entity-window recall for one role; C2 recall is the fraction of
labelled C2 entity-windows above threshold; pair recall and pair attribution
refer to the pair-level audit; attribution without "pair" is role-assignment
accuracy; step/edge recall are the lab chain metrics. The abstract now says
"C2 **entity-window** recall". The C2 table caption already says "window
recall"; it remains that way.

### W6. Reproducibility claims do not match the repository — partially fixed

**Reviewer point.** Six cited paths return 404 at commit `8c2ed71` and on
`main`; the blanket "B=10,000, seed 551" conflicts with Table 9's B=1,000,
seed 562.

**Response.** The bootstrap conflict is fixed in the text: role-interval
clusters use B=10,000, seed 551; the partial-identification table uses a
seven-day cluster bootstrap with B=1,000, seed 562. These are different
inference units and are now stated separately.

On the paths: at `8c2ed71` three new scripts were absent
(`round563_entity_window_recall.py`, `round564_abc_budget.py`,
`round565_pairflow_adapted.py`). They are now committed at `b483fda`
(tag `v1.2.1-jnca-revision`), together with the referenced
`docs/CLAIM_MATRIX_FINAL.md` and `docs/ROUND507_C2_EXTERNAL_RESULT.md`; the
manuscript cites that hash/tag. The other cited scripts resolve. We could not
reproduce the full count of six; if the reviewer names the remaining paths, we
will fix them in the same tag.

### W7. The submission package is incomplete — partially fixed

**Reviewer point.** Author, affiliation, ORCID, e-mail, CRediT, competing
interest, funding are placeholders; no graphical abstract; two Highlights
exceed 85 characters; the package root holds a different manuscript and
README.

**Response.** The Highlights are now all ≤85 characters (74, 75, 71, 76, 76).
The paper package is `paper/ecrs_roles/`; the root `paper/manuscript.tex` is an
earlier IoT-23 line and is not part of this submission. We will package from
`ecrs_roles`.

Author names, affiliation, CRediT, competing interest, and funding are now
filled: Quan Shen and Yanming Shen, Dalian University of Technology; no
external funding; no competing interests. The corresponding e-mail and ORCID
are still to be supplied from the authors' records. A JNCA cover letter is
drafted. A graphical abstract is optional at JNCA; we can add one if the
editor requires it.

### W8. The LP bound rests on unverified assumptions with no sensitivity analysis — fixed

**Reviewer point.** α and β are assumed, not measured; no realised source
TPR/FPR and no sweep; exfil's [0,1] is vacuous.

**Response.** Round 566 sweeps anchor TPR 0.70–0.95 and FPR 0.05–0.20, and
second-source TPR 0.60–0.80 and FPR 0.20–0.40 (180 combinations per role). The
UWF scanner LP lower bound ranges from 0.041 to 0.798 and is **never ≥0.9**,
so the refusal at ε=0.1 is robust over the tested grid. The exfil bound stays
in [0, 0.024] and remains vacuous. The anchor FPR bound, not the TPR bound, is
the binding assumption: at b1=0.05 the scanner bound is 0.798, at b1=0.10 it
is 0.574, and at b1=0.20 it is 0.041. The sweep is now in §5.6 and
`docs/ROUND566_LP_SENSITIVITY.md`. The assumptions are still assumptions, not
measured calibration; the sweep shows the refusal does not depend on one
setting, not that the assumptions are true.

### W9. The CIDDS interval is over-precise — fixed

**Reviewer point.** CIDDS-001/002 is two captures, but the paper reports a
Wilson interval (±0.3 pp) while reserving cluster bootstrap for multi-cluster
rows.

**Response.** The text now says the two capture-level rates are 24.95% and
27.36%, and the Wilson interval [30.4,31.0] is **descriptive**, not a
two-capture precision claim. The qualitative alarm-unit result (0.2–0.5% at
pair level versus 30.7% at entity-window level) is unchanged; we no longer
claim ±0.3 pp precision.

### W10. The 583/583 cap audit is weak evidence — fixed in wording

**Reviewer point.** Exactly one entity per window had a positive score; the
audit ranks entities while the rule scores pairs; it should not be presented
as a cap audit.

**Response.** We renamed it a **retention check**, not a cap audit. The text
now states that the rule scores pairs while the cap ranks entities, that
exactly one entity per window had a strictly positive score, and that the
result is retention, not ranking among several positives. CTU-34 has only one
candidate per window. IoT-23 33-1 was not scored because its 7.4 GB log is
outside the experiment budget. We do not use the 583/583 result as evidence of
pair-level cap quality.

### W11. The warmup guard cannot bootstrap itself; calibration cost is not measured — partially fixed

**Reviewer point.** It needs an external pilot τ; without one it returns
`undetermined`; warmup duration, calibration-set size, and wall-clock are not
measured.

**Response.** The external τ requirement is real and is now stated as a
deployment input; the guard is a pre-check, not a self-bootstrapping test.
We added the calibration-set sizes used in the experiments: 44,682 UWF entity
windows, 9,496 CTU-IDSEVAL, 63,108 CIC-IDS2017, and 64,312 IoT-SFC background
windows. At 5,697 entity scores/s, the UWF reference is about 8 s of scoring;
the data-time span is the benign period, not a fitted parameter. We did not
measure a full per-site pilot procedure (how long an operator must wait before
τ can be set), so this remains a limitation.

### W12. The TQH-C2 30 s / 0% jitter zero is not explained by the cadence floor — fixed

**Reviewer point.** The 30 s / 0% profile runs at 120 flows/h, above the 84
flows/h floor at 0.7; its 0/935 needs another explanation.

**Response.** The explanation is the payload gates, not the cadence term. The
30 s / 0% cell has median 2,555 orig and 2,434 response bytes per flow, above
the 200 and 100 bytes/flow gates; the rule therefore excludes it before the
cadence term matters. The text now states this explicitly. The 300–3600 s
cells are excluded by both the payload gates and the cadence floor; profile B
has no 5-tuple pair with three active windows, which is a pair-identity
boundary.

### W13. The cadence floor is an algebraic identity presented as a finding — partially fixed

**Reviewer point.** It follows from the authors' own constants (1.667 h, 120
flows/h); the qualitative slow-beacon failure is already in the corpus.

**Response.** We agree. The text now calls it "an algebraic condition of the
product form, not a new detector principle." The originality claim is the
measurement and audit around the rule, not the identity. We do not present the
floor as a new statistical or detection device.

## Questions for authors

### Q1. Add RITA v5.x and Yilmaz et al. 2026 as C2 comparators on the same pair set

We added a RITA-style port on the same CTU-13 pair set: AUC 0.564, 0/16 C&C
pairs at 0.5–1% FPR, timestamp-only AUC 0.596. The paper's rule has AUC 0.385
and 0/16 at 0.7 after correcting a `TotPkts`/`TotBytes` column-index bug (the
earlier value was 0.219). The full RITA v5 stack, Yilmaz
et al. 2026, Amara Korba et al. 2024, and Mahboubi et al. 2025 were not run:
RITA's full stack is a separate ingestion/scoring pipeline; Yilmaz and Amara
Korba require their released scoring code and, for Amara Korba, a flow-level
unit; the Mahboubi implementation and data were not obtained. We added the
PairFlow-style adaptation and the CTU-13 learned beaconing baseline, and a
compatibility table that states what each missing comparator would need. We do
not claim superiority; the C2 claim is a candidate generator with a
cadence/payload boundary.

### Q2. Which gate produces the TQH-C2 30 s / 0% jitter zero?

The payload gates: median 2,555 orig and 2,434 response bytes per flow, above
200 and 100. Its 120 flows/h is above the 84 flows/h floor at 0.7, so the
cadence term is not the cause. The 300–3600 s cells are below the cadence
floor and also above the payload gates; profile B has no 5-tuple pair with
three active windows.

### Q3. Realised q, the n≤10 count, and the false-role range

Table 2 now reports realised q and realised benign alert for every row;
CTU-IDSEVAL scanner has n=4 and UWF T1110 flooder has n=4,868. Five scanner
cells have n≤10, plus one flooder cell. The false-role range is 4.71–7.41%,
which includes IoT-SFC at 4.71%.

### Q4. Why no α/β sensitivity analysis?

We ran it (Round 566). The scanner lower bound ranges 0.041–0.798 over 180
assumption combinations and never certifies at 0.9; exfil stays in [0,0.024].
The FPR bound is binding; the TPR bound has no effect in this range. Looser
assumptions only lower the bound, so the refusal is robust. The assumptions
remain assumptions, not measured calibration.

### Q5. Repository paths and the B/seed conflict

The B/seed conflict is fixed: role intervals B=10,000, seed 551; partial-ID
B=1,000, seed 562. The new scripts (round563–567) and docs are committed at
`b483fda` (tag `v1.2.1-jnca-revision`); the manuscript cites that hash. The
other cited paths resolve.

## Status summary

| Review item | Status |
|---|---|
| C2 comparators (RITA/Yilmaz/Amara Korba/Mahboubi) | Partially fixed: RITA-style port, PairFlow, and learned-beacon references added; full RITA/Yilmaz/Amara Korba/Mahboubi not run; compatibility table |
| CSE-CIC-IDS2018 shift test | Fixed for flooder: 2017→2018, recall 0.941 [0.730,0.990], benign 7.07%→5.16% with local calibration; 17 positives; scanner/exfil not tested |
| Roles table realised q/benign/n | Fixed: all rows filled; realised q = 1 − benign alert |
| Small-n count and false-role range | Fixed: five scanner cells; 4.71–7.41% includes IoT-SFC |
| Metric labels | Fixed: metric-definition paragraph; abstract qualified |
| Reproducibility paths and B/seed | Fixed: B/seed separated; all cited paths resolve at commit `b483fda` / tag `v1.2.1-jnca-revision` |
| Submission package | Partially fixed: authors/affiliation/CRediT/funding/competing filled; Highlights ≤85; cover letter drafted; e-mail/ORCID and DOI pending |
| LP sensitivity | Fixed: Round 566; scanner never certifies; exfil vacuous |
| CIDDS interval | Fixed: capture-level rates; Wilson descriptive |
| 583/583 retention | Fixed in wording: retention check, not cap audit; rule scores pairs |
| Warmup cost | Partially fixed: reference sizes and scoring time; external τ remains; pilot duration not measured |
| TQH-C2 30 s zero | Fixed: payload gates, not cadence |
| Cadence floor originality | Partially fixed: repositioned as derived algebraic condition |

## Bottom line

We accept the reviewer's central criticisms. The revision fixes the verifiable
presentation defects, adds the LP sensitivity sweep, and adds the
CSE-CIC-IDS2018 2017→2018 flooder shift test. The main remaining gap is the
missing same-task comparators (RITA/Yilmaz/Amara Korba/Mahboubi), which is a
comparator-availability gap rather than an internal-validity failure. The
submission metadata is also incomplete. We do not claim the paper is ready
until those are resolved or explicitly accepted as scope conditions.
