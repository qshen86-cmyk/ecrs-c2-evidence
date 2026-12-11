# Label-free literature audit (2026-12-11)

Scope: papers considered for the label-free comparison. Only peer-reviewed
papers are eligible; arXiv-only or Zenodo-only preprints are excluded.

## Full text downloaded and analyzed

| Paper | Venue / DOI | Full text | Role in the paper |
|---|---|---|---|
| Mahboubi et al., 2025 | JNCA 236:104127; 10.1016/j.jnca.2025.104127 | `papers_external/mahboubi_2025.pdf` | Table 1 row: CT-HMM + TSD, flow 4-tuple, CTU13/HTTP/Sysmon |
| Yilmaz et al., 2026 | Int. J. Inf. Secur. 25:161; 10.1007/s10207-026-01335-w | `papers_external/yilmaz_2026.pdf` | Table 1 row: CV < 0.2 + Isolation Forest, synthetic SCADA/ICS |
| NetVAD, 2026 | IEEE ISI 2026, pp. 42--47; 10.1109/isi69914.2026.11685837 | `papers_external/netvad_2026.pdf` (arXiv 2606.01452) | Table 1 row: identifier-free benign-only VAE, ToN-IoT/IoT-23 |
| Amara Korba et al., 2024 | IWCMC 2024, pp. 1779--1784; 10.1109/iwcmc61514.2024.10592525 | `papers_external/amara_2024.pdf` (arXiv 2407.15688) | Semi-supervised IoT-23 C2 contrast; not in label-free table |
| FADES, 2026 | Electronics 15:2114; 10.3390/electronics15102114 | `papers_external/fades_2026.pdf` | Drift/conformal calibration context |
| AutoGraphAD, 2026 | IEEE NetSoft 2026; 10.1109/NetSoft70012.2026.11603414 | `papers_external/autographad_2026.pdf` (arXiv 2511.17113) | Broader label-free graph NIDS; discussed in Related Work |
| CND-IDS, 2025 | DAC 2025; 10.1109/DAC63849.2025.11132541 | `papers_external/cndids_2025.pdf` (arXiv 2502.14094) | Broader label-free continual NIDS; discussed in Related Work |

## Published but full text not accessible

| Paper | Venue / DOI | Status | Handling |
|---|---|---|---|
| CEDAR, 2026 | ACM MobiHoc 2026, pp. 281--290; 10.1145/3842721.3849666 | Published; ACM PDF returned 403 | Removed from Table 1; no full-text claim |
| ConFID, 2026 | Internet of Things 40:102078; 10.1016/j.iot.2026.102078 | Published; Elsevier closed access | Removed from Table 1; no full-text claim |

## Excluded preprints

| Paper | Identifier | Reason |
|---|---|---|
| NetSight, 2025 | arXiv:2508.15100 | arXiv preprint only |
| Parssegny et al., 2025 | arXiv:2506.08922 | arXiv preprint only |
| Sohail, 2026 | arXiv:2609.19091 | arXiv preprint only |
| Structural Detection Framework, 2026 | Zenodo 20467943 | Preprint/record only |

## Resulting manuscript changes

- Table 1 is now "Published label-free intrusion-detection comparators" with
  Mahboubi 2025, Yilmaz 2026, NetVAD 2026, and this work. All three
  comparators have full-text analysis.
- AutoGraphAD and CND-IDS are discussed in Related Work as broader label-free
  NIDS comparators; they are not rows in Table 1 because their task is general
  flow/graph anomaly detection, not pair-level C2 evidence.
- Amara Korba et al. (IWCMC 2024) is discussed as a semi-supervised IoT-23 C2
  operating point; it is not in the label-free table.
- RITA v5 remains a tool boundary check, not a paper row.
- CEDAR and ConFID were removed from the table because their full texts were
  not accessible; they are not cited as full-text comparators.

## Paths

- Full texts: `papers_external/*.pdf`
- Text extraction: `papers_external/text/*.txt`
- Publication metadata: `papers_external/status/*.json`
- Manuscript: `paper/ecrs_roles/manuscript.tex`
- Bibliography: `paper/ecrs_roles/references.bib`
