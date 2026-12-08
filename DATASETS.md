# Datasets

All datasets retain their original licenses. Check each source before
redistributing. Local paths are the names used by the experiment scripts in
the original project; create the same layout under `data/external_public/`.

## Core datasets used in the paper

| Dataset | Used for | Official download | Local path (project-relative) | License / notes |
|---|---|---|---|---|
| **UWF-ZeekData24 / Summer25** | scanner, exfil, role evidence, calibration | https://datasets.uwf.edu/ | `data/external_public/uwf_zeekdata24_round294/`, `data/external_public/uwf_zeekdatasum25_2_round294/` | CC BY 4.0; Zeek/Parquet releases |
| **CTU-13 scenario 1** | scanner external control | https://www.stratosphereips.org/datasets-ctu13 | `data/external_public/ctu13_scan_round506/` | Stratosphere IPS; see dataset page |
| **CTU-IDSEVAL-6** | C2 benign denominator, chain purity | https://zenodo.org/records/21027042 | `data/external_public/ctu_idseval6_round73/` | CC BY 4.0; 6 labeled captures |
| **IoT-23 / CTU-34** | C2 recall, pair attribution, CTU-34 chain order | https://www.stratosphereips.org/datasets-iot23 · DOI 10.5281/zenodo.4743746 | `data/external_public/iot23_c2_blind_20261204/` | Stratosphere IPS; CTU-34 is an IoT-23 capture |
| **IoT-SFC v2/v8** | scanner/flooder, chain order | https://data.mendeley.com/datasets/j9xffc2psb | `data/external_public/iot_sfc_v2_round288/`, `data/external_public/iot_sfc_v8_round288/` | CC BY 4.0; Mendeley Data |
| **AIT-NDS** | exfil blind slice, warmup guard | https://zenodo.org/records/6610488 | `data/external_public/ait_nds_6610489/` | AIT Austrian Institute of Technology; netflow CSVs |
| **Data4Cyber** | OT chain qualification, blind scenario | https://zenodo.org/records/19965384 | `data/external_public/data4cyber_round307/` | CC BY 4.0; Fraunhofer/Panasonic |
| **CICAPT-IIoT2024** | step/PID/provenance audit | https://www.unb.ca/cic/datasets/iiot-dataset-2024.html | `data/raw/` (`phase1/`, `phase2_*`, `provenance_*`) | UNB CIC request form; provenance + PCAP + attack_info |
| **Bot-IoT 5%** | flooder/scanner audit (not used for claims) | https://github.com/cfoh/IoT-Network-Intrusion-Detection-with-Ensemble-Learners | `data/external_public/botiot_round557/` | 4 CSVs, 3.67M rows; Normal only 477 flows |
| **CIC-IDS2017** | flooder/scanner comparison | https://www.unb.ca/cic/datasets/ids-2017.html | `data/external_public/cicids2017_cns2022_round105/` | UNB CIC form |
| **TQH-C2** | encrypted C2 beacon cadence (profiles A--D, 30/300/1800/3600 s) | https://zenodo.org/records/23905375 · DOI 10.5281/zenodo.23905375 | `data/external_public/tqh_c2_round556/` | Zenodo; feature Parquet + labels; pcaps 1.8--33.4 GB |
| **TON-IoT** | pre-registered C2 failure | https://research.unsw.edu.au/projects/toniot-datasets | `data/external_public/toniot_round507/` | UNSW; scene-level labels |
| **CIDDS-001** | independent benign C2 FPR | https://www.hs-coburg.de/forschen/cidds-coburg-intrusion-detection-data-sets/ · ZIP: https://www.hs-coburg.de/wp-content/uploads/2024/11/CIDDS-001.zip | `data/external_public/cidds001_download/` | 384 MB ZIP; no registration |
| **CIDDS-002** | independent benign C2 FPR replication | https://www.hs-coburg.de/wp-content/uploads/2024/11/CIDDS-002.zip | `data/external_public/cidds002_download/` | 204 MB ZIP; no registration |
| **CIC-DDoS2019** | benign background audit, source-role negative | https://www.unb.ca/cic/datasets/ddos-2019.html | `data/external_public/CICDDoS2019/` | UNB CIC form; `CSV-03-11.zip` contains BENIGN background |
| **UGR'16** | optional benign/attack environment | https://nesg.ugr.es/nesg-ugr16/ · features: https://github.com/josecamachop/UGR16_FeatureData | `data/external_public/UGR16_FeatureData-main.zip` | raw NetFlow gated; feature data has aggregated counters, not IPs |
| **MAWI** | optional benign-like FPR sanity | https://mawi.wide.ad.jp/mawi/ | not included | public PCAP; no ground-truth labels |
| **UNSW-NB15** | project context (not a paper result) | https://research.unsw.edu.au/projects/unsw-nb15-dataset | project root/data | UNSW; not used for the paper's reported tables |

## Notes

- **CTU-34** is an IoT-23 malware capture (`CTU-IoT-Malware-Capture-34-1`); use the IoT-23 download.
- **CTU-IDSEVAL-6** is distinct from CTU-13; the paper uses its benign 0/4,648 denominator.
- **CIC-DDoS2019 `CSV-03-11.zip`** contains attack CSVs with `BENIGN` background rows; it does **not** contain a separate Monday benign file. The file
  `Monday-WorkingHours.pcap_ISCX.csv` belongs to **CIC-IDS2017**, not CIC-DDoS2019.
- **UGR'16 feature data** (`UGR16_FeatureData`) contains one-minute aggregated
  counters, not source/destination IP addresses; it cannot build entity
  windows. Raw NetFlow with IPs is gated.
- **CIDDS-001/002** ZIPs are the public distributions; extract them in place
  to reproduce the benign FPR analyses.
- The container lab (`lab/chain_lab_20261205/`) needs no external dataset; it
  generates its own PCAP/auditd/Zeek data.

## Minimal reproduction set

For the main paper tables:

1. UWF-ZeekData24/25 (scanner/exfil/calibration);
2. CTU-13 and CTU-IDSEVAL-6 (scanner/C2 benign);
3. IoT-23 captures 8-1, 36-1, 49-1, 33-1, 48-1, 39-1 (C2);
4. CIDDS-001/002 (independent benign C2 FPR);
5. TQH-C2 profile C features (cadence boundary);
6. the container lab (chain evidence).

AIT-NDS, Data4Cyber, IoT-SFC, TON-IoT and CICAPT are needed for the full
external-evidence matrix; CIC-IDS2017 for the flooder comparison.
