# Dataset Search and Comparison — Draft Audit

**Audit status:** Candidate comparison documented; local download-level audit is still pending. No missing-value counts, duplicate counts, class counts, or measured results are invented here.

## Candidate comparison

| Criterion | UNSW-NB15 | CICIDS2017 |
|---|---|---|
| Publisher | UNSW Canberra / Australian Centre for Cyber Security | Canadian Institute for Cybersecurity, University of New Brunswick |
| Content | Normal activity plus nine attack families | Benign traffic and multiple common attack scenarios |
| Features | 49 generated features plus labels, as described by publisher | CICFlowMeter flow features and labels |
| Published scale | 2,540,044 total records; official pre-split training 175,341 and testing 82,332 | Large multi-day capture; multiple CSV/PCAP files |
| Formats | CSV, PCAP and supporting files | CSV flow features and PCAP |
| Primary source | https://research.unsw.edu.au/projects/unsw-nb15-dataset | https://www.unb.ca/cic/datasets/ids-2017.html |
| Access/terms | Official UNSW page states free use for academic research; cite the required papers. Commercial use requires agreement. | Obtain from official CIC portal and verify applicable terms before reuse/redistribution. |
| Main caveats | Hybrid of real normal activity and synthetically generated contemporary attack behaviours; dataset is dated and may not represent current networks | 2017-era traffic; potential dataset-specific artefacts, class imbalance, and large download/storage needs |

## Selection decision (provisional)
Use **UNSW-NB15** as the primary benchmark because the official source describes a manageable pre-partitioned train/test CSV split and explicitly grants academic research use subject to citation. Keep CICIDS2017 as the second candidate in the comparison. This is a classroom benchmark choice, not a claim that either dataset represents every current network.

## Required citations
1. UNSW Canberra, “The UNSW-NB15 Dataset,” https://research.unsw.edu.au/projects/unsw-nb15-dataset (accessed 22 December 2026). The official page describes the nine attack categories, 49 features, 2,540,044 total records, 175,341 training records, 82,332 test records, and academic-use conditions.
2. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.” *ICISSP*.
3. Canadian Institute for Cybersecurity, “Intrusion Detection Evaluation Dataset (CIC-IDS2017),” https://www.unb.ca/cic/datasets/ids-2017.html (accessed 22 December 2026).

## Download-level audit — fill only after inspecting actual files
| Audit item | Actual result |
|---|---|
| Exact filenames and source URLs | Pending download |
| Access date and file hashes | Pending download |
| Rows and columns per file | Pending inspection |
| Data dictionary | Extract from official feature file / dataset documentation |
| Target definition and class counts | Pending inspection |
| Missing values by column | Pending inspection |
| Infinite / invalid values | Pending inspection |
| Duplicate rows | Pending inspection |
| Class imbalance | Pending inspection |
| Identifier / leakage review | Pending inspection |
| Privacy and sensitive fields | Pending inspection |
| Cleaning decisions and row counts removed | Pending actual pipeline run |

## Data handling and leakage controls
- Use the official training and testing files as intended; do not randomly mix them.
- Use `label` as the binary target. Do not include `attack_cat` as a feature because it describes attack type and leaks the target.
- Exclude row identifiers and review all remaining columns for direct or indirect target leakage.
- Treat `proto`, `service`, and `state` as categorical where present; validate the real schema before coding.
- Fit all imputers, encoders, scalers, and feature selection on training data only.
- Never commit raw PCAPs, personal data, credentials, or large source datasets unless there is a clear need and permission. Document reproducible download steps and hashes instead.
