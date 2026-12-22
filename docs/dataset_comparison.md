# Dataset Search and Comparison — Draft Audit

**Status:** Desk research completed; file-level audit remains pending download and inspection. Do not report missingness, duplicates, class counts, or model metrics until measured from the downloaded files.

## Candidate comparison

| Criterion | UNSW-NB15 | CICIDS2017 |
|---|---|---|
| Publisher | UNSW Canberra / Australian Centre for Cyber Security | Canadian Institute for Cybersecurity, University of New Brunswick |
| Dataset design | Hybrid of real normal activity and synthetically generated contemporary attack behaviours | Benign background activity plus staged common attack scenarios |
| Attacks | Nine families: Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, Worms | FTP/SSH brute force, DoS, Heartbleed, web attacks, infiltration, botnet and DDoS |
| Features | 49 generated features plus labels, according to publisher | More than 80 CICFlowMeter flow features |
| Published scale | 2,540,044 records in four CSVs; separate official training/test partitions of 175,341 and 82,332 records | Five days of traffic; several CSV/PCAP files; source page lists daily PCAP sizes |
| Formats | CSV, PCAP, BRO/Argus files and reports | Machine-learning CSV flow files and PCAP |
| Official source | https://research.unsw.edu.au/projects/unsw-nb15-dataset | https://www.unb.ca/cic/datasets/ids-2017.html |
| Access terms | Official UNSW page grants free academic research use in perpetuity; commercial use requires author agreement. Cite the five listed papers. | Official CIC page says labelled flows/CSV/PCAP are publicly available for researchers and requires citation of the dataset paper. Confirm current terms before redistribution. |
| Limitations | Older benchmark; hybrid data generation; benchmark results do not establish current-network performance | 2017 benchmark; staged environment and profile-generated benign activity; potentially large download and dataset-specific artefacts |

## Provisional selection
Select **UNSW-NB15** as the primary dataset. Its official page provides labelled CSV files and a creator-defined training/testing partition, making the evaluation protocol practical for this course. CICIDS2017 remains the comparison candidate. This choice does not imply that UNSW-NB15 is fully real-world or representative of every modern network: the publisher explicitly describes a hybrid of real normal activity and synthetic attack behaviours.

## Credible sources reviewed
1. UNSW Canberra, “The UNSW-NB15 Dataset.” https://research.unsw.edu.au/projects/unsw-nb15-dataset (accessed 22 December 2026). Official source for dataset composition, partitions, access conditions and required citations.
2. Moustafa, N., & Slay, J. (2015). “UNSW-NB15: a comprehensive data set for network intrusion detection systems.” *Military Communications and Information Systems Conference (MilCIS)*. https://doi.org/10.1109/MilCIS.2015.7348942
3. Moustafa, N., & Slay, J. (2016). “The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset.” *Information Security Journal: A Global Perspective*.
4. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.” *4th International Conference on Information Systems Security and Privacy (ICISSP)*.
5. Canadian Institute for Cybersecurity, “Intrusion detection evaluation dataset (CIC-IDS2017).” https://www.unb.ca/cic/datasets/ids-2017.html (accessed 22 December 2026).
6. Moustafa, N., et al. (2017). “Novel geometric area analysis technique for anomaly detection using trapezoidal area estimation on large-scale networks.” *IEEE Transactions on Big Data*.
7. Moustafa, N., et al. (2017). “Big data analytics for intrusion detection system: statistical decision-making using finite dirichlet mixture models.” In *Data Analytics and Decision Support for Cybersecurity*. Springer.

## Download-level audit — complete after inspecting exact source files
| Audit item | Result |
|---|---|
| Exact filenames and official download URL | Pending |
| Download/access date and SHA-256 hashes | Pending |
| Rows and columns in each file | Pending |
| Data dictionary and feature types | Publisher describes 49 features; exact selected-file schema pending |
| Target definition | `label`: 0 normal, 1 attack (verify exact source schema) |
| Class counts and imbalance | Pending actual count |
| Missing values / infinities | Pending actual count |
| Duplicate records | Pending actual count |
| Invalid values and constant columns | Pending actual inspection |
| Identifier and leakage review | Pending feature-by-feature inspection |
| Privacy considerations | Check for IPs, timestamps, identifiers and other potentially identifying telemetry |
| Cleaning decisions and rows removed | Pending actual pipeline run |

## Data handling and leakage controls
- Use the official pre-partitioned training and testing files; do not randomly recombine them.
- Use binary `label` as target. Exclude `attack_cat` from binary predictors because it reveals the attack category and can leak the target.
- Exclude row identifiers and investigate IP addresses, timestamps, and connection identifiers for memorisation or leakage risks.
- Treat `proto`, `service`, and `state` as categorical if they appear in the selected file; confirm the actual schema first.
- Fit imputers, encoders, scalers and feature selection on training data only.
- Do not commit raw PCAPs or sensitive/private data. Store download instructions and hashes, and provide a reproducible audit script.
