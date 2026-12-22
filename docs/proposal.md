# Project Proposal — Cybersecurity Network Traffic Classification Using Machine Learning

**Course:** Programming for Artificial Intelligence | Fall 2026  
**Domain:** Cybersecurity  
**Repository:** https://github.com/UmairKhan54-bit/Security

## 1. Real-world problem and stakeholder
Small organisations may collect more network-flow records than an IT administrator can manually inspect. The project will investigate whether supervised machine learning can classify labelled network-flow records as normal or attack, helping an IT/network administrator prioritise records for human review.

This is a classroom decision-support prototype. It is not a production intrusion detection/prevention system, does not monitor live traffic, and will not automatically block traffic.

## 2. Target, features and intended use
- **Prediction task:** binary classification of a network flow.
- **Target:** `label` in the official UNSW-NB15 labelled files (0 = normal, 1 = attack; verify against the downloaded source files).
- **Potential predictors:** the dataset's documented flow, protocol, service, state, packet, byte and timing features, after schema review.
- **Excluded fields:** `attack_cat` for binary prediction; record identifiers; and any field found to encode the target or cause unacceptable leakage.
- **Stakeholder:** IT/network administrator or security analyst.
- **Intended use:** prioritise suspicious records for manual review and support an explanation of model errors.

## 3. Dataset plan
Compare at least two public benchmark datasets before selecting one:
1. UNSW-NB15 — proposed primary dataset; official creator-provided training and test partitions.
2. CICIDS2017 — comparison candidate; labelled CICFlowMeter CSV flow records and documented attack scenarios.

The official UNSW source describes 2,540,044 total records, 49 generated features, and separate training/testing partitions containing 175,341 and 82,332 records. It also describes the dataset as a hybrid of real normal activity and synthetic contemporary attack behaviours. These are publisher-reported facts, not our own audit measurements. File-level quality statistics will be measured after downloading. See `docs/dataset_comparison.md`.

## 4. Measurable success criteria
These are project targets, not achieved results:
1. Produce a reproducible data audit that reports exact files, access date, hashes, row/column counts, data types, missingness, duplicates, class counts, limitations and cleaning decisions.
2. Train at least two supervised scikit-learn models with preprocessing fitted only on training data, and document at least three controlled experiments on a defensible evaluation split.
3. Report confusion matrix, accuracy, precision, recall and F1 on held-out data; explain false positives and false negatives. Prioritise attack recall for a screening use case while measuring the resulting false-positive burden. A provisional recall target of 0.80 may be used for discussion, but no performance is guaranteed.
4. Generate at least four Matplotlib EDA visualisations from the real selected dataset, each with a written interpretation.
5. Test at least three edge cases/failure conditions and provide reproducible setup instructions.

## 5. Methodology
1. Download the two candidate datasets from their official publisher pages and verify access terms.
2. Audit the selected UNSW-NB15 training/testing CSV files before cleaning.
3. Preserve the official train/test partition. Use the training partition for model development and the official test partition for final evaluation.
4. Inspect target and predictors, remove leakage/identifier columns with documented reasoning, handle missing/infinite values, and encode categorical features.
5. Fit all learned preprocessing within scikit-learn Pipelines on training data only.
6. Compare a Logistic Regression baseline with at least one alternative such as Random Forest or HistGradientBoosting; perform a third justified feature or parameter experiment.
7. Report metrics, confusion matrices, EDA charts and error analysis. Do not fabricate or pre-fill results.

## 6. Research background
The dataset comparison and related work draw on the official UNSW-NB15 and CICIDS2017 dataset pages and the research papers listed in `docs/dataset_comparison.md`. The final report will discuss dataset generation, intrusion detection evaluation, benchmark age, class imbalance, data leakage and generalisation.

## 7. Ethics, risks and limitations
UNSW-NB15 includes synthetic attack behaviours and is an older benchmark. CICIDS2017 also represents a controlled 2017 test environment. High benchmark scores do not prove performance on current operational networks. Class imbalance, label quality, dataset artefacts and distribution shift can affect results. The project will use public research data, avoid private traffic and credentials, retain human review, and make no claim of deployment readiness.

## 8. Planned deliverables
- Proposal and dataset comparison/audit.
- Reproducible data preparation and EDA notebook with at least four interpreted plots.
- Modular Python implementation and at least two scikit-learn models.
- Three documented experiments and actual held-out evaluation.
- Streamlit demonstration using the real benchmark schema.
- Automated edge-case tests, README and environment instructions.
- 8–12 page technical report, 8–10 presentation slides, contribution matrix, project log and viva preparation.

## References
See `docs/dataset_comparison.md` for the full source list and dataset access conditions.
