# Project Proposal — Cybersecurity Traffic Triage ML

## Problem
This academic prototype demonstrates how supervised learning and transparent heuristics can prioritize network-flow records for human review. It is not a production intrusion-detection or prevention system.

## Objectives
- Start in Streamlit without an external dataset by generating synthetic demo flows.
- Accept documented, authorized, labeled CSV flow records.
- Compare logistic-regression baseline, engineered-feature logistic regression, and histogram gradient boosting.
- Report accuracy, precision, recall, F1, and confusion matrices on a stratified holdout.
- Visualize class balance, protocol mix, request rates, and error rates.
- Provide optional user-triggered Telegram notifications with threshold and cooldown controls.
- Document limitations, data provenance, responsible use, and tests.

## Scope
Included: synthetic data, CSV validation, preprocessing pipelines, model comparison, EDA, batch triage, heuristic flags, optional Telegram alerts, tests, and documentation.

Excluded: packet capture, active scanning, exploitation, automated blocking, malware analysis, live-site safety guarantees, multi-tenant storage, and production incident response.

## Method
Split labeled records into stratified train and test sets before fitting models. Numeric imputation/scaling and categorical imputation/one-hot encoding live inside each scikit-learn Pipeline, so preprocessing is learned from training data only. Compare three experiments on the same holdout. The final model scores a batch; transparent heuristics separately flag unusually high request or error rates.

## Evaluation
Report accuracy with precision, recall, F1, and confusion matrices. Record dataset source, license, access date, class balance, preprocessing, and split strategy. Synthetic-data scores are smoke-test results only and are not evidence of real-world detection performance.

## Ethics and risks
Labels may be noisy, class imbalance can distort accuracy, and synthetic patterns may be unrealistically easy. Use only systems and datasets for which permission and lawful access exist. Minimize/anonymize telemetry, never commit secrets, and keep human review in the loop.

## Deliverables
Streamlit application, reusable Python modules, automated tests, dataset audit, contribution matrix, and deployment instructions.
