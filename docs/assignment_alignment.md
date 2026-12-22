# Fall 2026 Major Project — Assignment Compliance Plan

**Course:** Programming for Artificial Intelligence  
**Project:** Cybersecurity Network Traffic Classification Using Machine Learning  
**Repository:** https://github.com/UmairKhan54-bit/Security  
**Status:** In progress. This document is a planning and evidence tracker; unchecked items are not claimed as complete.

## Problem and stakeholder
A small organisation's IT/network administrator needs help prioritising network-flow records for manual security review. The project classifies each labelled network-flow record as normal or attack. It is an educational decision-support prototype, not a production IDS/IPS and not an automated blocking system.

## Target and intended use
- Target: binary `label` (0 = normal, 1 = attack) from the UNSW-NB15 supplied train/test CSV files.
- Exclude `attack_cat` and record identifiers from predictors to avoid target leakage.
- Intended user: IT/network administrator or security analyst reviewing alerts.
- Prohibited use: automatic blocking, employee discipline, claims of production-grade protection, or processing private traffic without authorisation.

## Measurable project success criteria (targets, not achieved results)
1. Reproducibly load, validate, clean, and split the selected public dataset with documented row counts, class balance, missingness, duplicates, and preprocessing.
2. Train and compare at least two supervised scikit-learn classifiers and complete at least three documented experiments using a fixed, leakage-aware evaluation protocol.
3. Report confusion matrix, accuracy, precision, recall, and F1 on held-out data; prioritise attack recall while discussing false-positive cost. A provisional goal is recall >= 0.80; this is an evaluation target, not a promised result.
4. Produce at least four interpreted Matplotlib EDA plots and automated tests for at least three failure/edge cases.

## Dataset plan
Compare UNSW-NB15 and CICIDS2017 before selecting the primary dataset. Current proposed primary: UNSW-NB15 because the official UNSW page provides labelled CSVs and a documented pre-partitioned training/testing split (175,341 and 82,332 records). Confirm exact files, schema, access date, licence terms, and downloaded file hashes during the actual audit. Do not invent audit statistics.

## Models and experiments
- Experiment 1: Logistic Regression baseline with training-only preprocessing.
- Experiment 2: Random Forest or HistGradientBoosting alternative.
- Experiment 3: justified feature/parameter variation, evaluated on the same held-out test set.
- Keep the official test set untouched until final evaluation. Fit imputers, encoders, scalers, and feature selection on training data only.

## Mandatory milestone evidence
| Assignment milestone | Repository evidence planned |
|---|---|
| 1. Problem discovery & proposal | `docs/proposal.md`, related-work references |
| 2. Dataset search & audit | `docs/dataset_comparison.md`, completed audit and data dictionary |
| 3. Python foundation & Git | source modules, requirements, branch/PR history, verified member commits |
| 4. Cleaning & EDA | notebook(s), cleaning pipeline, >=4 Matplotlib plots and interpretation |
| 5. Baseline ML | baseline model and held-out metrics |
| 6. Improvement & comparison | three experiment records and model comparison |
| 7. Integration & testing | README, pytest suite, reproducible instructions, edge-case evidence |
| 8. Report & defence | 8–12 page report, 8–10 slides, demo plan, viva questions |

## Team and academic integrity
The assignment requires 3–4 students. Names, university identifiers, assigned roles, meeting dates, and individual contributions must be entered by the actual team. Do not fabricate names, commits, meetings, outputs, or results. Each member must make genuine, identifiable technical contributions using their own GitHub account.

## Completion evidence checklist
- [ ] Confirm 3–4 team members and roles.
- [ ] Verify at least five credible related-work sources.
- [ ] Download and hash both candidate datasets; verify terms/licences.
- [ ] Complete factual audit from downloaded files.
- [ ] Implement the selected real-data pipeline and notebook.
- [ ] Generate four or more EDA charts from the actual data.
- [ ] Run three experiments and save actual metrics/plots.
- [ ] Add/execute tests and record fixes.
- [ ] Complete 8–12 page report and contribution matrix.
- [ ] Build 8–10 presentation slides and rehearse 7–10 minutes plus viva.
