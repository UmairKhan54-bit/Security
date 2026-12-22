# Technical Report - Submission Template

Complete this document with actual evidence from your own run. Target length: 8-12 pages excluding references and appendices. Do not submit placeholders or fabricated metrics.

## Executive summary
[Stakeholder, audited dataset, executed models, measured results, recommendation.]

## 1. Problem, stakeholder and objectives
[Explain the IT/network administrator's manual triage need, binary classification task, intended use and two measurable success criteria.]

## 2. Related work
[Discuss at least five credible sources. Explain benchmark intrusion detection, dataset generation, evaluation, class imbalance and leakage.]

## 3. Dataset acquisition and audit
Official source: https://research.unsw.edu.au/projects/unsw-nb15-dataset
Access date: [actual date]. Exact file names, hashes, rows, columns, missingness, duplicates, class counts and data dictionary: [actual audit output].
Access conditions: verify current official terms. UNSW describes free academic research use and requires citation; commercial use requires author agreement.
Compare CICIDS2017: https://www.unb.ca/cic/datasets/ids-2017.html
Discuss privacy, bias, dataset generation and limitations.

## 4. Methodology
Explain official train/test separation, target label, exclusion of attack_cat and identifiers, feature typing, missing-value handling, categorical encoding and training-only preprocessing.

## 5. Implementation and workflow
Describe Python, pandas, NumPy, Matplotlib, scikit-learn, Streamlit, modules, reproducibility and Git collaboration.

## 6. Experiments
Experiment 1: Logistic Regression baseline. Experiment 2: Random Forest. Experiment 3: Extra Trees.
Insert actual values from exported metrics CSV.

| Model | Accuracy | Precision | Recall | F1 | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [actual results] | | | | | | | | |

## 7. Results and stakeholder recommendation
Interpret confusion matrix, false negatives and false positives. Recommend human review only.

## 8. Limitations, ethics and fairness
Discuss older benchmark, synthetic attack generation, controlled environment, label artefacts, class imbalance, distribution shift and privacy. Do not claim production readiness.

## 9. Conclusion and future work
[Measured achievements, unresolved issues, further validation on authorised current traffic.]

## References
1. Moustafa & Slay (2015), UNSW-NB15: a comprehensive data set for network intrusion detection systems. MilCIS. https://doi.org/10.1109/MilCIS.2015.7348942
2. UNSW Canberra, The UNSW-NB15 Dataset. https://research.unsw.edu.au/projects/unsw-nb15-dataset
3. Canadian Institute for Cybersecurity, CIC-IDS2017. https://www.unb.ca/cic/datasets/ids-2017.html
4. Sharafaldin, Lashkari & Ghorbani (2018), Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization. ICISSP.
5. [Add and discuss at least one further peer-reviewed source actually reviewed by the team.]
