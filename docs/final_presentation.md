# Final Presentation — 8–10 Slide Plan

**Target duration:** 7–10 minutes, followed by questions.  
**Important:** Replace all placeholders with outputs from the final executed project. Never present planned targets as achieved metrics.

## Slide 1 — Title and team
Cybersecurity Network Traffic Classification Using Machine Learning  
Programming for Artificial Intelligence | Fall 2026  
Team: [3–4 actual names] | Course coordinator: Syed Muhammad Mohuddin

Speaker: Project Lead

## Slide 2 — Real-world problem and stakeholder
- Stakeholder: IT/network administrator or security analyst in a small organisation.
- Problem: large volumes of network-flow records make manual prioritisation difficult.
- Proposed support: classify labelled flow records as normal or suspicious for human review.
- Scope boundary: academic decision-support prototype, not automated defence.

Speaker: Project Lead

## Slide 3 — Dataset search and selection
- Compare UNSW-NB15 and CICIDS2017.
- Explain publisher, source link, access conditions, target, features, and limitations.
- Show the actual audited rows/columns and class balance after downloading.
- Explain why UNSW-NB15 was selected.
- Cite the official dataset source and required research paper.

Speaker: Data Engineer

## Slide 4 — Data audit and EDA
- Show actual missingness, duplicates, invalid values, and class imbalance.
- Include four real Matplotlib plots: class distribution; attack-category distribution; selected numeric feature distributions; feature correlation or protocol/service breakdown.
- Explain what each plot reveals and what it does not prove.

Speaker: Data Engineer

## Slide 5 — Workflow and implementation
Dataset → validation → cleaning/preprocessing → train-only transformations → model training → held-out evaluation → human review.
- Python, pandas, NumPy, Matplotlib, scikit-learn, Streamlit.
- Explain Git branches, commits, and collaboration evidence.

Speaker: Developer / QA

## Slide 6 — Models and experiments
- Experiment 1: Logistic Regression baseline.
- Experiment 2: alternative model (e.g. Random Forest / HistGradientBoosting).
- Experiment 3: justified feature or hyperparameter change.
- State the fixed train/test protocol and leakage controls.

Speaker: ML Developer

## Slide 7 — Results and error analysis
Insert actual table: model, accuracy, precision, recall, F1.
Insert confusion matrix for selected model.
Discuss false negatives (missed attacks) and false positives (normal traffic flagged).
Prioritise recall for initial screening, while explaining the analyst workload caused by false positives.

Speaker: ML Developer

## Slide 8 — Stakeholder recommendation, ethics and limitations
- Use predictions only to prioritise manual review.
- No automated blocking or high-stakes decisions.
- Benchmark age, simulated attack generation, dataset bias, class imbalance, and distribution shift.
- Further validation on authorised local traffic is required before any operational use.

Speaker: Project Lead

## Slide 9 — Team contributions and Git evidence
- Show actual team members, role allocation, actual meaningful commits, PR/task evidence, and meeting log.
- Each member explains one concrete file/task they completed.
- Do not attribute work to a teammate unless verified.

Speaker: All members

## Slide 10 — Demo and conclusion
- Demonstrate loading data, audit summary, EDA, training, metrics, and one sample prediction.
- Summarise what was achieved and what remains future work.
- Repository: https://github.com/UmairKhan54-bit/Security
- Invite questions.

Speaker: All members

## Viva preparation prompts
1. Why is this a classification problem?
2. What does each target label mean?
3. Why compare two datasets before selection?
4. Why exclude `attack_cat` from binary classification features?
5. What is data leakage? How did the pipeline avoid it?
6. Explain precision, recall, F1, and the confusion matrix.
7. Why might accuracy be misleading with imbalanced data?
8. What does a false negative mean in cybersecurity?
9. Why is the benchmark not proof of production readiness?
10. What did you personally implement, and which commit proves it?

## Evidence rule
Populate slides with charts and metrics exported from the final executed code only. If the final project has not yet been run against the real dataset, label the deck as a draft and do not invent results.
