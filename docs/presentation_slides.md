# Final Presentation - 10 Slides

Target: 7-10 minutes, followed by questions. Replace placeholders with actual run outputs only.

## Slide 1 - Title and team
Cybersecurity Network Traffic Classification Using Machine Learning
Programming for Artificial Intelligence | Fall 2026
Team: [3-4 actual names] | Coordinator: Syed Muhammad Mohuddin

## Slide 2 - Real-world problem
Stakeholder: IT/network administrator or security analyst. Large flow volumes make manual review difficult. The model prioritises labelled flow records for human review; it is not an operational IDS/IPS.

## Slide 3 - Dataset comparison
Compare UNSW-NB15 with CICIDS2017. Explain official publisher, access terms, selected files and why UNSW-NB15 was selected. The publisher describes a hybrid dataset with real normal activity and synthetically generated attack behaviours.

## Slide 4 - Dataset audit and EDA
Insert actual row/column counts, missing values, duplicates and class balance. Include four Matplotlib charts generated from the uploaded benchmark data and interpret each.

## Slide 5 - Workflow
Official train/test CSV -> audit -> leakage review -> train-only preprocessing -> model experiments -> held-out evaluation -> analyst review.

## Slide 6 - Models
1. Logistic Regression baseline
2. Random Forest
3. Extra Trees
Explain official split, feature exclusions and pipeline.

## Slide 7 - Results
Insert actual accuracy, precision, recall, F1, TN, FP, FN and TP. Include confusion matrices. Explain false positives and false negatives.

## Slide 8 - Recommendation and limitations
Use results for manual review only. No automatic blocking. Discuss benchmark age, synthetic attack generation, imbalance, bias and distribution shift. More validation on authorised current traffic is required.

## Slide 9 - Team contribution and Git evidence
Insert actual 3-4 member names, roles, meetings and meaningful commits from each member's own account. Each person explains their verified work.

## Slide 10 - Demo and conclusion
Upload both CSVs, inspect audit, view EDA, run three models and export actual metrics. Summarise measured findings and limitations.

### Viva questions
Why classification? Why compare datasets? Why exclude attack_cat? What is data leakage? Explain precision, recall, F1 and confusion matrix. Why can accuracy mislead? What is a false negative? Why is the benchmark not production proof? Explain preprocessing. Which commits prove your own work?
