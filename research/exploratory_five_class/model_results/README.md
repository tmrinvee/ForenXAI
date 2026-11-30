# Exploratory five-class model comparison

**These results are not validated model performance.** The labels are candidate associations that have not been independently verified, the feature extractor has known defects, and the same captures occur across the training, validation and test splits. In particular, the only DoS capture and the only reconnaissance capture each contribute flows to every split. This experiment cannot establish performance on unseen captures, support a general superiority claim, or justify deploying a five-class model.

## Data and method

The input consists of candidate flow rows derived from the approved TII-SSRC-23 source. Before sampling, the data builder removed 1,450 rows in exact-feature groups with conflicting candidate labels and 4,661 same-label duplicate rows. It retained 139,405 rows: 339 Benign, 77,355 DoS, 17,653 DDoS, 33,716 Brute Force and 10,342 Reconnaissance. The comparison then sampled at most 4,000 rows per class, resulting in **16,339 flows** and an artificial class distribution; these figures do not describe the frequency of attacks in real traffic.

The split was stratified by candidate class and exact feature-vector group, with the preprocessor fitted only to training rows. The resulting training, validation and test counts were respectively 203/68/68 for Benign and 2,400/800/800 for each of the other four classes. Exact feature grouping avoids identical vectors appearing in different splits, but cannot prevent leakage through similar flows, shared capture conditions or hidden sessions. There were ten shared capture IDs between each pair of splits. Only 68 candidate benign rows were in the test split.

This is a lightweight single run: Random Forest and XGBoost used 32 trees, and the neural networks used four epochs, so the results do not establish which model family is best under thorough, equal tuning.

## Baseline comparison and selection

The models were ranked by validation macro-F1 over all five candidate classes:

| Model | Validation macro-F1 | Validation accuracy |
| --- | ---: | ---: |
| XGBoost | 98.84% | 99.27% |
| Random Forest | 98.32% | 99.27% |
| MLP | 84.88% | 83.54% |
| CNN-1D | 12.25% | 22.28% |
| LSTM | 7.87% | 24.48% |

Two predefined class-weighting variants were then tried for the best baseline, XGBoost. They scored **97.23%** and **97.16%** validation macro-F1, below its **98.84%** baseline. Two variants of the second-ranked Random Forest scored **97.29%** and **96.66%**, also below the best baseline. The original XGBoost was therefore selected and frozen before test scoring. These results do **not** support a claim that the modification improved the model.

On the within-capture test split, selected XGBoost's agreement with the candidate labels was **99.39% accuracy** and **98.65% macro-F1**. It marked **6 of 68** candidate benign flows as an attack, a benign false-positive rate of **8.82%** on this small, unverified test subset. The test confusion matrix, every model's per-class metrics and the exact denominators are recorded in `metrics.json`. This test is not an independent evaluation.

## Files

- `comparison.csv` and `metrics.json` contain all baseline and modification statistics; `selection_before_test.json` records selection before test scoring.
- `figures/` contains exploratory comparison charts and the selected model's confusion matrix, in PNG and SVG formats. Do not present them as thesis performance evidence.
- `split_assignments.csv`, artifact hashes, preprocessing and locally trained model files support reproduction. The training script is `backend/research/exploratory_five_models.py`; run it only in a new output directory.

The missing prerequisites remain independently verified flow labels, independently documented capture/session groups, and a validated extractor applied consistently to the approved sources. A new evaluation with those prerequisites is required before making claims about real-world performance or model novelty.
