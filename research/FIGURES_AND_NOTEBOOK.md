# Five-class notebook and figures

Open [EXPLORATORY_FIVE_MODEL_COMPARISON.ipynb](EXPLORATORY_FIVE_MODEL_COMPARISON.ipynb) for the executed cells, recorded results, comparisons and figures for Benign, DoS, DDoS, Brute Force and Reconnaissance. Run the cells from top to bottom in the project's Python environment. The notebook reads the recorded experiment artifacts rather than inventing performance figures.

The standalone PNG and SVG versions of the figures are in [exploratory_five_class/paper_figures](exploratory_five_class/paper_figures/). The original results, trial records and model artifacts remain in `exploratory_five_class/` for traceability.

From the project root, start Jupyter using:

```sh
backend/.venv/bin/jupyter notebook research/EXPLORATORY_FIVE_MODEL_COMPARISON.ipynb
```

These results are exploratory. Candidate flow labels and feature extraction have not been verified, and all 3,268 test rows share captures with the training set. The inspected test is therefore not an independent capture-level evaluation, and its numbers do not establish performance on new captures. The expanded model also used more training rows than the original. Figures and captions should retain these qualifications when used in a manuscript.
