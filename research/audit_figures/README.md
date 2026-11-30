# TII feature-similarity audit figures

These figures describe the existing provisional comparison of ten locally extracted
TII-SSRC-23 capture tables to the publisher's flow table. They are **not model
performance, accuracy, dataset ground truth, or proof that the extractor is
validated**. In particular, the matching process excluded timestamps, so even a
unique candidate does not confirm capture identity or the correctness of its
label. Information-gathering and audio captures are not in this analysis.

- `01_matching_outcomes`: counts and proportions of local rows with a unique
  candidate on both sides, ambiguous candidates, or no candidate.
- `02_matching_by_capture`: the same status as a within-capture percentage,
  with actual sample counts and unresolved counts. Small captures should not
  be treated as equivalent in evidential strength to larger ones.
- `03_candidate_author_labels`: publisher subtype labels for uniquely matched
  candidates, using only feature similarity. These are not verified local
  ground truth or nine-class model coverage.

Each figure is provided as a 300 dpi PNG and an editable SVG. Both count charts
use logarithmic axes. The source data, procedure, and limitations are documented
in [`../tii_combined_capture_audit/README.md`](../tii_combined_capture_audit/README.md).

Recreate the figures from the repository root:

```sh
MPLCONFIGDIR=/private/tmp/forenxai-mpl backend/.venv/bin/python research/plot_tii_audit.py
```

The plotting script validates the stored audit-summary and candidate-pair
hashes and checks aggregate consistency before writing output; these checks do
not independently verify the study data or labels. Five-model statistical
figures will require actual trained and evaluated nine-class models.
