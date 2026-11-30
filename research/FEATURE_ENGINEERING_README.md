# Feature-engineering work

Open `research/FEATURE_ENGINEERING.ipynb` in the original project. Its six
code cells have saved outputs, including four PNG/SVG figures in
`research/feature_figures/`. The notebook reruns from the saved diagnostic
reports and does not train models or modify the application. Required Python
packages are available in the project's backend environment.

## Current results

- `TII_PROTOTYPE_FEATURE_AUDIT.json`: 12 TII prototype-extracted capture
  tables, 1,175,543 flow rows and 76 provisional numeric feature names. Flow
  Bytes/s contains 1,819 missing and 15 infinite values; Flow Packets/s
  contains 1,834 infinite values. No malformed numeric values were observed.
  Seven fields were constant across finite values in this specific, unsplit
  corpus. The audit excludes identifiers and label columns from the candidates
  but does not establish that all other fields are leakage-free.
- On a synthetic ten-flow capture, the Mac extractor and the unvalidated Java
  prototype differ in 17 of 72 shared features. A research-only calculation
  translating the two directional packet-length standard deviations to sample
  convention changes that figure from 17 to 15; it does not change the app or
  establish that the Java calculation is correct in general.
- The selected NetsLab capture has Linux cooked framing and substantial SCTP
  and possible GTP traffic. Packet counts and coverage limits are documented
  in `NETSLAB_FEATURE_COVERAGE_AUDIT.md`.

These are descriptive data and implementation diagnostics, not ground truth,
model metrics or proof of platform parity. Missing values and constant fields
must be reviewed after capture-separated splits and training-only analysis;
the audit does not remove features or fit imputation/scaling on unsplit data.
The existing research runner fits median imputation and standardization from
training data once an independently reviewed five-class manifest is available.

Rebuild the notebook and refresh figures from the project root:

```sh
IPYTHONDIR=/private/tmp/forenxai-ipython MPLCONFIGDIR=/private/tmp/forenxai-mpl \
  backend/.venv/bin/python research/build_feature_engineering_notebook.py
```

See `backend/research/FLOW_FEATURE_AUDIT.md` for how to reproduce the streamed
TII audit and `extractor_parity_sample/README.md` for the feature-comparison
method and limitations.
