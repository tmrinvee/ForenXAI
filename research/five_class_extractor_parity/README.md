# Five-class Mac feature parity diagnostic

The five-class desktop path exports all 76 model feature names from the Mac Python extractor. To check whether equal names imply equal values, this diagnostic compares that output with the saved, patched Java CICFlowMeter v2 **research candidate** on the same pinned synthetic eight-packet PCAP. The [run record](comparison.json) includes input/output hashes and per-feature disagreement counts. These are two experimental implementations; Java v2 is neither a validated Windows build nor the model's original training extractor.

Both outputs contain two flows, and both unique directed five-tuples matched. **18 of 76 shared features differed on at least one flow**, at relative tolerance 1e-6 and absolute tolerance 1e-9. Differences included directional and overall standard deviations, header lengths, bulk features, TCP initial windows, forward minimum segment size, and active/idle times. See `comparison.json` for the complete list. This sample neither proves which implementation is correct nor estimates the frequency or impact of mismatch on real captures. Equal values for other fields do not validate those fields.

This demonstrates that feature names alone cannot establish common-extractor parity. The five-class desktop PCAP path and its predictions remain unvalidated research outputs. Before interpreting them operationally or as thesis evidence, specify the model's training and runtime feature definitions, validate on packet-level fixtures and representative PCAPs, resolve discrepancies, regenerate appropriate flow data with a common frozen extractor, re-establish trustworthy labels, and evaluate on independently grouped captures.

Reproduce from `backend` with a new output directory:

```sh
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  .venv/bin/python -m research.audit_five_class_mac_parity \
  --output ../research/five_class_extractor_parity_new
```
