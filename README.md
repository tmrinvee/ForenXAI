# FORENXAI

FORENXAI is a desktop research application for analyzing PCAP and PCAPNG network captures. It extracts flow features, classifies traffic with a five-class XGBoost model, explains predictions with TreeSHAP, and provides investigator recommendations and case reports.

## Start the application

Use the handover package for your operating system and follow its setup guide:

- **Windows:** See [`FORENXAI-Windows/README.txt`](FORENXAI-Windows/README.txt). Install Python 3.12 and the separately required CICFlowMeter, jNetPcap, Java 8, Maven, Wireshark and Npcap. Run `1-SETUP.cmd`, `2-SETUP-EXTRACTOR.cmd`, then `3-START.cmd`.
- **macOS:** See [`FORENXAI-Mac/README.txt`](FORENXAI-Mac/README.txt). Install Python 3.12 and Apple Command Line Tools, then run `1-SETUP.command` and `2-START.command`.

Keep each handover folder together and in a writable location. The application uses local port 8000; stop an older FORENXAI backend before launching another instance.

## Analysis workflow

1. Select a PCAP or PCAPNG file in the Evidence view.
2. Start forensic analysis and monitor its progress. You can cancel an active analysis from the progress window's close button.
3. Review predicted classes, TreeSHAP explanations and recommendations.
4. Record investigator decisions and review the case report. Export options vary by platform.

## Research status

The five-class model predicts **Benign, DoS, DDoS, Brute Force** and **Reconnaissance**. It is exploratory: label quality and feature-extractor compatibility have not been verified, and current evaluation results do not establish independent performance. Treat predictions and explanations as research outputs for investigator review, not confirmed forensic conclusions.

See [`research/DATASET_SCOPE.md`](research/DATASET_SCOPE.md) for study sources and [`research/FIVE_CLASS_READINESS_UPDATE.md`](research/FIVE_CLASS_READINESS_UPDATE.md) for model limitations and readiness status.

## Repository layout

- `backend/` - FastAPI service, analysis logic and model artifacts
- `frontend/` - WPF desktop application source
- `FORENXAI-Windows/` and `FORENXAI-Mac/` - platform handover packages
- `datasets/` and `research/` - retained datasets, audits and research materials

For developer setup and architecture notes, see [`README_FORENXAI.md`](README_FORENXAI.md). The project handover overview is in [`START-HERE.md`](START-HERE.md).
