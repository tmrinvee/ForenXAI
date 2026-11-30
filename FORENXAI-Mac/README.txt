FORENXAI — MAC HANDOVER

This folder contains the Mac interface, Python backend, multiclass model bundle and an unsigned Mac app. It does not contain your previous cases, logs, datasets or Python virtual environment.

FIRST TIME (internet required)
1. Install Python 3.12 (https://www.python.org/downloads/) and Apple Command Line Tools. If needed, run xcode-select --install in Terminal.
2. Open 1-SETUP.command. It creates a new Python environment on this Mac, installs dependencies and builds the Mac app for this computer.
3. Open 2-START.command. Later, use this file or macos/FORENXAI.app to start the software.
4. In FORENXAI, select Evidence, choose a PCAP or PCAPNG file and start the multiclass analysis. Open Reports and choose Export PDF to save the case report. In a browser, use the print dialog to save as PDF.

If macOS blocks an unsigned script or app, use Finder's Control-click > Open and follow the system prompts. The app is not signed or notarized. If installation reports a missing libomp library, install the OpenMP runtime (for example, using Homebrew: brew install libomp), then rerun setup. Setup downloads packages and can take time.

Setup specifically requires Python 3.12, even if your system's python3 points to a newer Homebrew version. It also checks common Python.org and Conda installation paths when launched from Finder. For a Python 3.12 installation elsewhere, run in Terminal: FORENXAI_PYTHON312=/full/path/to/python3.12 ./1-SETUP.command

The app uses local port 8000. Stop an older FORENXAI backend or another service using that port before launching. Keep the folder together and in a writable location; case data and logs are written inside it by default. macos/backend.log contains app startup output.

IMPORTANT: The Mac extractor handles TCP/UDP packets; fragmented and other packets are skipped and counted. Its feature calculations have not been validated against the training-time extractor. All predictions and SHAP explanations are experimental research outputs, not verified forensic conclusions. SHAP explains the multiclass model. Packet links are candidate associations. Large-capture performance has not been established.

Optional local Qwen narration is not included. The application uses its deterministic fallback when the model is unavailable.

FIVE-CLASS RESEARCH MODEL
The application uses the exploratory five-class adaptive XGBoost model: Benign, DoS, DDoS, Brute Force and Reconnaissance. It uses its saved median imputer and scaler; missing required flow columns stop the analysis. The saved case identifies the model and its artifact hashes. Labels and extraction semantics are not verified; the exploratory performance figures cannot establish performance on independent captures. Matching feature names do not establish parity with the training extractor. Results require investigator review.

Recommendations and investigation:
Reports include candidate-flow references, suggested investigator actions, NIST/MITRE links, priority explanations, and saved investigator decisions. Packet links are candidate matches and require verification. The default recommendations use a curated lookup; optional local RAG requires the Qwen runtime/model and FORENXAI_RAG_ENABLED=1. All supported threat classes have at least one class-related source, although some references cover only a narrow example and require expert review. Generated text must be reviewed. Suricata can also provide signature alerts using a separately installed engine and rules. See the optional Suricata section below for setup and verification limits. The five-class model is exploratory and does not yet satisfy the selected-dataset validation protocol.

SURICATA SIGNATURE DETECTION
Suricata 8.0.7 and a rule file must be installed separately. When /opt/homebrew/bin/suricata and /opt/homebrew/var/lib/suricata/rules/suricata.rules exist, signature detection is enabled automatically. Otherwise launch with FORENXAI_SURICATA_ENABLED=1 and absolute FORENXAI_SURICATA_EXECUTABLE and FORENXAI_SURICATA_RULES paths. Set FORENXAI_SURICATA_ENABLED=0 to disable it. The case report includes alert details and a rule-file hash. Alerts are leads for review, not verified attacks. The scan uses an evidence copy with a 60-second time limit. Unavailable or failed analysis is not a clean scan. The real engine was checked with a synthetic PCAP; results depend on the configured rule set.
