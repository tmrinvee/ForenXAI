# FORENXAI for macOS

This separate macOS wrapper displays the local Mac interface in a native window. The Windows version uses the same five-class model in its WPF interface. It is a local development app, not a signed or notarized distributable package.

From the project root, build it using the Apple Command Line Tools:

```sh
./macos/build.sh
open macos/FORENXAI.app
```

The app locates the project relative to `macos/FORENXAI.app`. Keep it there, or supply `FORENXAI_PROJECT_ROOT` when launching from a terminal. It uses `backend/.venv/bin/python` to start `backend/run_backend.py` if nothing responds on `127.0.0.1:8000`. When an existing service identifies itself as FORENXAI with the five-class model and serves `/mac/`, it reuses that service and leaves it running when the window closes. It stops only the backend process that it started. Backend startup output goes to `macos/backend.log`. If another application occupies port 8000 or an older FORENXAI backend is running, stop that process first.

The WebKit window is restricted to the local interface; the file chooser uses the native macOS open panel. The Mac backend uses a bundled Python TCP/UDP flow extractor for PCAP and PCAPNG analysis, followed by multiclass XGBoost classification and TreeSHAP explanations. Non-TCP/UDP and fragmented packets are skipped and counted in the results. The extractor has not been validated against the training-time CICFlowMeter, so model predictions and SHAP explanations must be treated as experimental research outputs. Windows retains its original extractor. Read the main project guide for model and forensic limitations.

Use Reports > Export PDF to save a multiclass case report. In a browser, use the print dialog to save as PDF.
