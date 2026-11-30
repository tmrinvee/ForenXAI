# FORENXAI

**Dataset scope:** The approved study sources are TII-SSRC-23, UWF-ZeekData24, TON_IoT, NetsLab-5GORAN-IDD v2, Unraveled and HIKARI-2021. The desktop's five-class model is exploratory, trained on a TII-only candidate subset with unverified labels; it is not a validated model for the complete approved-source protocol. See [the five-class readiness audit](research/FIVE_CLASS_READINESS_UPDATE.md).


FORENXAI is a Windows and macOS application for post-incident network forensic analysis. It accepts PCAP/PCAPNG evidence, extracts flow-level features, classifies network traffic with a multiclass XGBoost model, explains model decisions with TreeSHAP, provides cited investigator guidance, supports investigator review, and produces case reports. Optional local Qwen can generate source-grounded suggestions when explicitly enabled and installed.

New desktop analyses use multiclass XGBoost classification and TreeSHAP explanations. Model output is a predicted traffic class, not independently confirmed ground truth. Assess multiclass performance using appropriate multiclass evaluation results; performance from a different model or task does not establish this model's performance.

## Multiclass research materials

The [five-class exploratory notebook](research/EXPLORATORY_FIVE_MODEL_COMPARISON.ipynb) contains five model comparisons, tuning and TreeSHAP figures. Its labels and extractor are unverified, and captures overlap across splits; these statistics are not independent performance evidence.

Both handover folders use the five-class model for new analyses: Benign, DoS, DDoS, Brute Force and Reconnaissance. The selected model uses its saved 76-feature imputer and scaler. Missing columns fail closed, but matching column names do not validate extractor semantics. Close an older running backend before launching the updated application. Windows execution and cross-platform parity remain untested.

## macOS application

A separate macOS interface is available without replacing the Windows app. With
Python 3.12, the backend dependencies, and Apple Command Line Tools installed,
run from the project directory:

```sh
python3.12 -m venv backend/.venv
backend/.venv/bin/python -m pip install -r backend/requirements.txt
./macos/build.sh
open macos/FORENXAI.app
```

If `backend/.venv` is already installed, you can skip the first two commands.
Keep the app in the project's `macos` directory so it can find the backend.
Alternatively, start the backend and open `http://127.0.0.1:8000/mac/` in a
browser. See [macos/README.md](macos/README.md) for details.

The Mac application can acquire PCAP/PCAPNG evidence and run analysis using a bundled experimental Python flow extractor. It processes TCP/UDP packets, records how many fragmented and other packets it skips, and generates model results, SHAP explanations and reports. Its feature calculations have not been validated against the models’ training-time extractor. Treat all predictions and explanations as experimental research outputs. The Windows application retains its original CICFlowMeter integration.

## Architecture

```text
PCAP / PCAPNG
      |
      v
Flow feature extraction (Windows: CICFlowMeter; Mac: Python extractor)
      |
      v
XGBoost
      |
      v
Predicted Class
      |
      v
TreeSHAP
      |
      +------------------------+
      |                        |
      v                        v
SHAP Contributors        Deterministic Recommendations
      |
      v
Qwen 2.5 3B GGUF
      |
      v
Grounded Human-Readable Explanation
      |
      v
Windows WPF or macOS interface
```

The main responsibilities are separated as follows:

- **C# WPF frontend**: evidence selection, case navigation, dashboards, XAI display, investigator review, and reports.
- **macOS interface**: evidence selection, case navigation, dashboards, XAI display, investigator review, and reports.
- **Python FastAPI backend**: PCAP processing, platform-specific flow extraction, multiclass XGBoost inference, SHAP explanations, recommendations, optional Qwen narration, review storage, and reporting.
- **XGBoost** performs the classification.
- **TreeSHAP** calculates the numerical feature contributions.
- **Qwen** only rewrites existing evidence into readable prose. It does not classify traffic.
- **Recommendations** use a small curated NIST/MITRE reference index and deterministic fallback. Optional local retrieval-augmented suggestions can be enabled with `FORENXAI_RAG_ENABLED=1` when the local Qwen runtime and model are installed. Citation IDs are checked, but generated statements require investigator review. Each five-class label has at least one class-related source; some sources cover only an example within a broad class, not a complete or confirmed finding. Suricata 8.0.7 can provide separate signature alerts with a configured rule file; see the platform README for setup. See `research/APP_REQUIREMENTS_STATUS.md` for limitations and opt-in instructions.

---

# 1. System Requirements

The following requirements apply to **64-bit Windows**. For the macOS setup see the section above and [macos/README.md](macos/README.md).

## Required Software

Install the following before setting up the project:

1. **Git**
2. **Python 3.12**
3. **pip**
4. **Python virtual environment support (`venv`)**
5. **.NET SDK 10**
6. **Java JDK 8**
7. **Apache Maven 3.9.x**
8. **Wireshark**
9. **Npcap**
10. **CICFlowMeter v4**
11. **Qwen 2.5 3B GGUF model** (optional, for local narration)
12. **FORENXAI XGBoost model bundle**

The original documented Windows configuration was:

```text
Windows 10/11 64-bit
Java: 1.8.0_202
Maven: 3.9.16
.NET target: net10.0-windows
Qwen model: qwen2.5-3b-q4.gguf
```

Install backend dependencies from `backend/requirements.txt`. These versions
were exercised in the development environment; a fresh Windows installation
and complete PCAP workflow still need to be verified.

The desktop multiclass bundle records scikit-learn 1.9.0 and XGBoost 3.2.0. Model smoke tests do not establish extractor compatibility or external performance.

---

# 2. Required Project Files

After cloning the repository, the important structure should look similar to this:

```text
Forenxai/
├── frontend/
│   └── FORENXAI.Desktop/
│       ├── Views/
│       ├── Services/
│       ├── Models/
│       └── FORENXAI.Desktop.csproj
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── services/
│   │   ├── analysis/
│   │   ├── models/
│   │   └── utils/
│   │
│   ├── models/
│   │   ├── forenxai/
│   │   │   └── exploratory_five_class/
│   │   │       ├── selected.joblib
│   │   │       └── preprocessor.joblib
│   │   │
│   │   └── llm/
│   │       └── qwen2.5-3b-q4.gguf
│   │
│   ├── cases/
│   ├── requirements.txt
│   ├── run_backend.py
│   └── FORENXAI.Backend.spec
```

## Important

The Qwen model is approximately 1.8 GB and should **not** be committed directly to GitHub.

Place it manually at:

```text
backend\models\llm\qwen2.5-3b-q4.gguf
```

The XGBoost model and its preprocessor must remain together. The backend checks their pinned SHA-256 hashes and validates their feature and class schemas before use.

---

# 3. Clone the Repository

Open PowerShell and run:

```powershell
git clone <YOUR-GITHUB-REPOSITORY-URL>
```

Then enter the project:

```powershell
cd "<PATH-TO-YOUR-CLONED-REPOSITORY>\Forenxai"
```

Example:

```powershell
cd "C:\Users\<USERNAME>\Documents\Forenxai"
```

---

# 4. Backend Setup

## Step 1 - Open the backend folder

```powershell
cd "<PROJECT-ROOT>\backend"
```

## Step 2 - Create a virtual environment

```powershell
python -m venv .venv
```

## Step 3 - Activate the virtual environment

```powershell
.venv\Scripts\activate
```

After activation, PowerShell should show something similar to:

```text
(.venv) PS C:\...\backend>
```

## Step 4 - Upgrade pip

```powershell
python -m pip install --upgrade pip
```

## Step 5 - Install Python dependencies

```powershell
pip install -r requirements.txt
```

For optional local Qwen narration, install the additional dependency:

```powershell
python -m pip install -r requirements-narration.txt
```

This package may need a compiler or a compatible prebuilt wheel. The backend
can start without it; local narration also requires the GGUF model file below.
Verify the optional package with:

```powershell
python -c "import llama_cpp; print('llama-cpp-python OK'); print(llama_cpp.__version__)"
```

You should see:

```text
llama-cpp-python OK
```

---

# 5. Install the Local Qwen Model

Obtain:

```text
qwen2.5-3b-q4.gguf
```

Create the model directory if it does not already exist:

```powershell
New-Item -ItemType Directory -Force ".\models\llm"
```

Place the GGUF file at:

```text
backend\models\llm\qwen2.5-3b-q4.gguf
```

Verify:

```powershell
Test-Path ".\models\llm\qwen2.5-3b-q4.gguf"
```

Expected output:

```text
True
```

---

# 6. Verify the XGBoost Model Bundle

The following files are required:

```text
backend\models\forenxai\exploratory_five_class\selected.joblib
backend\models\forenxai\exploratory_five_class\preprocessor.joblib
```

Check them:

```powershell
Get-ChildItem ".\models\forenxai\exploratory_five_class"
```

The backend verifies model artifacts before loading them.

If the backend reports a missing artifact or SHA-256 mismatch, restore the exact model and preprocessor from a trusted copy of the matching release. The expected hashes are pinned in `app/services/five_class_bundle.py`; a different model requires a separately verified integration.

To calculate a SHA-256 hash:

```powershell
(Get-FileHash ".\models\forenxai\exploratory_five_class\selected.joblib" -Algorithm SHA256).Hash
```

To check the file size:

```powershell
(Get-Item ".\models\forenxai\exploratory_five_class\selected.joblib").Length
```

---

# 7. Install Java JDK 8

CICFlowMeter requires Java.

Install a **64-bit JDK 8**.

Verify:

```powershell
java -version
```

and:

```powershell
javac -version
```

The tested setup uses:

```text
Java 1.8.0_202
```

A JDK is required, not only a JRE.

---

# 8. Install Apache Maven

The tested setup uses:

```text
Apache Maven 3.9.16
```

The current FORENXAI CICFlowMeter integration expects Maven at:

```text
C:\Tools\apache-maven-3.9.16-bin\apache-maven-3.9.16\bin\mvn.cmd
```

Create:

```text
C:\Tools\
```

and extract Maven so that this file exists:

```powershell
Test-Path "C:\Tools\apache-maven-3.9.16-bin\apache-maven-3.9.16\bin\mvn.cmd"
```

Expected:

```text
True
```

Verify Maven:

```powershell
& "C:\Tools\apache-maven-3.9.16-bin\apache-maven-3.9.16\bin\mvn.cmd" -version
```

---

# 9. Install Wireshark and Npcap

Install Wireshark with Npcap support.

FORENXAI currently expects `editcap.exe` at:

```text
C:\Program Files\Wireshark\editcap.exe
```

Verify:

```powershell
Test-Path "C:\Program Files\Wireshark\editcap.exe"
```

Expected:

```text
True
```

Npcap should provide its native files under:

```text
C:\Windows\System32\Npcap
```

Verify:

```powershell
Test-Path "C:\Windows\System32\Npcap"
```

---

# 10. Install CICFlowMeter

By default, the backend expects CICFlowMeter at:

```text
C:\Tools\CICFlowMeter\CICFlowMeter-master
```

If your Windows installation uses different locations, set the following
environment variables in the process that starts FORENXAI. For example:

```powershell
$env:FORENXAI_CICFLOWMETER_ROOT = 'D:\Tools\CICFlowMeter'
$env:FORENXAI_MAVEN_EXECUTABLE = 'D:\Tools\apache-maven\bin\mvn.cmd'
$env:FORENXAI_EDITCAP_EXECUTABLE = 'C:\Program Files\Wireshark\editcap.exe'
```

The primary jNetPcap directory defaults to
`<CICFlowMeter root>\jnetpcap\win\jnetpcap-1.4.r1425`. If needed, set
`FORENXAI_JNETPCAP_NATIVE_DIR` to the directory containing `jnetpcap.dll`.
The optional `FORENXAI_INSTALLED_NATIVE_DIR` and `FORENXAI_NPCAP_NATIVE_DIR`
variables override the other native-library search directories. Restart the
backend after changing these settings. The configured CICFlowMeter installation
must support the command and native-library workflow described below; changing
paths does not validate its extracted feature semantics.

The directory must contain:

```text
pom.xml
```

Verify:

```powershell
Test-Path "C:\Tools\CICFlowMeter\CICFlowMeter-master\pom.xml"
```

Expected:

```text
True
```

The jNetPcap native library is currently expected at:

```text
C:\Tools\CICFlowMeter\CICFlowMeter-master\jnetpcap\win\jnetpcap-1.4.r1425
```

Verify:

```powershell
Test-Path "C:\Tools\CICFlowMeter\CICFlowMeter-master\jnetpcap\win\jnetpcap-1.4.r1425\jnetpcap.dll"
```

A second native directory used by the tested environment is:

```text
C:\Tools\CICFlowMeter\installed\CICFlowMeter-4.0\lib\native
```

The current backend builds the Java native search path using these locations together with Npcap.

---

# 11. CICFlowMeter Known Behavior

The tested CICFlowMeter/jNetPcap build may print:

```text
java.lang.NullPointerException
at org.jnetpcap.nio.DisposableGC...
```

and Maven may finish with:

```text
BUILD FAILURE
```

after creating a CSV. A non-empty CSV alone does not prove that all flows were
extracted. FORENXAI therefore stops the analysis if Maven reports a non-zero
exit code, even when a CSV is present. Resolve the CICFlowMeter/jNetPcap error
and rerun the analysis; do not use the partial CSV as a completed result.

---

# 12. Frontend Setup

Open another PowerShell window.

Navigate to:

```powershell
cd "<PROJECT-ROOT>\frontend\FORENXAI.Desktop"
```

Check .NET:

```powershell
dotnet --version
```

The project currently targets:

```text
net10.0-windows
```

Restore dependencies:

```powershell
dotnet restore
```

Build:

```powershell
dotnet build
```

Expected:

```text
Build succeeded.
```

---

# 13. Run FORENXAI

FORENXAI runs as two local processes during development:

```text
Python FastAPI backend
+
C# WPF frontend
```

On Windows, the desktop application can start the backend automatically when
`backend\.venv\Scripts\python.exe` exists and the dependencies have been
installed. It also supports a packaged `FORENXAI.Backend.exe` or the
`FORENXAI_BACKEND_EXE` environment variable. A backend started by the desktop
application is stopped when the application exits; an already running backend
is left running. If the backend is slow to start or exits, check its startup
error and follow the manual steps below for more detailed console output.

## Terminal 1 - Start the Python backend

Open PowerShell:

```powershell
cd "<PROJECT-ROOT>\backend"
```

Activate the environment:

```powershell
.venv\Scripts\activate
```

Run:

```powershell
python run_backend.py
```

Expected output:

```text
========================================
FORENXAI Backend Starting...
Address: http://127.0.0.1:8000
========================================
```

Leave this terminal open.

---

## Terminal 2 - Test Backend Health

Open another PowerShell:

```powershell
Invoke-RestMethod `
    -Uri "http://127.0.0.1:8000/health" `
    -Method GET
```

The backend should report a healthy status.

You can also open:

```text
http://127.0.0.1:8000/docs
```

in a browser to view the FastAPI API documentation.

---

## Terminal 3 - Start the WPF Desktop Application

Open another PowerShell:

```powershell
cd "<PROJECT-ROOT>\frontend\FORENXAI.Desktop"
```

Run:

```powershell
dotnet run
```

The FORENXAI desktop application should open.

---

# 14. Basic Investigation Workflow

After both backend and frontend are running:

1. Open FORENXAI.
2. Go to the evidence section.
3. Select a `.pcap` or `.pcapng` file.
4. Start the analysis.
5. FORENXAI creates a case ID similar to:

```text
FX-20260919-014919
```

6. The backend performs:
   - SHA-256 evidence hashing
   - packet extraction
   - traffic summary generation
   - flow construction
   - CICFlowMeter feature extraction
   - XGBoost classification
   - deterministic recommendations
   - TreeSHAP explanation generation
   - `analysis.json` generation
7. Open the XAI page.
8. Select a detected threat flow.
9. FORENXAI displays:
   - predicted class
   - confidence
   - deterministic SHAP explanation
   - SHAP contributors
   - local Qwen explanation
   - recommended actions
   - investigator review controls
10. Save an investigator review if required.
11. Open the reports section to inspect or export the multiclass case report. On Windows, PDF and JSON exports are available. On macOS, choose **Export PDF**; in a browser, use the print dialog to save the report as a PDF.

---

# 15. Qwen Narration

Qwen narration is generated **on demand** for the selected flow.

FORENXAI does not run Qwen for every flow during the initial PCAP analysis.

This keeps the initial analysis faster.

The flow is:

```text
Initial Analysis
    |
    +--> XGBoost
    +--> SHAP
    +--> analysis.json

Investigator selects a flow
    |
    v
GET /analysis/{case_id}/narration/{flow_index}
    |
    v
Qwen 2.5 3B
    |
    v
Grounded explanation displayed in WPF
```

The first narration request can be slower because the GGUF model must be loaded into memory.

Subsequent requests normally reuse the loaded model.

---

# 16. Investigator Reviews

Investigator reviews are stored under:

```text
backend\cases\<CASE-ID>\reviews\investigator_reviews.json
```

Supported decisions are:

```text
Confirmed
Rejected
Inconclusive
```

---

# 17. Case Files

FORENXAI stores development case output under:

```text
backend\cases\
```

Each case receives its own directory.

Example:

```text
backend\cases\FX-20260919-014919\
```

Generated artifacts may include:

```text
evidence\
flows\
reviews\
analysis.json
```

Reports are also generated from the case data.

---

# 18. Common Troubleshooting

## Port 8000 is already in use

Error:

```text
[WinError 10048]
```

Check:

```powershell
netstat -ano | findstr :8000
```

Stop the stale process:

```powershell
Stop-Process -Id <PID> -Force
```

Then restart:

```powershell
python run_backend.py
```

---

## Model artifact size or hash mismatch

Example:

```text
Model artifact size mismatch
```

This means the current file does not match `manifest.json`.

Do not bypass the check.

Confirm the model was intentionally changed, calculate its correct size/hash, verify bundle compatibility, and then update the manifest.

---

## Qwen model not found

Check:

```powershell
Test-Path ".\models\llm\qwen2.5-3b-q4.gguf"
```

The file must be located at:

```text
backend\models\llm\qwen2.5-3b-q4.gguf
```

---

## `llama_cpp` cannot be imported

Activate the backend virtual environment:

```powershell
.venv\Scripts\activate
```

Then install the tested CPU wheel:

```powershell
python -m pip install llama-cpp-python `
    --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu
```

---

## CICFlowMeter cannot start

Check:

```powershell
java -version
javac -version
```

Then verify:

```powershell
Test-Path "C:\Tools\apache-maven-3.9.16-bin\apache-maven-3.9.16\bin\mvn.cmd"
Test-Path "C:\Tools\CICFlowMeter\CICFlowMeter-master\pom.xml"
Test-Path "C:\Tools\CICFlowMeter\CICFlowMeter-master\jnetpcap\win\jnetpcap-1.4.r1425\jnetpcap.dll"
```

---

## WPF build says the EXE is locked

Close FORENXAI or run:

```powershell
Get-Process FORENXAI.Desktop -ErrorAction SilentlyContinue |
    Stop-Process -Force
```

Then rebuild:

```powershell
dotnet build
```

---

# 19. GitHub / `.gitignore` Recommendations

Do not commit runtime data, temporary build output, the Python virtual environment, or the large GGUF model.

Recommended `.gitignore` entries:

```gitignore
# Python
backend/.venv/
__pycache__/
*.pyc

# Runtime cases
backend/cases/

# PyInstaller
backend/build/
backend/dist/

# Large local LLM
backend/models/llm/*.gguf

# .NET
frontend/FORENXAI.Desktop/bin/
frontend/FORENXAI.Desktop/obj/

# IDE
.vscode/
.vs/
```

The Qwen model should be distributed separately and copied into:

```text
backend\models\llm\
```

after cloning.

---

# 20. Development Status

The normal development workflow is currently functional:

```text
PCAP/PCAPNG
→ CICFlowMeter
→ XGBoost
→ SHAP
→ Recommendations
→ Qwen narration
→ Investigator Review
→ Reports
→ WPF UI
```

Standalone packaging is still being finalized.

At present, CICFlowMeter, Java, Maven, Wireshark/editcap, Npcap, and the local GGUF model are external runtime dependencies.

Do not assume the repository is fully portable to another Windows computer until the standalone deployment phase has been completed and tested.

---

# 21. Quick Start Summary

After completing the one-time setup:

## Start Backend

```powershell
cd "<PROJECT-ROOT>\backend"
.venv\Scripts\activate
python run_backend.py
```

## Start Frontend

In another terminal:

```powershell
cd "<PROJECT-ROOT>\frontend\FORENXAI.Desktop"
dotnet run
```

## Verify Backend

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

Then use the FORENXAI desktop interface to select and analyze a PCAP/PCAPNG file.

---

# 22. Security and Forensic Integrity Notes

- Original evidence should not be manually modified after acquisition.
- FORENXAI calculates SHA-256 hashes for evidence.
- Model artifacts are verified against `manifest.json`.
- Do not disable model integrity verification.
- Qwen does not determine the attack class.
- XGBoost provides the classification.
- TreeSHAP provides the numerical explanation.
- Qwen only converts supplied model evidence into readable text.
- Investigator review remains a human decision.
- AI output should be treated as an analytical finding, not automatically as ground truth.

---

# FORENXAI

**Explainable AI-Driven Network Forensics**

Current stack:

```text
C# WPF
FastAPI
Python
CICFlowMeter
XGBoost
TreeSHAP
Qwen 2.5 3B GGUF
```

## Incident candidates and review

The Investigation workspace groups threat predictions and uncertain findings by source host and flow timestamp. Each candidate shows a timeline and can be opened for flow-level review. A five-minute maximum group duration and a two-minute maximum gap limit chaining. Missing or ambiguous timestamps are kept separate. Priority is a fixed triage heuristic; low confidence, a small class-score margin, or incomplete metadata flags a finding for review, including a predicted benign flow. These scores and thresholds are not calibrated or validated guarantees.

Packet numbers shown alongside timeline events are **candidate references** based on a bidirectional IP address, port and protocol tuple. A tuple can be reused across multiple flows, so these links must be checked against the original capture. Timestamps are shown as exported and may lack timezone information. Candidates do not establish a confirmed attack, successful compromise, or causal sequence. Existing cases are reconstructed when opened; newly analyzed cases save the incident analysis alongside the original findings. The PDF includes incident candidates and their timeline.

The grouping comparison tool and its ground-truth requirements are described in [backend/research/README.md](backend/research/README.md). It does not replace a researcher-led dataset and investigator evaluation.

### Checking a packet candidate

For newly analyzed captures, FORENXAI stores a SHA-256 digest of each captured packet's original bytes. In the incident timeline, select a flow and use **Verify first candidate packet**. Verification rereads the original evidence, compares the case capture digest and the selected packet ordinal and byte digest, and checks that the evidence did not change during verification. Analysis also rechecks the capture hash after extraction. Older cases lack packet-byte hashes and show verification unavailable unless reanalyzed. This validates identity of a captured record; the tuple-based association to a CICFlowMeter ML flow remains unverified. PCAP and PCAPNG fixtures and API tests exercise the identity check, but this has not been validated against all capture formats or exporters.
