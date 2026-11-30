#!/bin/bash
set -e
cd "$(dirname "$0")"
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
finish() { status=$?; echo; if [ "$status" -ne 0 ]; then echo "Setup did not finish. Read the error above and the README."; fi; echo 'Press Return to close.'; read -r || true; }
trap finish EXIT
python312="${FORENXAI_PYTHON312:-}"
if [ -z "$python312" ]; then
  python312="$(command -v python3.12 || true)"
fi
# Finder launches scripts with a restricted PATH. Look in common locations for
# an existing Python 3.12 rather than using whichever version `python3` points to.
if [ -z "$python312" ]; then
  for candidate in "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12" \
      "/opt/anaconda3/bin/python3.12" "$HOME/opt/anaconda3/bin/python3.12" \
      "$HOME/miniforge3/bin/python3.12"; do
    if [ -x "$candidate" ]; then python312="$candidate"; break; fi
  done
fi
if [ -z "$python312" ] || ! "$python312" -c 'import sys; assert sys.version_info[:2] == (3, 12)' >/dev/null 2>&1; then
  echo 'Python 3.12 was not found. Install Python 3.12, then run setup again.'
  echo 'If installed elsewhere, set FORENXAI_PYTHON312 to its full path before launching setup.'
  exit 1
fi
if ! command -v clang >/dev/null 2>&1; then
  echo 'Apple Command Line Tools are required. Run xcode-select --install, then run setup again.'
  exit 1
fi
echo "Using Python 3.12: $python312"
"$python312" -m venv backend/.venv
backend/.venv/bin/python -m pip install -r backend/requirements.txt
if ! backend/.venv/bin/python -c 'import fastapi, uvicorn, numpy, pandas, sklearn, xgboost, shap, scapy'; then
  echo 'Dependency imports failed. On some Macs XGBoost requires libomp; see README.'
  exit 1
fi
./macos/build.sh
echo 'Setup complete. Open 2-START.command to run FORENXAI.'
