#!/bin/bash
cd "$(dirname "$0")" || exit 1
if [ ! -x backend/.venv/bin/python ] || [ ! -x macos/FORENXAI.app/Contents/MacOS/FORENXAI ]; then
  echo 'Run 1-SETUP.command first.'
  read -r
  exit 1
fi
open -n macos/FORENXAI.app
