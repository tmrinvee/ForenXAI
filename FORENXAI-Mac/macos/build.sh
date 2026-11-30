#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
APP_DIR="$SCRIPT_DIR/FORENXAI.app"
mkdir -p "$APP_DIR/Contents/MacOS"
cp "$SCRIPT_DIR/Info.plist" "$APP_DIR/Contents/Info.plist"
clang -fobjc-arc "$SCRIPT_DIR/FORENXAI.m" -o "$APP_DIR/Contents/MacOS/FORENXAI" -framework AppKit -framework WebKit
printf 'Built %s\n' "$APP_DIR"
