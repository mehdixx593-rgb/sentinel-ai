#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python sentinel.py init
printf '\nInstalled. Start a foreground test with:\n  ./bin/sentinel-live monitor\n'
printf 'For user-level autostart, move this directory to ~/sentinel-ai-live and run ./install-user-service.sh\n'
