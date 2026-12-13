#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
EXPECTED="$HOME/sentinel-ai-live"
if [[ "$ROOT" != "$EXPECTED" ]]; then
  echo "Move this project to $EXPECTED first, then run this script again." >&2
  exit 1
fi
mkdir -p "$HOME/.config/systemd/user"
cp "$ROOT/systemd/sentinel-ai.service" "$HOME/.config/systemd/user/sentinel-ai.service"
systemctl --user daemon-reload
systemctl --user enable --now sentinel-ai.service
systemctl --user --no-pager status sentinel-ai.service
