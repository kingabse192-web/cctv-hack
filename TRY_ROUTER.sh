#!/usr/bin/env bash
# AB Search - scan only your router/gateway; login stays manual.
set -e
cd "$(dirname "$0")"
if [ -f .venv/bin/activate ]; then
  echo "Activating local virtual environment..."
  source .venv/bin/activate
fi
if ! python3 -c 'import absearch' 2>/dev/null; then
  echo "Installing AB Search locally (first run only)..."
  python3 -m pip install -e . --quiet
fi
echo
echo "Router scan + manual login help"
echo "Only type 'i have permission' if you own it or are authorized."
echo
python3 -m absearch --router --fast
