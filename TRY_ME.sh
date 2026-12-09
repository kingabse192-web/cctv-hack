#!/usr/bin/env bash
# AB Search - open dashboard; choose scan type inside the UI.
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
echo "Opening AB Search dashboard..."
echo "Choose scan type inside the UI. No scan runs until you type:"
echo "  i have permission"
echo
echo "Only scan networks and devices you own or are authorized to test."
echo "No passwords are sent, tested, or entered automatically."
echo
python3 -m absearch --web-home --local-subnet --fast --no-bluetooth --no-color --output inventory_reports
