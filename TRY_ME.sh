#!/usr/bin/env bash
# AB Search - open dashboard + start real Fast scan.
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

if [ "${1:-}" = "message" ]; then
  echo
  echo "AB Search shared messages on this Wi-Fi/LAN."
  echo "Only share on a trusted authorized network; no physical device control."
  python3 -m absearch --web-home --web-lan --no-bluetooth --no-color --output inventory_reports
  exit 0
fi

if [ "${1:-}" = "listen" ]; then
  echo
  echo "AB Search LAN message listener."
  echo "Only AB Search users on this Wi-Fi/LAN can send; no physical device control."
  python3 -m absearch --listen-messages
  exit 0
fi

echo
echo "Opening AB Search dashboard..."
echo "Starting a real Fast scan, then listing + identifying connected devices..."
echo
echo "Only scan networks and devices you own or are authorized to test."
echo "No passwords are sent, tested, or entered automatically."
echo "'i have permission' is requested only for router login help."
echo
python3 -m absearch --web-home --autoscan --local-subnet --fast --no-bluetooth --no-color --output inventory_reports
