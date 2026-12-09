#!/usr/bin/env bash
# AB Search - real local-network scan launcher (Linux / WSL / macOS)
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

choice="${1:-}"
if [ -z "$choice" ]; then
  echo
  echo "AB SEARCH - choose what to do"
  echo "  1. Fast scan - find devices + open dashboard"
  echo "  2. Router - scan only router + MANUAL login help"
  echo "  3. Camera - deep scan + camera ports + dashboard"
  echo "  4. Quit"
  echo
  read -r -p "Choose 1-4 [1]: " choice
  choice="${choice:-1}"
fi

case "$choice" in
  1|scan|fast)
    echo
    echo "Scanning YOUR real local network (authorized use only)..."
    echo "Open this address in your browser: http://127.0.0.1:8765/"
    echo "Press Ctrl+C in this window to stop."
    echo
    python3 -m absearch --local-subnet --yes --fast --web
    ;;
  2|router)
    echo
    echo "Router scan + manual login help"
    echo "Only type 'i have permission' if you own it or are authorized."
    echo
    python3 -m absearch --router --fast
    ;;
  3|deep|camera)
    echo
    echo "Deep scan + camera checks + dashboard..."
    echo "Open this address in your browser: http://127.0.0.1:8765/"
    echo
    python3 -m absearch --local-subnet --yes --fast --deep --camera-ports --web
    ;;
  4|q|quit|exit)
    exit 0
    ;;
  *)
    echo "Invalid choice."
    exit 1
    ;;
esac
