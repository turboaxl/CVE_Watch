#!/usr/bin/env bash
# Starts CVE Watch: prepares the Python environment if needed, then runs the application.
# On startup, CVEs are refreshed if the database is older than today.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null; then
  echo "Python 3 not found. Install it (e.g. sudo apt install python3 python3-venv)." >&2
  exit 1
fi
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then
  echo "Python 3.9 or newer is required (current version: $(python3 -V))." >&2
  exit 1
fi

# (Re)installs dependencies on first run, if requirements.txt changed,
# or if a previous install failed (the marker is only written on success).
if [ ! -f .venv/.installed ] || [ requirements.txt -nt .venv/.installed ]; then
  if [ ! -x .venv/bin/python ]; then
    rm -rf .venv
    if ! python3 -m venv .venv; then
      echo "Could not create the virtual environment." >&2
      echo "On Debian / Ubuntu: sudo apt install python3-venv" >&2
      rm -rf .venv
      exit 1
    fi
  fi
  echo "Installing dependencies…"
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r requirements.txt
  touch .venv/.installed
fi

echo "→ http://${VEILLE_HOST:-127.0.0.1}:${VEILLE_PORT:-6060}"
exec .venv/bin/python app.py
