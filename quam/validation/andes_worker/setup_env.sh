#!/usr/bin/env bash
# Recreates the ISOLATED ANDES venv used by the V3b power cross-check worker.
# NOT auto-run. QuAM never imports ANDES; it talks to worker.py through a subprocess.
#
# Approved install (user, 2026-11-23): ANDES from PyPI, pinned andes==2.0.0, into a
# dedicated venv. Never install into the system interpreter. Needs network (PyPI).
set -euo pipefail

PYTHON="${QUAM_ANDES_BASE_PYTHON:-/usr/local/bin/python3.11}"
VENV="${QUAM_ANDES_VENV:-$HOME/.cache/quam/andes-venv}"

if [ ! -x "$PYTHON" ]; then
  echo "base python not found: $PYTHON (set QUAM_ANDES_BASE_PYTHON)" >&2
  exit 1
fi
"$PYTHON" -m venv "$VENV"
"$VENV/bin/python" -m pip install --disable-pip-version-check "andes==2.0.0"
"$VENV/bin/python" -m pip freeze > "$(dirname "$0")/requirements_freeze.txt"
du -sh "$VENV"
echo "Done. Verify with: $VENV/bin/python -c 'import andes; print(andes.__version__)'"
