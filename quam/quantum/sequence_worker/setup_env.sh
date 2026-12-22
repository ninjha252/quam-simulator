#!/usr/bin/env bash
# Recreates the dedicated SeQUeNCe venv for the live BB84 co-sim worker.
# NOT auto-run: SequenceQuantumLinkProvider falls back to the analytic backend
# cleanly if this hasn't been run (see quam/quantum/sequence_provider.py).
#
# Pinned exactly: SeQUeNCe tag v1.0.0,
# commit ffd7c837f932c7bdc9450cd211aaf75b4d6a99a5 (NOT a floating git ref).
set -euo pipefail
cd "$(dirname "$0")"

if [ -n "${QUAM_SEQUENCE_PYTHON:-}" ]; then
  PYTHON312="$QUAM_SEQUENCE_PYTHON"
elif [ -n "${PYTHON312:-}" ]; then
  PYTHON312="$PYTHON312"
else
  PYTHON312="$(command -v python3.12 || command -v python3 || true)"
fi
SEQUENCE_COMMIT="ffd7c837f932c7bdc9450cd211aaf75b4d6a99a5"   # tag v1.0.0
# SRC_DIR must be PERSISTENT: SeQUeNCe is pip-installed *editable* (-e) from
# here, so if this directory is purged the venv breaks (ModuleNotFoundError:
# sequence.kernel.timeline). Using /tmp is a trap -- macOS purges /tmp at the
# day-rollover/reboot, silently breaking the live-substrate every day. Default
# to a persistent per-user cache dir instead.
SRC_DIR="${SEQUENCE_SRC_DIR:-$HOME/.cache/quam/SeQUeNCe_src}"

if [ -z "$PYTHON312" ] || [ ! -x "$PYTHON312" ]; then
  echo "Python 3.12+ not found (SeQUeNCe requires >=3.12). Set QUAM_SEQUENCE_PYTHON." >&2
  echo "Install via Homebrew: brew install python@3.12" >&2
  exit 1
fi

"$PYTHON312" -m venv env
./env/bin/python -m pip install --upgrade pip -q

if [ ! -d "$SRC_DIR/.git" ]; then
  git clone https://github.com/sequence-toolbox/SeQUeNCe.git "$SRC_DIR"
fi
git -C "$SRC_DIR" checkout "$SEQUENCE_COMMIT"

./env/bin/python -m pip install -e "$SRC_DIR"

echo "Done. Verify with:"
echo "  ./env/bin/python -c 'import sequence; print(sequence.__file__)'"
echo "  python3 -m quam.quantum._selftest_sequence   (from quam_v2/)"
