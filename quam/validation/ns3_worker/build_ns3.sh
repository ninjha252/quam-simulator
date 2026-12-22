#!/usr/bin/env bash
# Build the isolated ns-3 used by the W3 network cross-check. NOT auto-run.
#
# Approved scope (user, 2026-11-23): a venv at ~/.cache/quam/ns3-venv holding cmake and ninja only,
# the latest stable ns-3 release tarball from nsnam.org unpacked under ~/.cache/quam/ns3/, an
# optimized build with only the listed modules. Nothing else (no Homebrew, no system interpreter).
#
# Usage: build_ns3.sh <ns-3 version, e.g. 3.46>
# Writes ~/.cache/quam/ns3/netcheck.path (binary), ns3_version.txt, ns3_build_info.txt.
set -euo pipefail

VER="${1:?usage: build_ns3.sh <ns-3 version, e.g. 3.46>}"
PYTHON="${QUAM_NS3_BASE_PYTHON:-/usr/local/bin/python3.11}"
VENV="${QUAM_NS3_VENV:-$HOME/.cache/quam/ns3-venv}"
ROOT="${QUAM_NS3_DIR:-$HOME/.cache/quam/ns3}"
HERE="$(cd "$(dirname "$0")" && pwd)"
URL="https://www.nsnam.org/releases/ns-${VER}.tar.bz2"
MODULES="core;network;internet;point-to-point;csma;applications;traffic-control;flow-monitor"

mkdir -p "$ROOT"
[ -x "$VENV/bin/python" ] || "$PYTHON" -m venv "$VENV"
"$VENV/bin/python" -m pip install --disable-pip-version-check cmake ninja
export PATH="$VENV/bin:$PATH"

cd "$ROOT"
TARBALL="$ROOT/ns-${VER}.tar.bz2"
[ -f "$TARBALL" ] || curl -fL -o "$TARBALL" "$URL"
echo "sha256 $(shasum -a 256 "$TARBALL" | cut -d' ' -f1)  $TARBALL" | tee "$ROOT/tarball_sha256.txt"
echo "url $URL" >> "$ROOT/tarball_sha256.txt"
tar -tjf "$TARBALL" > /dev/null          # integrity: lists the whole archive or fails
SRC="$ROOT/src-${VER}"
mkdir -p "$SRC"
tar -xjf "$TARBALL" -C "$SRC" --strip-components=1

mkdir -p "$SRC/scratch/netcheck"
cp "$HERE/netcheck.cc" "$SRC/scratch/netcheck/netcheck.cc"
cd "$SRC"
START=$(date +%s)
./ns3 configure -d optimized --enable-modules="$MODULES" --disable-examples --disable-tests
./ns3 build netcheck
END=$(date +%s)

BIN="$(find "$SRC/build/scratch" -type f -name '*netcheck*' -perm -u+x ! -name '*.o' | head -1)"
[ -n "$BIN" ] || { echo "netcheck binary not found under build/scratch" >&2; exit 1; }
echo "$BIN" > "$ROOT/netcheck.path"
echo "$VER" > "$ROOT/ns3_version.txt"
{
  echo "version $VER"
  echo "build_seconds $((END-START))"
  echo "installed_size $(du -sh "$ROOT" | cut -f1)"
  echo "venv_size $(du -sh "$VENV" | cut -f1)"
  echo "modules $MODULES"
  echo "profile optimized"
} > "$ROOT/ns3_build_info.txt"
cat "$ROOT/ns3_build_info.txt"
