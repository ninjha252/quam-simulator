"""F4 -- the continuous runner: regressions AND silent drift surface unasked.

    python -m quam.ci.continuous            # full: gate + snapshot + IDS + drift
    python -m quam.ci.continuous --quick    # gate + fast snapshot only
    python -m quam.ci.continuous --accept   # promote this run to the baseline

WHY MORE THAN "RUN THE GATE"
----------------------------
The defect this project kept producing was never a red test. It was a GREEN check
that was wrong, or a number that moved while a tolerance absorbed the move:

  * an F3 check that passed while describing a test it no longer ran;
  * a G3 check that passed while overstating its claim ("forges forever");
  * a DNP3-SA MAC default that was wrong for a networked protocol;
  * a G6 matrix reporting "SL4 does not stop Industroyer" off a wiring gap.

The simulator is DETERMINISTIC per seed, so any change in a headline number is a
real change, not noise. This runner therefore snapshots the headline
numbers and diffs them EXACTLY against an accepted baseline. It reports drift even
when every check is green.

EXIT CODES
----------
  0  gate green, no drift
  1  gate red
  2  gate green BUT a headline number moved -- review, then --accept or fix
  3  no baseline yet (first run); rerun with --accept to create one

THE A5 DECISION, SETTLED HERE
-----------------------------
A5 kept the external-tool IDS check (Suricata / Zeek / tshark) out of the core gate
because gating on third-party tool output makes the gate version-dependent. It
runs here instead as a REPORTED, NON-GATING stage whose detection results feed the
drift snapshot -- so a ruleset update that changes what Suricata detects shows up
as drift to review, not as a red gate.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

_ROOT = Path(__file__).resolve().parents[2]          # .../quam_v2
_OUT = _ROOT / "reports" / "ci"
_BASELINE = _OUT / "baseline.json"
_PY = sys.executable
_BREW = shutil.which("brew")
_ENV_PATH = ((str(Path(_BREW).parent) + os.pathsep) if _BREW else "") + os.environ.get("PATH", "")


def _run(args: List[str], timeout: int) -> Tuple[int, str]:
    env = dict(os.environ, PATH=_ENV_PATH)
    p = subprocess.run(args, cwd=_ROOT, capture_output=True, text=True,
                       timeout=timeout, env=env)
    return p.returncode, p.stdout + p.stderr


# --- stage 1: the gate ------------------------------------------------------
def run_gate() -> Dict[str, Any]:
    rc, out = _run([_PY, "-u", "-m", "quam.scenarios.regression"], timeout=3600)
    m = re.search(r"^(\d+)/(\d+) checks passed \((.*)\)\.$", out, re.M)
    stages = dict(re.findall(r"(Stage-[\w]+) (\d+/\d+)", m.group(3))) if m else {}
    # Keep the check's NAME and the TAIL of its line: the gate prints the captured
    # self-test output in parentheses at the end, which is where the cause is. The old
    # [:160] kept only the description and threw the cause away (2026-09-23: two
    # SeQUeNCe suites went red under heavy load and the record could not say why).
    fails = []
    for ln in out.splitlines():
        ln = ln.strip()
        if ln.startswith("[FAIL]"):
            fails.append(ln if len(ln) <= 600 else ln[:140] + " ... " + ln[-440:])
    ok = rc == 0 and bool(m) and m.group(1) == m.group(2)
    return {"rc": rc, "passed": int(m.group(1)) if m else 0,
            "total": int(m.group(2)) if m else 0, "stages": stages, "fails": fails,
            "ok": ok, "log": None if ok else out}


# --- stage 2: headline-number snapshot --------------------------------------
def snapshot(quick: bool) -> Dict[str, Any]:
    sys.path.insert(0, str(_ROOT))
    snap: Dict[str, Any] = {}

    from quam.crypto import tls_math
    snap["tls_overhead_16B_apdu"] = round(tls_math.session_overhead_ratio(16), 12)

    from quam.defenses import controls
    snap["fr_coverage"] = {lvl: len(controls.describe(lvl)["fr_coverage"])
                           for lvl in ("sl1", "sl2", "sl3", "sl4")}

    from quam.comms import enclaves
    snap["enclave_denied_pairs"] = [list(p) for p in enclaves.denied_pairs()]

    from quam.quantum import finite_key as fk
    n = 10 ** 9; m = int(n * 0.1); nret = n - m; lo, hi = 0.0, 0.5
    for _ in range(60):
        mid = (lo + hi) / 2
        ub = fk.qber_upper_bound(int(round(m * mid)), m, nret)
        ell, _ = fk.finite_key_length(nret, ub, mid, f_ec=1.0)
        lo, hi = (mid, hi) if ell > 0 else (lo, mid)
    snap["e2_finite_key_zero_crossing"] = round(lo, 9)

    from quam.paper import four_arm
    snap["g4_cost_table"] = {a: {k: v for k, v in c.items() if k not in ("breakdown", "scope")}
                             for a, c in four_arm.cost_table().items()}
    snap["g4_cost_inventory"] = four_arm.cost_inventory()     # P1.3: per-scenario links

    if not quick:
        # Read the tables the gate's G6/G4 self-tests just wrote, rather than
        # recomputing them (that would roughly double a ~30-minute run).
        cache = _ROOT / "reports" / "ci" / "cache"
        for name in ("g6", "g4"):
            f = cache / f"{name}.json"
            snap[f"{name}_residuals"] = (json.loads(f.read_text()) if f.exists()
                                         else "MISSING -- gate did not produce it")
    return snap


# --- stage 3: external-tool IDS (reported, NOT gating) ----------------------
def run_ids() -> Dict[str, Any]:
    try:
        # --out keeps a nightly run from rewriting A5's COMMITTED evidence.
        rc, out = _run([_PY, "-m", "quam.paper.ids.run_ids", "--selftest",
                        "--out", str(_OUT / "ids_out")], timeout=900)
    except Exception as exc:                                   # pragma: no cover
        return {"status": "error", "detail": repr(exc)}
    sids = sorted(set(re.findall(r"\bSID[ :]?(\d{5,8})", out)))
    return {"status": "ok" if rc == 0 else f"rc={rc}", "sids_seen": sids,
            "skipped": "SKIP" in out.upper() and not sids}


# --- drift ------------------------------------------------------------------
def _flatten(d: Any, prefix: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if isinstance(d, dict):
        for k, v in d.items():
            out.update(_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    else:
        out[prefix] = d
    return out


def diff(base: Dict[str, Any], cur: Dict[str, Any]) -> List[str]:
    """Exact comparison. The sim is deterministic, so ANY change is a real change.

    NaN is compared as equal to NaN (an undefined residual staying undefined is
    not drift)."""
    fb, fc = _flatten(base), _flatten(cur)
    msgs = []
    for k in sorted(set(fb) | set(fc)):
        a, b = fb.get(k, "<absent>"), fc.get(k, "<absent>")
        both_nan = isinstance(a, float) and isinstance(b, float) and a != a and b != b
        if a != b and not both_nan:
            msgs.append(f"{k}: {a!r} -> {b!r}")
    return msgs


def main() -> int:
    ap = argparse.ArgumentParser(description="QuAM continuous runner (F4)")
    ap.add_argument("--quick", action="store_true", help="skip the slow G4/G6 matrices + IDS")
    ap.add_argument("--no-ids", action="store_true", help="skip the external-tool IDS stage")
    ap.add_argument("--accept", action="store_true", help="promote this run to the baseline")
    a = ap.parse_args()

    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    gate = run_gate()
    snap = snapshot(quick=a.quick)
    ids = None if (a.quick or a.no_ids) else run_ids()
    if ids is not None:
        snap["ids_sids_seen"] = ids.get("sids_seen", [])
    snap["gate_tally"] = f"{gate['passed']}/{gate['total']}"

    _OUT.mkdir(parents=True, exist_ok=True)
    # A red gate keeps its FULL log beside the run report, so the cause survives.
    log = gate.pop("log", None)
    if log:
        (_OUT / f"gate-{stamp}.log").write_text(log)
        gate["log_file"] = f"gate-{stamp}.log"
    record = {"stamp": stamp, "quick": a.quick, "gate": gate, "ids": ids, "snapshot": snap}
    (_OUT / "latest.json").write_text(json.dumps(record, indent=1, default=str))

    drift: List[str] = []
    has_base = _BASELINE.exists()
    if has_base:
        base = json.loads(_BASELINE.read_text())
        # only compare keys this run produced (a --quick run must not report the
        # slow matrices as "absent")
        base_snap = {k: v for k, v in base.get("snapshot", {}).items() if k in snap}
        drift = diff(base_snap, snap)

    if a.accept:
        if not gate["ok"]:
            print("REFUSING --accept: the gate is red. Fix it first.")
            return 1
        _BASELINE.write_text(json.dumps(record, indent=1, default=str))
        print(f"baseline accepted ({stamp})")

    lines = [f"# Continuous run {stamp}{' (quick)' if a.quick else ''}", "",
             f"**Gate:** {gate['passed']}/{gate['total']} -- {'GREEN' if gate['ok'] else 'RED'}"]
    lines += [f"- FAIL {f}" for f in gate["fails"]]
    if ids is not None:
        lines += ["", f"**IDS (non-gating):** {ids.get('status')}, SIDs seen {ids.get('sids_seen')}"]
    lines += ["", "**Drift vs baseline:** " + ("no baseline yet" if not has_base
                                                 else ("none" if not drift else f"{len(drift)} change(s)"))]
    lines += [f"- {d}" for d in drift]
    (_OUT / f"run-{stamp}.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))

    if not gate["ok"]:
        return 1
    if not has_base and not a.accept:
        return 3
    if drift and not a.accept:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
