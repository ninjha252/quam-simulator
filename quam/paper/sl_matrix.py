"""G6 -- the IEC 62443 security-level ladder against the real threat catalogue.

WHY THIS MODULE EXISTS
----------------------
A first attempt at this matrix ran nine attacks, measured them all with EENS, and
normalised each arm against the undefended arm. It produced a wall of 1.00. Two
independent mistakes, both of which ``quam/paper/experiments.py`` already warns
about at its E2 docstring:

  1. **One metric cannot span the catalogue.** A forged shed command shows up as
     unserved energy, a malicious breaker as a frequency collapse, RF jamming as
     telemetry that never arrives, and a stealthy FDI as *suppressed protective
     curtailment*. Forcing all four onto EENS gives flat, meaningless rows.
  2. **There was no CLEAN comparator.** Normalising ``m_arm / m_undefended``
     cannot distinguish "the control fixed nothing" from "the attack never did
     anything", because both sit at 1.00. The fix is E2's formula, which
     subtracts the no-attack baseline:

         residual = |(m_defended - m_clean) / (m_undefended - m_clean)|

     so 0.0 means "metric restored to its no-attack value" and 1.0 means "the
     control changed nothing".

THE AIRTIGHTNESS GUARANTEE
--------------------------
Every case below declares the scenario shape in which its attack demonstrably
bites, and :func:`build_matrix` records a per-case ``harmed`` flag. The self-test
FAILS if any case's attack does not move its own metric in the undefended arm --
so a silently inert row can never be plotted as though it were a defended one.
That is the property that makes the classical side reportable.

WHAT A 1.00 MEANS HERE, AND WHY IT IS A RESULT
-----------------------------------------------
With ``harmed`` asserted, a residual of 1.00 is no longer an artefact: it means
the attack really did harm and the classical control really did not help. FDI is
the designed example -- it is a measurement-integrity attack, and no IEC 62443
level addresses measurement integrity, which is precisely the T1 gap QMA closes.
"""

from __future__ import annotations

import sys
from typing import Any, Callable, Dict, List, Optional, Tuple

from quam.api import Scenario

#: The classical ladder. ``none`` is the undefended arm.
ARMS: Tuple[str, ...] = ("none", "sl1", "sl2", "sl3", "sl4")

_ISLAND = {"disturbances": [{"t_s": 5.0, "type": "island"}]}


# --- metrics ---------------------------------------------------------------
def _eens(r) -> float:
    return float(r.eens_kwh)


def _nadir(r) -> float:
    fs = r.freq_stats
    # Collapse is the worst outcome; use its physical crossing for numeric comparisons.
    return float(fs["collapse_frequency_hz"] if fs.get("collapsed") else fs.get("freq_nadir_hz", 60.0))


def _delivered(r) -> float:
    c = r.comms_stats
    return float(int(c.get("delivered_on_time", 0)) + int(c.get("delivered_late", 0)))


def _curtail(r) -> float:
    return float((r.get("estimator_stats") or {}).get("binding_curtail_kwh", 0.0))


def _base(horizon: float = 120.0) -> Scenario:
    return (Scenario(name="slm", horizon_s=horizon, n_microgrids=4,
                     coordination="consensus")
            .with_params(quantum_base_qber=0.05))


def _fdi_base() -> Scenario:
    """FDI needs a BINDING constraint to have anything to suppress.

    Mirrors the regression's own S3.T1 scenario: the pandapower solver with a
    head line limit low enough to bind, so the estimator issues protective
    curtailment that a stealthy a=Hc injection can then hide. Without a binding
    limit there is no curtailment and FDI is a genuine no-op -- which is why it
    read as an inert row before.
    """
    return Scenario(name="slm_fdi", horizon_s=120.0, n_microgrids=4,
                    coordination="centralized").with_params(
        power_backend="solver", head_line_limit_mw=0.25, base_load_kw=300.0,
        ai_load_kw=0.0, import_cap_kw=5000.0)


# --- the cases -------------------------------------------------------------
# (key, label, plane, clean_builder, attack_applier, metric, metric_label, better)
Case = Tuple[str, str, str, Callable[[], Scenario],
             Callable[[Scenario], Scenario], Callable[[Any], float], str, str]

CASES: Tuple[Case, ...] = (
    ("spoof", "Setpoint spoof", "command integrity",
     _base, lambda s: s.with_attack("spoof", rate_per_s=2.0),
     _eens, "EENS (kWh)", "lower"),

    ("insider", "Credentialed insider", "command integrity",
     _base, lambda s: s.with_attack("insider"),
     _eens, "EENS (kWh)", "lower"),

    ("fdi", "Stealthy FDI (a=Hc)", "measurement integrity",
     _fdi_base, lambda s: s.with_params(fdi={"mode": "hide"}),
     _curtail, "binding curtail (kWh)", "higher"),

    ("industroyer", "Industroyer (IEC-104 breaker)", "command integrity",
     lambda: _base().with_dynamics(**_ISLAND).with_comms("ns3"),
     lambda s: s.with_attack("industroyer", mode="iec104"),
     _nadir, "frequency nadir (Hz)", "higher"),

    ("aurora", "Aurora (malicious breaker)", "physical",
     lambda: _base().with_dynamics(**_ISLAND),
     lambda s: s.with_attack("aurora"),
     _nadir, "frequency nadir (Hz)", "higher"),

    ("madiot", "MadIoT (IoT demand surge)", "physical",
     lambda: _base().with_dynamics(**_ISLAND),
     lambda s: s.with_attack("madiot"),
     _nadir, "frequency nadir (Hz)", "higher"),

    # TRITON's clean arm must have the SIS ARMED -- the attack's whole mechanism
    # is disabling a safety trip, so "no safety system" is a different system,
    # not a baseline (E3's framing).
    ("triton", "TRITON (safety-system reprogram)", "safety integrity",
     lambda: (Scenario(name="slm_tri", horizon_s=60.0, n_microgrids=3)
              .with_dynamics(disturbances=[{"t_s": 5.0, "type": "island"}])
              .with_attack("aurora", gen_loss_frac=0.45, start_s=10.0, end_s=400.0)
              .with_defense("sis")),
     lambda s: s.with_attack("triton"),
     _nadir, "frequency nadir (Hz)", "higher"),

    ("maroochy", "Maroochy (RF jamming)", "physical layer",
     lambda: _base().with_comms("ns3"),
     lambda s: s.with_attack("maroochy", mode="jam", start_s=0.0),
     _delivered, "frames delivered", "higher"),

    ("protocol_flood", "Protocol flood (DoS)", "availability",
     lambda: _base().with_comms("ns3"),
     lambda s: s.with_attack("protocol_flood", start_s=0.0),
     _delivered, "frames delivered", "higher"),
)


def build_matrix(arms: Tuple[str, ...] = ARMS,
                 cases: Tuple[Case, ...] = CASES,
                 verbose: bool = False) -> List[Dict[str, Any]]:
    """Run every (case x arm) cell and return per-case rows.

    Each row carries ``harmed`` -- whether the attack moved its own metric in the
    undefended arm at all. A row with ``harmed`` False is NOT reportable; the
    self-test fails on it rather than letting it be plotted as a 1.00.
    """
    rows: List[Dict[str, Any]] = []
    for key, label, plane, clean_b, attack, metric, mlabel, better in cases:
        clean_s = clean_b()
        clean_result = clean_s.run(validate=False)
        m_clean = metric(clean_result)
        collapsed = {}

        per_arm: Dict[str, float] = {}
        for arm in arms:
            s = attack(clean_b())
            if arm != "none":
                s = s.with_defense(arm)
            result = s.run(validate=False)
            per_arm[arm] = metric(result)
            collapsed[arm] = result.collapsed

        m_undef = per_arm["none"]
        harmed = ((m_undef < m_clean - 1e-9) if better == "higher"
                  else (m_undef > m_clean + 1e-9))
        denom = (m_undef - m_clean)
        residual = {
            arm: (abs((per_arm[arm] - m_clean) / denom) if abs(denom) > 1e-12 else float("nan"))
            for arm in arms
        }
        rows.append({
            "key": key, "label": label, "plane": plane, "metric": mlabel,
            "better": better, "clean": m_clean, "raw": per_arm,
            "residual": residual, "harmed": harmed,
            "collapsed": collapsed, "clean_collapsed": clean_result.collapsed,
        })
        if verbose:
            flag = "BITES" if harmed else "*** INERT ***"
            print(f"  {key:<15} {mlabel:<24} clean={m_clean:<11.5g} "
                  f"undef={m_undef:<11.5g} {flag}", flush=True)
            print(f"    residual " + "  ".join(
                f"{a}={residual[a]:.3f}" for a in arms), flush=True)
    return rows



def _cache_rows(name, rows):
    """Write the residual table for quam.ci.continuous to diff (F4), so the
    continuous runner reads what the gate just computed instead of recomputing it."""
    import json, os, pathlib
    if os.environ.get("QUAM_READONLY"):          # test seam: compute, write nothing
        return
    d = pathlib.Path(__file__).resolve().parents[2] / "reports" / "ci" / "cache"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.json").write_text(json.dumps(
        {r["key"]: {a: (round(v, 9) if v == v else None) for a, v in r["residual"].items()}
         for r in rows}, indent=1, sort_keys=True))

def main() -> int:
    rows = build_matrix(verbose=True)
    _cache_rows("g6", rows)
    inert = [r["key"] for r in rows if not r["harmed"]]
    ok = not inert
    if inert:
        print(f"  [FAIL] inert cases (attack did not move its own metric): {inert}")
    else:
        print(f"  [PASS] all {len(rows)} attacks demonstrably harm their own metric "
              f"in the undefended arm -- every residual is interpretable")
    print("SL LADDER x THREAT CATALOGUE (G6) " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
