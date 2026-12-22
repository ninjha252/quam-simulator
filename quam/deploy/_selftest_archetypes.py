"""End-to-end validation of the worked archetypes (Phase 4).

Proves the deployment backbone works on realistic-but-generic sites described
entirely as YAML: the campus + C&I archetypes run through the FULL provider
chain, produce physically-sensible energy output, and (campus) a real
threat produces harm that a real quantum defense closes — all on a
user-authored custom feeder + heterogeneous DER portfolio.

Checks (skips-green if pandapower is unavailable for the solver-backed sanity):
  1. Campus archetype: solves on pandapower, bus voltages in [0.9, 1.1] pu,
     energy served, EENS a small fraction (dispatch consistent with portfolio).
  2. C&I archetype: same energy sanity (single-site).
  3. Campus cyber closure (the main result on a real deployment): a real
     InsiderThreatAttack (catastrophic 0.75 shed) raises EENS far above baseline;
     arming Q-BA restores EENS to baseline (the forged catastrophic decision is
     rejected). Run on the analytic backend (the defense gate is backend-agnostic
     -> fast).
  4. Determinism: same archetype + seed -> bit-identical summary.

Run:  python3 -m quam.deploy._selftest_archetypes
"""
from __future__ import annotations

import os

_EXAMPLES = os.path.join(os.path.dirname(__file__), "examples")


def _pandapower_available() -> bool:
    try:
        import pandapower  # noqa: F401
        return True
    except Exception:
        return False


def _energy_sanity(yaml_name: str, label: str) -> None:
    from quam.deploy import run_deployment

    s = run_deployment(os.path.join(_EXAMPLES, yaml_name))
    assert s["backend"] == "pandapower", f"{label}: expected pandapower solve, got {s['backend']}"
    vmin, vmax = s["bus_voltage_min"], s["bus_voltage_max"]
    assert vmin is not None and 0.9 <= vmin <= vmax <= 1.1, f"{label}: voltages out of band [{vmin}, {vmax}]"
    assert s["served_kwh"] > 0.0, f"{label}: no energy served"
    # Dispatch consistency: EENS is a small fraction of served (the portfolio +
    # gensets + battery meet nearly all demand under normal conditions).
    assert s["eens_kwh"] <= 0.25 * s["served_kwh"], (
        f"{label}: EENS ({s['eens_kwh']:.2f}) is not a small fraction of served ({s['served_kwh']:.2f})"
    )
    print(f"[{label}] energy sanity: pandapower solve, V in [{vmin:.4f}, {vmax:.4f}] pu, "
          f"served={s['served_kwh']:.1f} kWh, EENS={s['eens_kwh']:.2f} kWh OK")


def _check_campus_energy() -> None:
    _energy_sanity("campus.yaml", "1 campus")


def _check_ci_energy() -> None:
    _energy_sanity("ci.yaml", "2 C&I")


def _check_campus_cyber_closure() -> None:
    from quam.deploy import run_deployment
    from quam.deploy.spec import DeploymentSpec

    def campus(threat=None, defense=None):
        spec = DeploymentSpec.from_yaml(os.path.join(_EXAMPLES, "campus.yaml"))
        spec.power_backend = "analytic"   # backend-agnostic defense gate; fast
        if threat is not None:
            spec.threat = threat
        if defense is not None:
            spec.defense = defense
        return run_deployment(spec)["eens_kwh"]

    base = campus()
    threat = {
        "attacks": ["insider"], "attack_start_s": 20, "attack_end_s": 100,
        "insider": {"controller": "mg0", "victim": "mg1",
                    "subtle_shed_min": 0.75, "subtle_shed_max": 0.75, "rate_per_s": 0.0},
    }
    attacked = campus(threat=threat)
    defended = campus(threat=threat,
                      defense={"byzantine_agreement": {"f": 1},
                               "byzantine_agreement_threshold": {"forced_shed_frac_min": 0.5}})
    assert attacked > base + 1e-6, f"insider attack caused no harm on the archetype: {attacked} vs base {base}"
    assert abs(defended - base) < 1e-6, f"Q-BA did not restore baseline: {defended} vs base {base}"
    print(f"[3 campus cyber] real InsiderThreatAttack raises EENS {base:.2f}->{attacked:.2f} kWh; "
          f"arming Q-BA restores it to {defended:.2f} kWh (forged catastrophic shed rejected) OK")


def _check_determinism() -> None:
    from quam.deploy import run_deployment

    a = run_deployment(os.path.join(_EXAMPLES, "ci.yaml"))
    b = run_deployment(os.path.join(_EXAMPLES, "ci.yaml"))
    assert a["served_kwh"] == b["served_kwh"] and a["eens_kwh"] == b["eens_kwh"], "archetype run not deterministic"
    print("[4] determinism: same archetype + seed -> bit-identical summary OK")


def main() -> int:
    if not _pandapower_available():
        # Cyber closure runs on analytic (no pandapower needed); the energy-sanity
        # checks need the solver. Run what we can.
        print("NOTE: pandapower unavailable -> skipping solver energy-sanity; running the analytic cyber closure.")
        _check_campus_cyber_closure()
        print("DEPLOY ARCHETYPES SELFTEST OK (partial: cyber closure only)")
        return 0
    _check_campus_energy()
    _check_ci_energy()
    _check_campus_cyber_closure()
    _check_determinism()
    print("DEPLOY ARCHETYPES SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
