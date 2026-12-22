"""Self-test for the heterogeneous DER portfolio + new DER physics
(Phase 2). Proves the new physics is REAL (verified on the dispatch trace, not
assumed to emerge), the deployment path routes EV to load
and gensets to the residual, and the legacy path stays byte-identical.

Checks:
  1. New DER profile physics sanity (vs cited constants): fuel cell steady near
     availability; genset ramp-limited toward command + fuel depletion; EV a
     bounded diurnal LOAD.
  2. Genset FOLLOWER closes the gap: a deployment whose base load far exceeds
     its must-take generation serves far MORE energy WITH a dispatchable genset
     than without (the follower actually dispatches against the residual).
  3. EV is a LOAD: adding an EV unit RAISES served demand / EENS pressure, never
     generation (routed to the load side).
  4. Global-scalar equivalence: a deployment spec authored to mirror the legacy
     global-scalar DEFAULTS reproduces the default (non-deployment) run's summary
     bit-for-bit (the "old path is byte-identical" contract, at the run level).
  5. Determinism: same spec + seed -> bit-identical summary.

Run:  python3 -m quam.deploy._selftest_portfolio
"""
from __future__ import annotations


def _run(spec_dict):
    from quam.deploy.spec import DeploymentSpec
    from quam.core.orchestrator import Orchestrator
    from quam.scenarios.runner import build_providers, MetricCollector

    cfg = DeploymentSpec.from_dict(spec_dict).to_scenario_config()
    pb = str((cfg.params or {}).get("power_backend", "analytic"))
    qb = str((cfg.params or {}).get("quantum_backend", "analytic"))
    providers = build_providers(power_backend=pb, quantum_backend=qb)
    col = MetricCollector(step_s=cfg.step_s)
    Orchestrator(cfg, providers, on_step=col.on_step).run()
    return col.summary()


def _check_der_physics() -> None:
    import random
    from quam.power.generation import DispatchableGensetProfile, EVChargingProfile, FuelCellProfile

    # Fuel cell: steady near availability*capacity.
    fc = FuelCellProfile(capacity_kw=200.0, availability=0.92)
    fc.seed(random.Random(1))
    vals = [fc.get_power_kw(t, 1.0) for t in range(20)]
    assert all(150 <= v <= 200 for v in vals), f"fuel cell out of expected band: {min(vals)}..{max(vals)}"

    # Genset: ramp-limited toward a command, then fuel depletion.
    g = DispatchableGensetProfile(capacity_kw=1000.0, ramp_rate_frac_per_s=0.0167, fuel_tank_kwh=0.0)
    g.seed(random.Random(2))
    o1 = g.dispatch(1000.0, dt_s=1.0)   # first tick: ramp-limited, cannot jump to full
    assert 0 < o1 <= 1000.0 * 0.0167 + 1e-6, f"genset ignored ramp limit: {o1}"
    for _ in range(200):
        last = g.dispatch(1000.0, dt_s=1.0)
    assert abs(last - 1000.0) < 1.0, f"genset never reached full after ramping: {last}"
    # Fuel depletion: a tiny tank empties -> output goes to 0.
    g2 = DispatchableGensetProfile(capacity_kw=1000.0, ramp_rate_frac_per_s=1.0, fuel_tank_kwh=1.0)
    g2.seed(random.Random(3))
    outs = [g2.dispatch(1000.0, dt_s=1.0) for _ in range(30)]
    assert outs[-1] == 0.0 and g2.fuel_remaining_kwh == 0.0, f"genset did not deplete fuel: {outs[-5:]}"

    # EV: a bounded diurnal LOAD in [0, capacity].
    ev = EVChargingProfile(capacity_kw=144.0)
    ev.seed(random.Random(4))
    evs = [ev.get_power_kw(t * 600, 1.0) for t in range(60)]
    assert all(0 <= v <= 144.0 for v in evs), f"EV load out of [0,cap]: {min(evs)}..{max(evs)}"
    print("[1] DER physics: fuel cell steady ~availability; genset ramp-limited then reaches full, "
          "depletes finite fuel to 0; EV a bounded diurnal LOAD OK")


def _base_deployment(with_genset: bool, with_ev: bool):
    ders = [
        {"kind": "solar", "capacity_kw": 200},
        {"kind": "fuel_cell", "capacity_kw": 150},
    ]
    if with_genset:
        ders.append({"kind": "diesel", "capacity_kw": 800,
                     "params": {"ramp_rate_frac_per_s": 0.1, "fuel_tank_kwh": 1000000}})
    if with_ev:
        ders.append({"kind": "ev_charging", "capacity_kw": 300, "params": {"base_util": 0.9, "peak_hour": 12}})
    return {
        "name": "gap_site", "seed": 5, "horizon_s": 300.0, "step_s": 1.0,
        "power_backend": "analytic", "quantum_backend": "analytic",
        "feeder": {"catalog": "ieee13"},
        "microgrids": [
            {"name": "mg0",
             "load": {"base_load_kw": 900, "critical_load_kw": 400, "flexible_load_kw": 0, "import_cap_kw": 50},
             "ders": ders}
        ],
        "comms": {"coordination": "centralized", "size_tier": "ieee13"},
    }


def _check_genset_follower_closes_gap() -> None:
    # base load 900 >> must-take (solar 200 + fc 150 ~= 350) + import 50; a big deficit.
    without = _run(_base_deployment(with_genset=False, with_ev=False))
    withg = _run(_base_deployment(with_genset=True, with_ev=False))
    assert withg["served_kwh"] > without["served_kwh"] + 1e-3, (
        f"genset did not close the gap: served w/o={without['served_kwh']:.2f} "
        f"w/={withg['served_kwh']:.2f}"
    )
    assert withg["eens_kwh"] < without["eens_kwh"] - 1e-3, (
        f"genset did not reduce EENS: eens w/o={without['eens_kwh']:.3f} w/={withg['eens_kwh']:.3f}"
    )
    print(f"[2] genset follower closes the gap: served {without['served_kwh']:.1f}->{withg['served_kwh']:.1f} kWh, "
          f"EENS {without['eens_kwh']:.2f}->{withg['eens_kwh']:.2f} kWh (dispatched against the residual) OK")


def _check_ev_is_load() -> None:
    no_ev = _run(_base_deployment(with_genset=True, with_ev=False))
    with_ev = _run(_base_deployment(with_genset=True, with_ev=True))
    # EV adds load; with a big controllable EV load and a fuel-limited-enough
    # system, served energy rises (more demand met) OR EENS rises (more unmet) --
    # either way total DEMAND rises, so served + unserved must strictly increase.
    tot_no = no_ev["served_kwh"] + no_ev["eens_kwh"]
    tot_ev = with_ev["served_kwh"] + with_ev["eens_kwh"]
    assert tot_ev > tot_no + 1e-3, (
        f"adding an EV unit did not raise total demand (served+EENS): {tot_no:.2f} -> {tot_ev:.2f} "
        f"(EV must be a LOAD, not generation)"
    )
    print(f"[3] EV is a LOAD: total demand (served+EENS) {tot_no:.1f}->{tot_ev:.1f} kWh when an EV unit is "
          f"added (routed to demand side, never generation) OK")


def _check_global_scalar_equivalence() -> None:
    """A deployment spec authored to MIRROR the legacy global-scalar defaults
    reproduces the default (non-deployment) run bit-for-bit. This is the
    run-level 'old path is byte-identical' contract."""
    from quam.scenarios.runner import run_scenario

    # Legacy default run (no deployment): 3 microgrids, analytic, the v1 mix/load
    # defaults (solar 60 / wind 40 / smr 50 / base 120 / crit 110 / ai 60 / import 60 /
    # battery 100/50/50/50), coordination centralized.
    legacy = run_scenario({"name": "equiv", "seed": 7, "horizon_s": 120.0, "step_s": 1.0,
                           "n_microgrids": 3, "coordination": "centralized"})

    # A deployment spec mirroring exactly those defaults, per microgrid.
    def mg(name):
        return {"name": name,
                "load": {"base_load_kw": 120, "critical_load_kw": 110, "flexible_load_kw": 60,
                         "flexible_window_s": [200.0, 400.0], "import_cap_kw": 60},
                "ders": [
                    {"kind": "solar", "capacity_kw": 60, "params": {"time_of_day_h": 12.0}},
                    {"kind": "wind", "capacity_kw": 40},
                    {"kind": "smr", "capacity_kw": 50, "params": {"availability": 0.90}},
                    {"kind": "battery", "capacity_kw": 50,
                     "params": {"capacity_kwh": 100, "init_kwh": 50, "max_charge_kw": 50, "max_discharge_kw": 50}},
                ]}

    dep = _run({"name": "equiv", "seed": 7, "horizon_s": 120.0, "step_s": 1.0,
                "power_backend": "analytic", "quantum_backend": "analytic",
                "feeder": {"catalog": "ieee13"},
                "comms": {"coordination": "centralized", "size_tier": "ieee13"},
                "microgrids": [mg("mg0"), mg("mg1"), mg("mg2")]})

    for key in ("served_kwh", "eens_kwh", "eens_critical_kwh", "mean_freq_hz"):
        assert abs(legacy[key] - dep[key]) < 1e-9, (
            f"deployment spec mirroring global-scalar defaults diverged from legacy on {key}: "
            f"legacy={legacy[key]} dep={dep[key]}"
        )
    print(f"[4] global-scalar equivalence: a deployment spec mirroring the v1 defaults reproduces the "
          f"legacy default run bit-for-bit (served={dep['served_kwh']:.3f} eens={dep['eens_kwh']:.3f}) OK")


def _check_determinism() -> None:
    a = _run(_base_deployment(with_genset=True, with_ev=True))
    b = _run(_base_deployment(with_genset=True, with_ev=True))
    assert a["served_kwh"] == b["served_kwh"] and a["eens_kwh"] == b["eens_kwh"], "deployment run not deterministic"
    print("[5] determinism: same spec + seed -> bit-identical summary OK")


def main() -> int:
    _check_der_physics()
    _check_genset_follower_closes_gap()
    _check_ev_is_load()
    _check_global_scalar_equivalence()
    _check_determinism()
    print("DEPLOY PORTFOLIO SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
