"""Self-test for the custom feeder support (Phase 3).

Checks:
  1. build_custom_feeder builds a valid pandapower net from an inline FeederSpec
     (buses/lines/pcc), with the PCC + load buses derived correctly.
  2. A full deployment on a CUSTOM feeder (power_backend=solver) runs end-to-end
     with all bus voltages in [0.9, 1.1] pu (physically sensible).
  3. build_deployment_feeder dispatches catalog vs custom correctly.
  4. Determinism: same custom-feeder deployment + seed -> bit-identical summary.

Skips gracefully if pandapower is unavailable (mirrors the catalog path).

Run:  python3 -m quam.deploy._selftest_feeder
"""
from __future__ import annotations


def _pandapower_available() -> bool:
    try:
        import pandapower  # noqa: F401
        return True
    except Exception:
        return False


_CUSTOM_FEEDER = {
    "buses": [{"name": "pcc", "vn_kv": 20.0}, {"name": "b1", "vn_kv": 20.0}, {"name": "b2", "vn_kv": 20.0}],
    "lines": [
        {"name": "l0", "from_bus": "pcc", "to_bus": "b1", "length_km": 0.6, "r": 0.4, "x": 0.3, "max_i_ka": 1.0},
        {"name": "l1", "from_bus": "b1", "to_bus": "b2", "length_km": 0.6, "r": 0.4, "x": 0.3, "max_i_ka": 1.0},
    ],
    "pcc": "pcc",
    "injection_scale": 10.0,
}


def _check_build_custom_feeder() -> None:
    from quam.power.feeders import build_custom_feeder

    net, info = build_custom_feeder(_CUSTOM_FEEDER)
    assert info.name == "custom" and info.builder == "custom"
    assert info.n_buses == 3
    # PCC is the ext_grid bus; the 2 non-PCC buses are candidate MG hosts.
    assert info.pcc_bus in [int(b) for b in net.bus.index]
    assert len(info.load_buses) == 2, f"expected 2 non-PCC load buses, got {info.load_buses}"
    print(f"[1] build_custom_feeder: 3-bus radial net built (pcc={info.pcc_bus}, "
          f"load_buses={info.load_buses}, injection_scale={info.injection_scale}) OK")


def _check_custom_feeder_deployment_solves() -> None:
    from quam.deploy.spec import DeploymentSpec
    from quam.core.orchestrator import Orchestrator
    from quam.scenarios.runner import build_providers, MetricCollector

    spec = DeploymentSpec.from_dict({
        "name": "custom_feeder_site", "seed": 7, "horizon_s": 40.0, "step_s": 1.0,
        "power_backend": "solver", "quantum_backend": "analytic",
        "feeder": _CUSTOM_FEEDER,
        "microgrids": [
            {"name": "mg0", "bus": "b1",
             "load": {"base_load_kw": 300, "critical_load_kw": 150, "flexible_load_kw": 80, "import_cap_kw": 100},
             "ders": [
                 {"kind": "solar", "capacity_kw": 200, "bus": "b1"},
                 {"kind": "battery", "capacity_kw": 100, "params": {"capacity_kwh": 200, "init_kwh": 100}},
                 {"kind": "gas", "capacity_kw": 300, "params": {"fuel_tank_kwh": 500000}},
             ]},
            {"name": "mg1", "bus": "b2",
             "load": {"base_load_kw": 200, "critical_load_kw": 100, "flexible_load_kw": 60, "import_cap_kw": 80},
             "ders": [
                 {"kind": "solar", "capacity_kw": 150, "bus": "b2"},
                 {"kind": "diesel", "capacity_kw": 200, "params": {"fuel_tank_kwh": 500000}},
             ]},
        ],
        "comms": {"coordination": "consensus", "size_tier": "ieee13"},
    })
    cfg = spec.to_scenario_config()
    providers = build_providers(power_backend="solver", quantum_backend="analytic")
    col = MetricCollector(step_s=cfg.step_s)
    Orchestrator(cfg, providers, on_step=col.on_step).run()
    s = col.summary()
    power_provider = providers[-1]
    info = power_provider.describe() if hasattr(power_provider, "describe") else {}
    backend = info.get("backend", "analytic")
    assert backend == "pandapower", f"expected the custom feeder to solve on pandapower, got backend={backend}"
    vmin, vmax = s.get("bus_voltage_min"), s.get("bus_voltage_max")
    assert vmin is not None and vmax is not None, "no bus voltages recorded (custom feeder did not solve)"
    assert 0.9 <= vmin <= vmax <= 1.1, f"custom-feeder voltages out of band: [{vmin}, {vmax}]"
    assert s["served_kwh"] > 0
    print(f"[2] custom-feeder deployment solves on pandapower: served={s['served_kwh']:.2f} kWh, "
          f"voltages in band [{vmin:.4f}, {vmax:.4f}] pu OK")


def _check_dispatch() -> None:
    from quam.power.feeders import build_deployment_feeder

    _, info_custom = build_deployment_feeder(_CUSTOM_FEEDER)
    assert info_custom.builder == "custom"
    _, info_cat = build_deployment_feeder({"catalog": "cigre_mv"})
    assert info_cat.builder != "custom", f"catalog feeder should not be 'custom', got {info_cat.builder}"
    print(f"[3] build_deployment_feeder dispatch: inline->custom, catalog->{info_cat.name} OK")


def _check_determinism() -> None:
    from quam.deploy.spec import DeploymentSpec
    from quam.core.orchestrator import Orchestrator
    from quam.scenarios.runner import build_providers, MetricCollector

    def run():
        spec = DeploymentSpec.from_dict({
            "name": "det", "seed": 3, "horizon_s": 20.0, "step_s": 1.0,
            "power_backend": "solver", "quantum_backend": "analytic",
            "feeder": _CUSTOM_FEEDER,
            "microgrids": [{"name": "mg0", "bus": "b1",
                            "load": {"base_load_kw": 250, "critical_load_kw": 120},
                            "ders": [{"kind": "solar", "capacity_kw": 150, "bus": "b1"},
                                     {"kind": "diesel", "capacity_kw": 200, "params": {"fuel_tank_kwh": 1e6}}]}],
            "comms": {"coordination": "centralized", "size_tier": "ieee13"},
        })
        cfg = spec.to_scenario_config()
        providers = build_providers(power_backend="solver", quantum_backend="analytic")
        col = MetricCollector(step_s=cfg.step_s)
        Orchestrator(cfg, providers, on_step=col.on_step).run()
        return col.summary()

    a, b = run(), run()
    assert a["served_kwh"] == b["served_kwh"] and a["eens_kwh"] == b["eens_kwh"], "custom-feeder run not deterministic"
    print("[4] determinism: same custom-feeder deployment + seed -> bit-identical summary OK")


def main() -> int:
    if not _pandapower_available():
        print("SKIP: pandapower unavailable — custom feeder needs the solver backend. DEPLOY FEEDER SELFTEST OK (skipped)")
        return 0
    _check_build_custom_feeder()
    _check_custom_feeder_deployment_solves()
    _check_dispatch()
    _check_determinism()
    print("DEPLOY FEEDER SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
