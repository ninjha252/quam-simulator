"""Self-test for the deployment-spec core (schema + loader + compile).

Phase-1 scope (no provider reads ``params["deployment"]`` yet — that is Phase 2):
  1. Schema round-trip: ``from_dict(d).to_dict()`` is stable across a re-load.
  2. Compile: ``to_scenario_config()`` produces the correct ``ScenarioConfig``
     fields (n_microgrids, coordination, feeder=size_tier) and a ``params`` dict
     carrying the threat/defense blocks spread verbatim + the backends + the
     structured ``deployment`` block.
  3. Integration smoke: a compiled ``ScenarioConfig`` RUNS end-to-end through the
     EXISTING build_providers/Orchestrator/MetricCollector machinery and yields a
     sane summary — proving the compile is structurally valid. (It runs on today's
     default physics since no provider reads the deployment block yet; the full
     "spec mirroring global-scalar defaults reproduces the default run" equivalence
     is a Phase-2 check, once the portfolio path is live.)
  4. Determinism: same spec + seed -> bit-identical summary.

Run:  python3 -m quam.deploy._selftest_spec
"""
from __future__ import annotations


_DEMO = {
    "name": "demo_site", "seed": 7, "horizon_s": 30.0, "step_s": 1.0,
    "power_backend": "analytic", "quantum_backend": "analytic",
    "feeder": {"catalog": "ieee13"},
    "microgrids": [
        {"name": "mg0", "bus": None,
         "load": {"base_load_kw": 400, "critical_load_kw": 300, "flexible_load_kw": 150, "import_cap_kw": 200},
         "ders": [
             {"kind": "solar", "role": "generator", "capacity_kw": 500},
             {"kind": "battery", "role": "storage", "capacity_kw": 250,
              "params": {"capacity_kwh": 500, "init_kwh": 250}},
             {"kind": "fuel_cell", "role": "generator", "capacity_kw": 200, "params": {"availability": 0.92}},
         ]},
        {"name": "mg1",
         "load": {"base_load_kw": 250, "critical_load_kw": 150, "flexible_load_kw": 100, "import_cap_kw": 150},
         "ders": [
             {"kind": "solar", "role": "generator", "capacity_kw": 300},
             {"kind": "diesel", "role": "generator", "capacity_kw": 400,
              "params": {"ramp_rate_frac_per_s": 0.0167, "min_load_frac": 0.30, "fuel_tank_kwh": 2000}},
             {"kind": "ev_charging", "role": "load", "capacity_kw": 144,
              "params": {"n_ports": 20, "port_kw": 7.2, "controllable": True}},
         ]},
    ],
    "comms": {"coordination": "consensus", "size_tier": "ieee13", "qkd_links": ["mg0-mg1"]},
    "threat": {"attacks": ["insider"],
               "insider": {"controller": "mg0", "victim": "mg1", "subtle_shed_min": 0.2, "subtle_shed_max": 0.2}},
    "defense": {"command_signing": "qds"},
}


def _check_round_trip() -> None:
    from quam.deploy.spec import DeploymentSpec

    spec = DeploymentSpec.from_dict(_DEMO)
    d1 = spec.to_dict()
    spec2 = DeploymentSpec.from_dict(d1)
    d2 = spec2.to_dict()
    assert d1 == d2, "round-trip not stable: from_dict(to_dict(from_dict(d))) diverged"
    # Structure sanity
    assert len(spec.microgrids) == 2
    assert [mg.name for mg in spec.microgrids] == ["mg0", "mg1"]
    assert spec.microgrids[0].ders[0].kind == "solar"
    assert spec.microgrids[1].ders[2].kind == "ev_charging"
    assert spec.microgrids[1].ders[2].role == "load"
    assert spec.feeder.mode == "catalog"
    print("[1] round-trip: from_dict/to_dict stable; nested DER/load/feeder/comms parsed OK")


def _check_compile_fields() -> None:
    from quam.deploy.spec import DeploymentSpec

    spec = DeploymentSpec.from_dict(_DEMO)
    cfg = spec.to_scenario_config()
    assert cfg.name == "demo_site" and cfg.seed == 7
    assert cfg.n_microgrids == 2, f"n_microgrids should be len(microgrids)=2, got {cfg.n_microgrids}"
    assert cfg.coordination == "consensus"
    assert cfg.feeder == "ieee13", "ScenarioConfig.feeder must carry the COMMS size tier (MC-6)"
    p = cfg.params
    # threat/defense spread verbatim into params (existing vocabulary reused)
    assert p.get("attacks") == ["insider"], "threat block must spread into params verbatim"
    assert p.get("insider", {}).get("controller") == "mg0"
    assert p.get("command_signing") == "qds", "defense block must spread into params verbatim"
    assert p.get("power_backend") == "analytic" and p.get("quantum_backend") == "analytic"
    # the structured deployment block is present + carries the portfolios + feeder
    dep = p.get("deployment")
    assert isinstance(dep, dict) and "microgrids" in dep and "feeder" in dep
    assert len(dep["microgrids"]) == 2
    assert dep["microgrids"][1]["ders"][1]["kind"] == "diesel"
    assert dep["feeder"]["catalog"] == "ieee13"
    print("[2] compile: to_scenario_config produces correct ScenarioConfig fields + params "
          "(threat/defense spread verbatim, backends set, structured deployment block present)")


def _run_summary(spec_dict):
    """Compile a spec and run it through the EXISTING provider machinery
    (mirrors run_scenario's core, without run_scenario's DEFAULTS-merge, so we
    exercise exactly OUR ScenarioConfig)."""
    from quam.deploy.spec import DeploymentSpec
    from quam.core.orchestrator import Orchestrator
    from quam.scenarios.runner import build_providers, MetricCollector

    cfg = DeploymentSpec.from_dict(spec_dict).to_scenario_config()
    power_backend = str((cfg.params or {}).get("power_backend", "analytic"))
    quantum_backend = str((cfg.params or {}).get("quantum_backend", "analytic"))
    providers = build_providers(power_backend=power_backend, quantum_backend=quantum_backend)
    collector = MetricCollector(step_s=cfg.step_s)
    Orchestrator(cfg, providers, on_step=collector.on_step).run()
    summary = collector.summary()
    summary["name"] = cfg.name
    return summary


def _check_integration_smoke() -> None:
    s = _run_summary(_DEMO)
    assert s["n_ticks"] == 30, f"expected 30 ticks, got {s['n_ticks']}"
    assert s["eens_kwh"] >= 0.0
    assert 59.0 <= s["mean_freq_hz"] <= 61.0, f"frequency out of band: {s['mean_freq_hz']}"
    assert s["served_kwh"] > 0.0, "no energy served — compiled config did not actually run the plant"
    print(f"[3] integration smoke: compiled ScenarioConfig ran end-to-end through the existing "
          f"build_providers/Orchestrator/MetricCollector (ticks={s['n_ticks']}, eens={s['eens_kwh']:.3f} kWh, "
          f"freq={s['mean_freq_hz']:.3f} Hz) OK (runs on default physics; deployment block is inert until Phase 2)")


def _check_determinism() -> None:
    a = _run_summary(_DEMO)
    b = _run_summary(_DEMO)
    assert a["eens_kwh"] == b["eens_kwh"] and a["served_kwh"] == b["served_kwh"], (
        f"same spec+seed not deterministic: {a['eens_kwh']} vs {b['eens_kwh']}"
    )
    print("[4] determinism: same spec + seed -> bit-identical summary OK")


def main() -> int:
    _check_round_trip()
    _check_compile_fields()
    _check_integration_smoke()
    _check_determinism()
    print("DEPLOY SPEC SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
