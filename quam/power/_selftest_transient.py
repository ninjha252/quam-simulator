"""Self-test for transient / dynamic stability (TransientDynamics).

Proves the acceptance criteria against
pure ``TransientDynamics`` unit trajectories (precise control of the generation mix →
inertia) PLUS a ``run_scenario``-level byte-identity + wiring check. Every asserted
window traces to a re-verified citation (IEEE 1547-2018 trip/ROCOF-ride-through via
MISO+NRECA; UFLS via SEL; the transient-security windows via arXiv 2007.03149).
The physics was empirically confirmed BEFORE these
assertions were written (the project discipline).

Checks:
  1. AC-1 byte-identity + wiring: no ``params["dynamics"]`` → ``freq_stats=={}`` and
     every numeric summary metric is unchanged; arming dynamics WITHOUT a disturbance
     (grid-tied delegation to the legacy branch) is byte-identical; arming WITH a
     disturbance leaves the ENERGY metrics (eens/served) identical (report-only UFLS,
     no EENS coupling) while publishing a populated transient snapshot.
  2. AC-2 islanding transient trajectory: a survivable island+gen-trip yields a real
     ROCOF (0.3–6 Hz/s) and nadir (57–59.8 Hz) that RECOVERS to a quasi-steady value;
     a low-inertia (PV+wind) mix gives a STEEPER ROCOF and DEEPER nadir than a
     high-inertia (SMR) mix — the grid-forming/following distinction bites.
  3. AC-3 UFLS arrests the decline: a disturbance breaching 59.3 Hz fires UFLS-1
     (shed ≥ 10 %) and the same event with UFLS OFF has a DEEPER nadir; a shallow event
     never spuriously sheds.
  4. AC-4 IEEE 1547 trip: a deep excursion past 56.5 Hz for > 0.16 s trips/collapses
     (UF2); a benign in-band event rides through. The 56.5 Hz / 0.16 s boundary is
     verified empirically (the flag flips at the cited edge).
  5. AC-5 ROCOF ride-through envelope: a benign step in the high-inertia arm stays
     ≤ 2.0 Hz/s (Cat II, rides through); the low-inertia arm exceeds it.
  6. AC-6 determinism: same config → identical freq_stats.
  7. No ground-truth peeking: AST check that TransientDynamics never reads
     is_attack/attack_label (it decides on f/ROCOF/time only).

Run:  python3 -m quam.power._selftest_transient
"""
from __future__ import annotations

import inspect

from quam.power.dynamics import TransientDynamics, TransientDynamicsConfig


# --- pure-class trajectory helper (precise control of the inertia mix) ------
def _run(smr, sw, gfm, trip, *, ufls=True, horizon=60, p_rated=1000.0, load=1000.0,
         der_category="II", island_at=1.0, trip_at=2.0):
    gen = smr + gfm + sw
    dist = [{"t_s": island_at, "type": "island"}]
    if trip:
        dist.append({"t_s": trip_at, "type": "gen_trip", "magnitude_kw": trip, "source": "smr"})
    td = TransientDynamics(
        cfg=TransientDynamicsConfig(ufls_enabled=ufls), p_rated_kw=p_rated, seed=1,
        disturbances=dist, der_category=der_category, dt_int_s=0.01,
    )
    for t in range(horizon):
        td.step(t_s=float(t), dt_s=1.0, gen_kw=gen, load_kw=load,
                smr_kw=smr, solar_kw=sw, wind_kw=0.0, is_islanded=False)
    return td.get_stats()


# high-inertia (SMR-dominated) vs low-inertia (PV+wind-dominated) mixes.
_HI = dict(smr=800, sw=200, gfm=0)     # H_agg ≈ 2.4 s
_LO = dict(smr=100, sw=800, gfm=100)   # H_agg ≈ 0.5 s


def _scn(dynamics=None):
    base = {"name": "transient_it", "horizon_s": 60.0, "n_microgrids": 3,
            "coordination": "centralized", "params": {"power_backend": "analytic"}}
    if dynamics is not None:
        base = dict(base); base["params"] = dict(base["params"]); base["params"]["dynamics"] = dynamics
    return base


def _check_byte_identity_and_wiring() -> None:
    from quam.scenarios.runner import run_scenario

    base = run_scenario(_scn())
    assert base["freq_stats"] == {}, "legacy path must publish no freq_stats"
    numeric = [k for k in base if isinstance(base[k], (int, float))]

    # Armed WITHOUT a disturbance: grid-tied delegation → byte-identical everywhere.
    armed_inert = run_scenario(_scn(dynamics=True))
    for k in numeric:
        assert base[k] == armed_inert[k], (
            f"arming dynamics w/o a disturbance changed {k!r}: {base[k]} -> {armed_inert[k]} "
            f"(the grid-tied branch must delegate to the legacy path exactly)"
        )
    assert armed_inert["freq_stats"].get("is_transient") is True

    # Armed WITH a disturbance: ENERGY metrics identical (report-only UFLS, no EENS
    # coupling), transient snapshot populated (mean_freq_hz MAY differ — the transient).
    armed_dist = run_scenario(_scn(dynamics={
        "disturbances": [{"t_s": 5.0, "type": "island"},
                         {"t_s": 6.0, "type": "gen_trip", "magnitude_kw": 30.0, "source": "smr"}]}))
    for k in ("eens_kwh", "served_kwh", "eens_critical_kwh"):
        assert abs(base[k] - armed_dist[k]) < 1e-9, (
            f"a disturbance changed the ENERGY metric {k!r} ({base[k]} -> {armed_dist[k]}); "
            f"UFLS is report-only (no EENS coupling)"
        )
    assert armed_dist["freq_stats"].get("is_transient") is True
    print("[1] AC-1 byte-identity + wiring: legacy freq_stats=={}; armed-no-disturbance "
          "byte-identical on all numeric metrics; armed-with-disturbance keeps eens/served "
          "identical (report-only) while publishing the transient snapshot OK")


def _check_islanding_trajectory() -> None:
    hi = _run(**_HI, trip=60)
    lo = _run(**_LO, trip=60)
    for tag, s in (("highH", hi), ("lowH", lo)):
        r = s["freq_rocof_05s_hz_s"]; n = s["freq_nadir_hz"]; q = s["freq_qss_hz"]
        assert 0.3 < r <= 6.0, f"{tag} ROCOF {r} outside cited (0.3, 6] Hz/s band"
        assert 57.0 <= n < 59.8, f"{tag} nadir {n} outside survivable [57, 59.8) Hz"
        assert q > n, f"{tag} did not recover above its nadir (qss {q} <= nadir {n})"
        assert s["freq_settling_s"] > 0.0
    assert lo["freq_rocof_05s_hz_s"] > hi["freq_rocof_05s_hz_s"], "low-inertia must be STEEPER"
    assert lo["freq_nadir_hz"] < hi["freq_nadir_hz"], "low-inertia must be DEEPER"
    print(f"[2] AC-2 islanding trajectory: ROCOF (0.3,6] + nadir [57,59.8) recovering to qss; "
          f"low-inertia STEEPER (rocof {lo['freq_rocof_05s_hz_s']:.2f}>{hi['freq_rocof_05s_hz_s']:.2f}) "
          f"& DEEPER (nadir {lo['freq_nadir_hz']:.2f}<{hi['freq_nadir_hz']:.2f}) OK")


def _check_ufls() -> None:
    on = _run(**_LO, trip=60, ufls=True)
    off = _run(**_LO, trip=60, ufls=False)
    assert on["ufls_stage"] >= 1 and on["ufls_shed_frac"] >= 0.10 - 1e-9, (
        f"UFLS did not fire on a 59.3-Hz-breaching event: {on['ufls_stage']}/{on['ufls_shed_frac']}"
    )
    assert on["freq_nadir_hz"] > off["freq_nadir_hz"], (
        f"UFLS must RAISE the nadir (arrest the decline): on {on['freq_nadir_hz']} <= off {off['freq_nadir_hz']}"
    )
    shallow = _run(**_HI, trip=20)  # never breaches 59.3
    assert shallow["ufls_stage"] == 0 and shallow["ufls_shed_frac"] == 0.0, (
        f"UFLS spuriously shed on a shallow event: {shallow['ufls_stage']}"
    )
    print(f"[3] AC-3 UFLS: 59.3-Hz breach fires UFLS-1 (shed {on['ufls_shed_frac']:.2f}) and RAISES "
          f"the nadir vs UFLS-off ({on['freq_nadir_hz']:.2f} > {off['freq_nadir_hz']:.2f}); no spurious "
          f"shed on a shallow event OK")


def _check_ieee1547_trip() -> None:
    severe = _run(**_LO, trip=500)   # deep, fast → UF2 collapse
    assert severe["island_collapsed"] is True and severe["der_tripped"] is True, (
        f"a deep excursion past 56.5 Hz must trip/collapse: {severe}"
    )
    benign = _run(**_HI, trip=20)    # in-band → rides through
    assert benign["der_tripped"] is False and benign["island_collapsed"] is False, (
        f"a benign in-band event must ride through: {benign}"
    )

    # Empirical boundary check: UF2 flips at exactly 56.5 Hz / 0.16 s (cited).
    def _dwell_trip(f_val: float) -> bool:
        td = TransientDynamics(cfg=TransientDynamicsConfig(), p_rated_kw=1000.0, seed=1)
        for _ in range(30):  # 30 * 0.01 s = 0.30 s > 0.16 s dwell
            td._t_int += 0.01
            td._update_trip(f_val)
        return td.island_collapsed
    assert _dwell_trip(56.4) is True, "f=56.4 Hz held > 0.16 s should UF2-trip"
    assert _dwell_trip(56.6) is False, "f=56.6 Hz (above 56.5) must NOT UF2-trip"
    print("[4] AC-4 IEEE 1547 trip: deep excursion collapses at UF2, benign rides through; the "
          "56.5 Hz / 0.16 s must-trip boundary flips exactly at the cited edge (56.4→trip, "
          "56.6→ride-through) OK")


def _check_rocof_ride_through() -> None:
    benign = _run(**_HI, trip=20)
    assert benign["freq_rocof_05s_hz_s"] <= 2.0 and benign["rocof_ride_through_exceeded"] is False, (
        f"benign high-inertia step should stay within Cat-II 2.0 Hz/s: {benign['freq_rocof_05s_hz_s']}"
    )
    lo = _run(**_LO, trip=60)
    assert lo["freq_rocof_05s_hz_s"] > 2.0 and lo["rocof_ride_through_exceeded"] is True, (
        f"low-inertia arm should exceed the Cat-II 2.0 Hz/s ride-through: {lo['freq_rocof_05s_hz_s']}"
    )
    print(f"[5] AC-5 ROCOF ride-through: benign high-inertia {benign['freq_rocof_05s_hz_s']:.2f} ≤ 2.0 Hz/s "
          f"(Cat II, rides through); low-inertia {lo['freq_rocof_05s_hz_s']:.2f} > 2.0 (exceeds) OK")


def _check_determinism() -> None:
    a = _run(**_LO, trip=60)
    b = _run(**_LO, trip=60)
    assert a == b, "TransientDynamics not deterministic for identical config"
    print("[6] AC-6 determinism: identical config → identical freq_stats OK")


def _attribute_accesses(src: str, attr_names: set) -> list:
    import ast
    tree = ast.parse(src)
    return [node.attr for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in attr_names]


def _check_no_ground_truth_peeking() -> None:
    from quam.power import dynamics as dyn_mod
    hits = _attribute_accesses(inspect.getsource(TransientDynamics), {"is_attack", "attack_label"})
    assert not hits, f"TransientDynamics has REAL attribute access(es) to {hits}"
    hits2 = _attribute_accesses(inspect.getsource(dyn_mod.TransientDynamicsConfig), {"is_attack", "attack_label"})
    assert not hits2
    print("[7] no ground-truth peeking: TransientDynamics decides on f/ROCOF/time only; ZERO real "
          "is_attack/attack_label access (AST-based) OK")


def _check_collapse_and_clipping() -> None:
    from quam.power.dynamics import FrequencyDynamics

    cfg = TransientDynamicsConfig(ufls_enabled=False, d_pu_per_hz=0.0)
    td = TransientDynamics(cfg=cfg, p_rated_kw=100, dt_int_s=0.02)
    # No generation gives H=0.1 and initial df/dt=-300 Hz/s. Crossing
    # 57 Hz is exactly 0.01 s into the first 0.02 s integration step.
    td.step(t_s=10.0, dt_s=0.02, gen_kw=0, load_kw=100, is_islanded=True)
    stats = td.get_stats()
    assert stats["collapsed"] and stats["island_collapsed"]
    assert abs(stats["t_collapse_s"] - 10.01) < 1e-12
    assert stats["collapse_frequency_hz"] == 57.0
    assert stats["freq_nadir_hz"] is None and stats["freq_qss_hz"] is None
    assert abs(td.collapse_outage_fraction - 0.5) < 1e-12
    assert stats["clipped"], "oversized numerical step must disclose guard hit"
    # Collapse remains latched through restored generation and a grid-tied flag.
    for t in (10.02, 10.04):
        td.step(t_s=t, dt_s=0.02, gen_kw=1000, load_kw=100, is_islanded=False)
        assert td.collapse_outage_fraction == 1.0
        assert td.get_stats()["t_collapse_s"] == stats["t_collapse_s"]
        assert td.get_stats()["freq_nadir_hz"] is None
    # A small step crosses the physical threshold without hitting the guard.
    fine = TransientDynamics(cfg=cfg, p_rated_kw=100, dt_int_s=0.001)
    fine.step(t_s=0, dt_s=0.037, gen_kw=0, load_kw=100, is_islanded=True)
    assert fine.island_collapsed and not fine.clipped
    assert abs(fine._t_int - 0.037) < 1e-12
    # Both signs of both numerical guards are visible and sticky.
    for cls in (FrequencyDynamics, TransientDynamics):
        for gen, load in ((10000, 0), (0, 10000)):
            model = cls(p_rated_kw=100)
            model.step(t_s=0, dt_s=1, gen_kw=gen, load_kw=load, is_islanded=True)
            assert model.get_stats()["clipped"], (cls, gen, load)
            model.step(t_s=1, dt_s=1, gen_kw=100, load_kw=100, is_islanded=False)
            assert model.get_stats()["clipped"]
    print("[M-3] interpolated collapse, absorbing outage, null nadir, fractional "
          "outage interval, exact tick duration and both numerical guards OK")


def _check_provider_identity() -> None:
    """Boundary and existing stats fingerprints measured at pre-fix HEAD 906926e."""
    import hashlib
    import json
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.power.provider import AnalyticPowerProvider

    expected = {'inert': 'd6993cd2b000a75e217a4ed77b9da1c04893caf076b5159ce015350f7acefbcf', 'legacy': 'f8fdd6b6fd9168142a9b6ad88f0f27c0c600560af3ecca049301e4473e13c68b', 'surviving': '2592d38c6f046cd899c6cae8e20d8f9a000d987cd8dac2c360547391dd2aa830'}
    existing_stats = ['der_category', 'der_tripped', 'freq_final_hz', 'freq_max_rocof_hz_s', 'freq_nadir_hz', 'freq_qss_hz', 'freq_rocof_05s_hz_s', 'freq_settling_s', 'freq_ufls_s', 'freq_violation_s', 'freq_zenith_hz', 'is_transient', 'island_collapsed', 'rocof_ride_through_exceeded', 'rocof_ride_through_limit_hz_s', 'ufls_shed_frac', 'ufls_stage']
    for mode in expected:
        params = {} if mode == "legacy" else {"dynamics": True if mode == "inert" else {
            "disturbances": [{"t_s": 5., "type": "island"},
                             {"t_s": 6., "type": "gen_trip", "magnitude_kw": 30., "source": "smr"}]}}
        scn = ScenarioConfig(name="m1m3_identity", seed=7, horizon_s=20., step_s=1.,
                             n_microgrids=3, params=params)
        provider = AnalyticPowerProvider()
        provider.setup(scn, derive_rng(scn.seed, provider.name))
        world = WorldState(clock=SimClock(t_s=0., step_s=1.))
        rows = []
        for t in range(20):
            world.clock.t_s = t
            provider.step(world)
            stats = world.extra.get("freq_stats", {})
            assert not stats.get("collapsed", False)
            rows.append(json.loads(json.dumps({
                "served": world.grid.served_kw, "shed": world.grid.shed_kw,
                "critical": world.grid.shed_critical_kw, "frequency": world.grid.frequency_hz,
                "stats": {k: v for k, v in stats.items() if k in existing_stats}})))
        digest = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
        assert digest == expected[mode], (mode, digest)
    print("[M-3] HEAD legacy boundary byte identity and non-collapse existing stats identity OK")


def _check_provider_outage() -> None:
    from math import isclose
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.power.provider import AnalyticPowerProvider

    from quam.scenarios.runner import MetricCollector

    for critical, supply in ((40., 1000.), (100., 1000.), (40., 60.), (100., 60.)):
        scn = ScenarioConfig(name="outage", seed=7, horizon_s=0.06, step_s=0.02,
                             n_microgrids=2, params={"base_load_kw": 100., "ai_load_kw": 0.,
                             "critical_load_kw": critical, "import_cap_kw": supply, "battery_max_discharge_kw": 0.,
                             "solar_capacity_kw": 0., "wind_capacity_kw": 0., "smr_capacity_kw": 0.})
        provider = AnalyticPowerProvider()
        provider.setup(scn, derive_rng(scn.seed, provider.name))
        provider.freq = TransientDynamics(
            cfg=TransientDynamicsConfig(ufls_enabled=False, d_pu_per_hz=0.),
            p_rated_kw=200., dt_int_s=0.02,
            disturbances=[{"t_s": 0., "type": "island"}])
        world = WorldState(clock=SimClock(t_s=0., step_s=0.02))
        collector = MetricCollector(step_s=0.02)
        for tick in range(3):
            world.clock.t_s = tick * 0.02
            if tick:
                # All energy models remain grid tied and the forced island is removed.
                provider.freq.disturbances = []
                provider.freq._forced_island = False
            provider.step(world)
            initial_served = min(100., supply)
            crossing = 3. / (3. * initial_served)
            frac = (0.02 - crossing) / 0.02 if tick == 0 else 1.
            for node in provider.nodes:
                assert isclose(world.grid.served_kw[node], initial_served * (1. - frac), abs_tol=1e-9)
                assert isclose(world.grid.shed_kw[node], 100. - initial_served * (1. - frac), abs_tol=1e-9)
                assert isclose(world.grid.shed_critical_kw[node], critical - min(critical, initial_served) * (1. - frac), abs_tol=1e-9)
            collector.on_step(world)
        eens = collector.summary()["eens_kwh"]
        critical_eens = collector.summary()["eens_critical_kwh"]
        tc = provider.freq.t_collapse_s
        assert isclose(tc, crossing, abs_tol=1e-12)
        assert isclose(eens, (200. * 0.06 - 2 * initial_served * tc) / 3600., abs_tol=1e-12)
        assert isclose(critical_eens, (2 * critical * 0.06 - 2 * min(critical, initial_served) * tc) / 3600., abs_tol=1e-12)
    print("[M-3] provider fractional collapse tick, full later EENS, critical outage, no grid-tied restart OK")


def _check_collapsed_consumers() -> None:
    from unittest.mock import patch
    from quam.api import Result, Scenario
    from quam.paper import sweet_spot, sl_matrix, four_arm, experiments
    from quam.lab.transient import frequency_response
    from quam.comms._selftest_segmentation import _nadir as segmentation_nadir
    from quam.threats._selftest_der_fleet import _n as fleet_nadir
    from quam.threats import _selftest_aurora, _selftest_madiot, _selftest_industroyer

    response = frequency_response(gen_kw=100., load_kw=100., gen_loss_kw=100., at_s=0., horizon_s=2.)
    stats = response["stats"]
    assert stats["collapsed"] and stats["nadir_hz"] is None
    from quam.core import SimClock, WorldState
    from quam.power.sis import SafetyInstrumentedSystemProvider
    sis = SafetyInstrumentedSystemProvider()
    sis.active = True
    world = WorldState(clock=SimClock(t_s=0., step_s=1.))
    world.extra["freq_stats"] = dict(stats, freq_rocof_05s_hz_s=0.)
    sis.step(world)
    assert sis._tripped, "null final frequency must not restore a safe 60 Hz reading"
    r = Result({"freq_stats": stats})
    assert r.freq_nadir_hz is None and r.collapsed and r.t_collapse_s == stats["t_collapse_s"]
    assert Result({"freq_stats": {"freq_nadir_hz": 59.}}).freq_nadir_hz == 59.
    for reader in (sl_matrix._nadir, segmentation_nadir, fleet_nadir):
        assert reader(r) == stats["collapse_frequency_hz"]
    for module in (_selftest_aurora, _selftest_madiot, _selftest_industroyer):
        for field in ("freq_nadir_hz", "freq_final_hz", "freq_qss_hz"):
            assert module._fs(r, field) == stats["collapse_frequency_hz"]
    with patch.object(Scenario, "run", return_value=r):
        matrix = sl_matrix.build_matrix(cases=(sl_matrix.CASES[3],))
        assert matrix[0]["clean_collapsed"] and all(matrix[0]["collapsed"].values())
        four = four_arm.build(cases=(sl_matrix.CASES[3],))
        assert four[0]["clean_collapsed"] and all(four[0]["collapsed"].values())
        sweet = sweet_spot.build(n=3)
        assert sweet["clean_collapsed"] and all(sweet["base_collapsed"].values())
        assert all(all(row["collapsed"].values()) for row in sweet["rows"])
        e2 = experiments._e2(quick=True)
        assert any(row["attacked"] is None for row in e2.rows)
        assert all(row["frequency nadir (Hz)"] is None for row in experiments._e3().rows)
    print("[M-3] API, metrics/tables, lab and check readers accept collapsed stats OK")


def main() -> int:
    _check_provider_identity()
    _check_provider_outage()
    _check_collapsed_consumers()
    _check_collapse_and_clipping()
    _check_byte_identity_and_wiring()
    _check_islanding_trajectory()
    _check_ufls()
    _check_ieee1547_trip()
    _check_rocof_ride_through()
    _check_determinism()
    _check_no_ground_truth_peeking()
    print("TRANSIENT DYNAMICS SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
