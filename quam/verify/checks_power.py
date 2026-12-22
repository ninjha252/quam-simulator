"""Power-plane checks. All stimulus is applied through existing model APIs."""
from __future__ import annotations

import math
import random
from time import perf_counter

from quam.power.dynamics import TransientDynamics, TransientDynamicsConfig


SWING = "Kundur, Power System Stability and Control (1994), ch. 11; QuAM dynamics.py equation."
IEEE = ("IEEE Std 1547-2018 frequency trips as reproduced in MISO Guideline Table 18; "
        "Category II ROCOF in Table 21. "
        "https://cdn.misoenergy.org/MISO%20Guideline%20for%20IEEE%20Std%201547388042.pdf")


def _row(id, feature, method, reference, citation, expected, tolerance, measured,
         verdict, notes, runtime):
    return dict(id=id, module="power", feature=feature, method=method,
                reference=reference, citation=citation, expected=expected,
                tolerance=tolerance, measured=measured, verdict=verdict,
                seed=2027, runtime_s=round(runtime, 6), notes=notes)


def swing(quick=False):
    start = perf_counter()
    cfg = TransientDynamicsConfig(ufls_enabled=False)
    model = TransientDynamics(cfg, p_rated_kw=150, seed=2027, dt_int_s=0.01)
    # Compute inertia independently from the configuration and source mix.
    # Do not call the model's aggregate-H helper for the expected value.
    H = max(.1, (cfg.h_smr_s*60 + cfg.h_gfm_inverter_s*0 + cfg.h_gfl_s*40)/100)
    f0, D, R = cfg.f_nominal_hz, cfg.d_pu_per_hz, cfg.droop_pct / 100
    delta_p = -5 / model.p_rated
    rocof_expected = delta_p * f0 / (2 * H)
    steady_expected = delta_p * f0 / (D + 1 / R)
    # Independent RK4 integration of the published two-state swing plus actuator ODE.
    def rhs(y):
        df, droop = y
        cmd = max(-0.3, min(0.3, -(1 / R) * df / f0))
        return ((delta_p + droop - D * df / f0) * f0 / (2 * H),
                (cmd - droop) / cfg.t_response_s)
    y = (0.0, 0.0)
    fine_nadir = f0
    duration = 45 if quick else 120
    for i in range(duration * 1000):
        dt = .001
        a = rhs(y)
        b = rhs(tuple(y[j] + dt * a[j] / 2 for j in range(2)))
        c = rhs(tuple(y[j] + dt * b[j] / 2 for j in range(2)))
        d = rhs(tuple(y[j] + dt * c[j] for j in range(2)))
        y = tuple(y[j] + dt * (a[j] + 2*b[j] + 2*c[j] + d[j]) / 6 for j in range(2))
        fine_nadir = min(fine_nadir, f0 + y[0])
    first_rocof = None
    for i in range(duration * 10):
        model.step(t_s=i*.1, dt_s=.1, gen_kw=100, load_kw=105,
                   smr_kw=60, solar_kw=20, wind_kw=20, is_islanded=True,
                   record=False)
        if first_rocof is None:
            first_rocof = model.max_rocof
    measured = dict(rocof_hz_s=-first_rocof, steady_df_hz=model.delta_f,
                    nadir_hz=model.nadir_hz, independent_rk4_nadir_hz=fine_nadir,
                    H_s=H, delta_p_pu=delta_p)
    errors = [abs((-first_rocof-rocof_expected)/rocof_expected),
              abs((model.delta_f-steady_expected)/steady_expected),
              abs((model.nadir_hz-fine_nadir)/(f0-fine_nadir))]
    return _row("V-P1", "Swing response", "Step 5 kW load on islanded transient model; independent RK4",
                "Swing equation with droop and first-order actuator", SWING,
                dict(rocof_hz_s=rocof_expected, steady_df_hz=steady_expected,
                     rk4_nadir_hz=fine_nadir), "2% relative for ROCOF, steady deviation and nadir depth",
                measured, "PASS" if max(errors) <= .02 else "FAIL",
                f"Relative errors: {[round(x, 6) for x in errors]}; UFLS disabled for isolated response.",
                perf_counter()-start)


def _ramp(model, freq, duration, dt=.01):
    initial = model._t_int
    first_trip = None
    for i in range(int(round(duration/dt))):
        model._t_int = initial + (i+1)*dt
        model.frequency_hz = freq
        model._update_trip(freq)
        if model.der_tripped and first_trip is None:
            first_trip = model._t_int - initial
    return first_trip


def trips(quick=False):
    start = perf_counter()
    cfg = TransientDynamicsConfig()
    results = {}
    for key, threshold, delay in (("uf1", cfg.uf1_hz, cfg.uf1_time_s),
                                  ("uf2", cfg.uf2_hz, cfg.uf2_time_s)):
        m = TransientDynamics(cfg, seed=2027, der_category="II")
        _ramp(m, threshold + .01, .2)
        before = m.der_tripped
        # Exercise just below and just above the clearing-time boundary.
        t = _ramp(m, threshold - .01, delay + .03)
        results[key] = dict(threshold_hz=threshold, configured_delay_s=delay,
                            trip_time_s=t, no_trip_above=not before)
    r = TransientDynamics(cfg, seed=2027, der_category="II")
    for i in range(80):
        r._t_int = i*.01
        r._track_rocof_window(60 - 2.1*i*.01)
    results["rocof"] = dict(category="II", limit_hz_s=r._rocof_limit,
                            exceeded=r.rocof_ride_through_exceeded,
                            der_tripped=r.der_tripped)
    ok = all(v["no_trip_above"] and v["trip_time_s"] is not None and
             abs(v["trip_time_s"] - v["configured_delay_s"]) <= .02
             for k, v in results.items() if k.startswith("uf"))
    ok &= results["rocof"]["exceeded"] and not results["rocof"]["der_tripped"]
    ok &= (cfg.uf1_hz, cfg.uf1_time_s, cfg.uf2_hz, cfg.uf2_time_s,
           r._rocof_limit) == (58.5, 300.0, 56.5, .16, 2.0)
    return _row("V-P2", "IEEE 1547 frequency trip envelope", "Frequency ramp into relay dwell logic",
                "Category II UF1 58.5 Hz/300 s, UF2 56.5 Hz/0.16 s; ROCOF ride-through 2 Hz/s",
                IEEE, {"uf1": [58.5, 300], "uf2": [56.5, .16], "rocof_II": 2.0},
                "trip time within 20 ms; exact thresholds", results,
                "PASS" if ok else "FAIL",
                "The 20 ms allowance is two 10 ms relay ticks: threshold onset and latch can each "
                "be observed on the next sample. ROCOF is a ride-through no-trip limit; the "
                "code flags exceedance but does not trip. OF1=61.2 Hz follows the MISO setting.",
                perf_counter()-start)


def ufls(quick=False):
    start = perf_counter()
    cfg = TransientDynamicsConfig()
    m = TransientDynamics(cfg, seed=2027)
    results = []
    dt = .01
    for index, (threshold, fraction) in enumerate(cfg.ufls_stages):
        # Advance above threshold, then hold below it for one relay dwell.
        m._t_int += dt
        m._update_ufls(threshold + .01)
        before = m.ufls_shed_frac
        onset = m._t_int
        fired = None
        for i in range(30):
            m._t_int = onset + (i+1)*dt
            m._update_ufls(threshold - .01)
            if m.ufls_stage == index+1:
                fired = m._t_int - onset
                break
        results.append(dict(stage=index+1, setpoint_hz=threshold,
                            configured_fraction=fraction,
                            actual_increment=m.ufls_shed_frac-before,
                            configured_delay_s=cfg.ufls_relay_delay_s,
                            firing_delay_s=fired))
    ok = all(r["firing_delay_s"] is not None and
             abs(r["actual_increment"]-r["configured_fraction"]) < 1e-12 and
             abs(r["firing_delay_s"]-cfg.ufls_relay_delay_s) <= .0200000001 for r in results)
    return _row("V-P3", "UFLS stages", "Hold each relay below setpoint until latch",
                "Configured utility schedule, QuAM TransientDynamicsConfig", "QuAM project configuration; "
                "The schedule follows SEL/Xcel relay settings; delay is project-owned.",
                [list(x) for x in cfg.ufls_stages], "fraction exact, delay within 20 ms", results,
                "PASS" if ok else "FAIL", "Configuration acceptance check, not external validation of utility "
                "settings. The 20 ms allowance covers two 10 ms relay ticks: threshold onset and "
                "latch sampling; shed fraction is checked exactly.",
                perf_counter()-start)


def ac_flow(quick=False):
    start = perf_counter()
    try:
        import pandapower as pp
        import pandapower.networks as nw
        from quam.power.solver import SolverPowerProvider
        from quam.core.config import ScenarioConfig
        p = SolverPowerProvider()
        p.setup(ScenarioConfig(name="verify_33bus", seed=2027, feeder="case33bw",
                               n_microgrids=2), random.Random(2027))
        if p.backend != "pandapower" or p.feeder.name != "case33bw":
            raise RuntimeError(f"QuAM backend={p.backend}; feeder={getattr(p.feeder, 'name', None)}")
        # Restore stock base-case elements; disable QuAM's added zero-injection elements.
        p.net.load.loc[:, "in_service"] = True
        p.net.sgen.loc[:, "in_service"] = True
        p.net.load.loc[list(p._node_load_idx.values()), "in_service"] = False
        p.net.sgen.loc[list(p._node_sgen_idx.values()), "in_service"] = False
        p._runpp()
        direct = nw.case33bw()
        pp.runpp(direct, numba=False, calculate_voltage_angles=True)
        a, b = p.net.res_bus.vm_pu, direct.res_bus.vm_pu
        losses = float(p.net.res_line.pl_mw.sum()*1000)
        bus = int(a.idxmin())
        measured = dict(quam_loss_kw=losses, direct_loss_kw=float(direct.res_line.pl_mw.sum()*1000),
                        quam_min_voltage_pu=float(a.min()), quam_min_bus_index=bus,
                        quam_min_physical_bus=bus+1,
                        direct_min_bus_index=int(b.idxmin()),
                        direct_min_physical_bus=int(b.idxmin())+1,
                        max_abs_voltage_difference_pu=float((a-b).abs().max()),
                        stock_restored=True)
        # No original Baran-Wu table was available locally. The published-value
        # comparison is reported as unverified, even when the pandapower parity passes.
        parity = math.isfinite(measured["max_abs_voltage_difference_pu"]) and measured["max_abs_voltage_difference_pu"] < 1e-8
        return _row("V-P4", "IEEE 33-bus AC power flow", "QuAM solver path with stock case restored vs direct runpp",
                    "Baran and Wu 1989 base case losses and minimum voltage/bus",
                    "Baran and Wu, IEEE Transactions on Power Delivery 4(2), 1989, DOI:10.1109/61.25627; "
                    "published numeric table unverified. pandapower networks.case33bw is the direct baseline; "
                    "index 17 denotes physical bus 18.",
                    "reference UNVERIFIED", "max |V_QuAM-V_direct| < 1e-8 pu", measured,
                    "reference UNVERIFIED" if parity else "FAIL", "Direct parity is "
                    + ("within" if parity else "outside") + " the 1e-8 pu limit; published 1989 values need source confirmation. "
                    "The normal QuAM microgrid path strips stock loads, so it is not the published base case.",
                    perf_counter()-start)
    except ImportError as exc:
        return _row("V-P4", "IEEE 33-bus AC power flow", "QuAM vs pandapower", "Baran and Wu 1989",
                    "DOI:10.1109/61.25627", None, None, None, "SKIPPED", str(exc), perf_counter()-start)
    except Exception as exc:
        return _row("V-P4", "IEEE 33-bus AC power flow", "QuAM vs pandapower", "Baran and Wu 1989",
                    "DOI:10.1109/61.25627", None, None, None, "FAIL", repr(exc), perf_counter()-start)


def run(quick=False):
    return [swing(quick), trips(quick), ufls(quick), ac_flow(quick)]
