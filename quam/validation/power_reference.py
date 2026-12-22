"""Pure helpers for the V3b power cross-check (no ANDES, no QuAM-core mutation).

* ``derive_quam_params``: aggregate ANDES case data into the parameters of QuAM's
  ``TransientDynamicsConfig`` (every step documented, nothing tuned).
* ``run_quam_trace``: drive ``quam.power.dynamics.TransientDynamics`` with a load step.
* ``metrics``: ONE post-processing function applied to both traces.
* ``closed_form_nadir``: single-machine closed-form nadir of QuAM's OWN linear equations
  (self-consistency check, NOT external validation).
"""
from __future__ import annotations

import math

import numpy as np


# ---------------------------------------------------------------------------
# 1. Aggregate-parameter derivation from the ANDES case data
# ---------------------------------------------------------------------------

def derive_quam_params(case: dict) -> dict:
    """Derive aggregate QuAM parameters from the worker's case data.

    Base: S_base = sum of generator ratings (MVA). Conventions (all pu on S_base):
      H_sys     = sum(H_i S_i) / S_base,  H_i = M_i,sysbase * Sb / (2 S_i)
      D_sys     = sum(D_i + Dt_i) * Sb / S_base   (GENROU D plus TGOV1 turbine damping,
                  both per unit speed deviation on the 100 MVA system base)
      1/R_sys   = sum(Sb / R_i,sysbase) / S_base  (R_i,sysbase = R_i,machine * Sb / S_i)
      tau_gov   = Elmore (first-moment) delay of the TGOV1 chain valve lag T1 and turbine
                  lead-lag (1+T2 s)/(1+T3 s):  T1 + T3 - T2, weighted by 1/R_i. A single
                  first-order lag has delay = its time constant, so this is the QuAM
                  ``t_response_s`` whose step response has the same mean delay.
    The default first-order actuator cannot represent the turbine lead-lag (instant partial
    response): a known structural difference, reported not tuned. The optional ``tgov1``
    governor does represent it, using gov_t{1,2,3}_s = the 1/R-weighted means of T1, T2, T3.
    """
    sb = float(case["sbase_mva"])
    gens = case["generators"]
    s_i = {g["idx"]: float(g["Sn_mva"]) for g in gens}
    s_base = sum(s_i.values())
    h_sys = sum(g["H_s"] * g["Sn_mva"] for g in gens) / s_base
    d_gen = sum(float(g["D_sysbase"]) for g in gens)
    govs = case["governors"]
    d_turb = sum(float(g["Dt_sysbase"]) for g in govs)
    d_sys = (d_gen + d_turb) * sb / s_base
    w = [sb / float(g["R_sysbase"]) for g in govs]            # S_i / R_i,machine (MVA)
    inv_r = sum(w) / s_base
    r_sys = 1.0 / inv_r
    t_e_i = [float(g["T1"]) + float(g["T3"]) - float(g["T2"]) for g in govs]
    tau = sum(wi * ti for wi, ti in zip(w, t_e_i)) / sum(w)
    gov_t = [sum(wi * float(g[k]) for wi, g in zip(w, govs)) / sum(w) for k in ("T1", "T2", "T3")]
    p_gen0_mw = sum(case["governor_pout_initial_sysbase"]) * sb
    return {
        "s_base_mva": s_base, "H_sys_s": h_sys, "D_sys_pu": d_sys,
        "R_sys_pu": r_sys, "droop_pct": 100.0 * r_sys,
        "tau_gov_elmore_s": tau, "tau_gov_per_unit_s": t_e_i,
        "gov_t1_s": gov_t[0], "gov_t2_s": gov_t[1], "gov_t3_s": gov_t[2],
        "p_gen0_mw": p_gen0_mw,
        "fn_hz": float(case["fn_hz"]),
        "step_mw": float(case["disturbance"]["mw"]),
        "t_step_s": float(case["disturbance"]["t_s"]),
        "step_pu": float(case["disturbance"]["mw"]) / s_base,
    }


# ---------------------------------------------------------------------------
# 2. QuAM side
# ---------------------------------------------------------------------------

def run_quam_trace(par: dict, tf_s: float, dt_s: float = 0.02, *, governor_model: str = "lag"):
    """Return (t, f_hz, extras) from QuAM's TransientDynamics for the load step.

    ``governor_model`` "lag" (default) uses the first-order lag with t_response_s; "tgov1"
    uses the valve lag plus turbine lead-lag with the gov_t{1,2,3}_s constants of ``par``.
    """
    from quam.power.dynamics import TransientDynamics, TransientDynamicsConfig
    cfg = TransientDynamicsConfig(
        f_nominal_hz=par["fn_hz"], h_smr_s=par["H_sys_s"], d_pu_per_hz=par["D_sys_pu"],
        droop_pct=par["droop_pct"], t_response_s=par["tau_gov_elmore_s"],
        ufls_enabled=False)
    if governor_model == "tgov1":
        cfg.governor_model = "tgov1"
        cfg.gov_t1_s, cfg.gov_t2_s, cfg.gov_t3_s = (
            par["gov_t1_s"], par["gov_t2_s"], par["gov_t3_s"])
    elif governor_model != "lag":
        raise ValueError(f"unknown governor_model {governor_model!r}")
    p_kw = par["s_base_mva"] * 1000.0
    dyn = TransientDynamics(
        cfg=cfg, p_rated_kw=p_kw, seed=0, dt_int_s=0.01,
        disturbances=[{"type": "load_step", "t_s": par["t_step_s"],
                       "magnitude_kw": par["step_mw"] * 1000.0}])
    gen_kw = par["p_gen0_mw"] * 1000.0
    n = int(round(tf_s / dt_s))
    t, f = [0.0], [dyn.frequency_hz]
    max_droop_state = 0.0
    for k in range(n):
        tk = k * dt_s
        dyn.step(t_s=tk, dt_s=dt_s, gen_kw=gen_kw, load_kw=gen_kw, smr_kw=gen_kw,
                 is_islanded=True, record=False)
        t.append(tk + dt_s)
        f.append(dyn.frequency_hz)
        max_droop_state = max(max_droop_state, abs(dyn._droop_state))
    extras = {"max_abs_droop_state_pu": max_droop_state,
              "droop_clamp_pu": 0.3, "stats": dyn.get_stats()}
    return np.asarray(t), np.asarray(f), extras


# ---------------------------------------------------------------------------
# 3. One metrics function for both traces
# ---------------------------------------------------------------------------

def to_grid(t, f, dt=0.02):
    """Resample on a uniform grid (drops duplicate time stamps, keeps the last)."""
    t = np.asarray(t, dtype=float)
    f = np.asarray(f, dtype=float)
    keep = np.append(t[1:] > t[:-1], True)
    tg = np.arange(0.0, t[-1] + 1e-9, dt)
    return tg, np.interp(tg, t[keep], f[keep])


def metrics(t, f, t_event, rocof_window_s=0.5, final_window_s=10.0, band_frac=0.1):
    """Frequency metrics from a (t, f) trace. Same code for ANDES and QuAM.

    pre_event_hz: mean f for t < t_event.
    nadir_hz / t_nadir_s: minimum f after the event and its delay after the event.
    rocof_hz_s: least-squares slope of f over [t_event, t_event + rocof_window_s].
    settling_hz: mean f over the last ``final_window_s`` seconds; ``settled`` is True when
        the least-squares slope there is below 2e-3 Hz/s in magnitude.
    settling_time_s: delay after the event after which f stays within
        ``band_frac`` of the settled deviation (min 0.005 Hz) of settling_hz.
    """
    tg, fg = to_grid(t, f)
    pre = fg[tg < t_event - 1e-9]
    f_pre = float(pre.mean())
    post = tg >= t_event - 1e-9
    i0 = int(np.argmax(post))
    k = i0 + int(np.argmin(fg[post]))
    nadir, t_nadir = float(fg[k]), float(tg[k])
    w = (tg >= t_event - 1e-9) & (tg <= t_event + rocof_window_s + 1e-9)
    rocof = float(np.polyfit(tg[w], fg[w], 1)[0])
    fin = tg >= tg[-1] - final_window_s
    f_set = float(fg[fin].mean())
    slope_fin = float(np.polyfit(tg[fin], fg[fin], 1)[0])
    band = max(0.005, band_frac * abs(f_set - f_pre))
    out_band = np.where(np.abs(fg - f_set) > band)[0]
    t_settle = float(tg[out_band[-1] + 1] - t_event) if len(out_band) and out_band[-1] + 1 < len(tg) else 0.0
    return {
        "pre_event_hz": f_pre, "nadir_hz": nadir, "nadir_depth_hz": f_pre - nadir,
        "t_nadir_s": t_nadir - t_event, "rocof_hz_s": rocof,
        "settling_hz": f_set, "settling_dev_hz": f_pre - f_set,
        "settled": bool(abs(slope_fin) < 2e-3), "final_slope_hz_s": slope_fin,
        "settling_time_s": t_settle, "settling_band_hz": band,
    }


# ---------------------------------------------------------------------------
# 4. Closed form of QuAM's own linear equations (SELF-CONSISTENCY)
# ---------------------------------------------------------------------------

def closed_form_nadir(h_s, r_pu, tau_s, step_pu, f0_hz, d_pu=0.0):
    """Nadir of  2H x' = -p - D x + g,  tau g' = -x/R - g  (x = df/f0, p = load step pu).

    D = 0 only. x(t) = -pR [1 - e^{-s t}(cos wd t + ((s - A)/wd) sin wd t)],
    s = 1/(2 tau), wn^2 = 1/(2 H R tau), A = tau wn^2, wd = sqrt(wn^2 - s^2) (needs wn > s).
    Returns dict with nadir deviation (Hz, negative), time to nadir, steady deviation, or
    None when D != 0 or the response is overdamped.
    """
    if abs(d_pu) > 0.0:
        return None
    wn2 = 1.0 / (2.0 * h_s * r_pu * tau_s)
    s = 1.0 / (2.0 * tau_s)
    if wn2 <= s * s:
        return None
    wd = math.sqrt(wn2 - s * s)
    a = tau_s * wn2
    b = s * (s - a) / wd + wd
    theta = math.atan2(a, -b)
    frac = 1.0 - math.exp(-s * theta / wd) * (math.cos(theta) + ((s - a) / wd) * math.sin(theta))
    return {"nadir_dev_hz": -step_pu * r_pu * frac * f0_hz, "t_nadir_s": theta / wd,
            "steady_dev_hz": -step_pu * r_pu * f0_hz,
            "initial_rocof_hz_s": -step_pu / (2.0 * h_s) * f0_hz}
