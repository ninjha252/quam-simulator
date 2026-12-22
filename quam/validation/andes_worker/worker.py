#!/usr/bin/env python
"""Standalone ANDES worker for the V3b power cross-check (runs inside the ANDES venv).

QuAM never imports ANDES: this script is launched as a subprocess by
tools/validate_power.py with the venv interpreter (see setup_env.sh) and prints ONE JSON
object on stdout. It imports nothing from ``quam``.

Case: ANDES-shipped IEEE 14-bus system with GENROU machines and TGOV1 governors
(``ieee14/ieee14_full.xlsx``). Any pre-existing Toggle is disabled. The disturbance is a
constant-power load step (Alter on PQ.Ppf), so the load has no voltage or frequency
dependence and generator damping D = 0.
(The shipped Kundur IEEEG1 case was tried first: with its 10 s reheat and K = 10 the
COI frequency oscillation grew without bound after a 200 MW load step in the one run tried,
so it cannot give a nadir.)

Output: raw centre-of-inertia (COI) frequency trajectory plus all case data needed to
derive the aggregate QuAM parameters (the derivation itself happens on the QuAM side).
"""
import argparse
import json
import sys


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", default="ieee14/ieee14_full.xlsx")
    ap.add_argument("--load-dev", default="PQ_3", help="PQ idx that receives the step")
    ap.add_argument("--step-mw", type=float, default=30.0, help="load increase (MW)")
    ap.add_argument("--t-step", type=float, default=1.0)
    ap.add_argument("--tf", type=float, default=60.0)
    ap.add_argument("--tstep", type=float, default=0.02)
    a = ap.parse_args(argv)

    import numpy as np
    import andes
    andes.config_logger(stream_level=50)

    ss = andes.load(andes.get_case(a.case), setup=False, no_output=True, default_config=True)
    sbase = float(ss.config.mva)
    fn = float(ss.config.freq)

    # constant-power loads in the time domain (no V or f dependence)
    ss.PQ.config.pq2z = 0
    ss.PQ.config.p2p = 1.0
    ss.PQ.config.p2i = 0.0
    ss.PQ.config.p2z = 0.0
    ss.PQ.config.q2q = 1.0
    ss.PQ.config.q2i = 0.0
    ss.PQ.config.q2z = 0.0
    ss.add("Alter", dict(t=a.t_step, model="PQ", dev=a.load_dev, src="Ppf", attr="v",
                         method="+", amount=a.step_mw / sbase))
    ss.setup()

    toggles = []
    if "Toggle" in ss.models and ss.Toggle.n:
        toggles = [{"idx": str(i), "model": str(m), "dev": str(d), "t": float(t)}
                   for i, m, d, t in zip(ss.Toggle.idx.v, ss.Toggle.model.v,
                                         ss.Toggle.dev.v, ss.Toggle.t.v)]
        ss.Toggle.u.v[:] = 0
    ss.PFlow.run()
    ss.TDS.config.tf = a.tf
    ss.TDS.config.tstep = a.tstep
    ss.TDS.config.criteria = 0
    ss.TDS.run()

    ts = ss.dae.ts
    t = np.asarray(ts.t)
    gen = ss.GENROU
    m_sys = np.asarray(gen.M.v, dtype=float)
    sn = np.asarray(gen.Sn.v, dtype=float)
    d_sys = np.asarray(gen.D.v, dtype=float)
    w = np.stack([np.asarray(ts.x[:, int(ad)]) for ad in gen.omega.a], axis=1)
    f_coi = fn * (w @ m_sys) / m_sys.sum()
    f_gens = (fn * w)

    gens = []
    for i in range(gen.n):
        gens.append({"idx": str(gen.idx.v[i]), "Sn_mva": float(sn[i]),
                     "M_sysbase_s": float(m_sys[i]),
                     "H_s": float(m_sys[i] * sbase / (2.0 * sn[i])),
                     "D_sysbase": float(d_sys[i])})
    gov = ss.TGOV1
    govs = []
    for i in range(gov.n):
        govs.append({"idx": str(gov.idx.v[i]), "syn": str(gov.syn.v[i]),
                     "R_sysbase": float(gov.R.v[i]),
                     "VMAX_sysbase": float(gov.VMAX.v[i]), "VMIN_sysbase": float(gov.VMIN.v[i]),
                     "T1": float(gov.T1.v[i]), "T2": float(gov.T2.v[i]), "T3": float(gov.T3.v[i]),
                     "Dt_sysbase": float(gov.Dt.v[i])})
    pout = np.stack([np.asarray(ts.y[:, int(ad)]) for ad in gov.pout.a], axis=1)
    pflow_p = [float(x) for x in ss.PV.p0.v] + [float(x) for x in ss.Slack.p0.v]
    pq_p = {str(i): float(p) for i, p in zip(ss.PQ.idx.v, ss.PQ.p0.v)}

    out = {
        "andes_version": andes.__version__,
        "case": a.case, "sbase_mva": sbase, "fn_hz": fn,
        "disturbance": {"type": "load_step", "dev": a.load_dev, "mw": a.step_mw, "t_s": a.t_step,
                        "load_model": "constant power (PQ p2p=1, q2q=1, pq2z=0); no V or f dependence"},
        "disabled_toggles": toggles,
        "tds": {"tf": a.tf, "tstep": a.tstep, "converged": bool(ss.TDS.converged)},
        "generators": gens, "governors": govs,
        "initial_gen_p_sysbase_pu": pflow_p, "initial_load_p_sysbase_pu": pq_p,
        "governor_pout_max_sysbase": [float(x) for x in pout.max(axis=0)],
        "governor_pout_initial_sysbase": [float(x) for x in pout[0]],
        "t": [float(x) for x in t],
        "f_coi_hz": [float(x) for x in f_coi],
        "f_gen_hz_min": [float(x) for x in f_gens.min(axis=0)],
        "f_gen_hz_max": [float(x) for x in f_gens.max(axis=0)],
    }
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
