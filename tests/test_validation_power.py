"""V3b: QuAM transient model vs ANDES."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("numpy")
from quam.validation import power_reference as pr  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _par():
    return {"s_base_mva": 500.0, "H_sys_s": 5.1, "D_sys_pu": 0.0, "R_sys_pu": 0.05, "droop_pct": 5.0,
            "tau_gov_elmore_s": 1.17, "p_gen0_mw": 226.0, "fn_hz": 60.0, "step_mw": 30.0,
            "t_step_s": 1.0, "step_pu": 0.06}


def test_closed_form_matches_quam_integrator():
    """Self-consistency only (not external validation): no ANDES needed."""
    p = _par()
    t, f, _ = pr.run_quam_trace(p, 20.0)
    m = pr.metrics(t, f, 1.0)
    cf = pr.closed_form_nadir(p["H_sys_s"], p["R_sys_pu"], p["tau_gov_elmore_s"], p["step_pu"], p["fn_hz"])
    assert abs((m["nadir_hz"] - m["pre_event_hz"]) - cf["nadir_dev_hz"]) < 5e-3
    assert abs(m["t_nadir_s"] - cf["t_nadir_s"]) < 0.05


def _tg(**kw):
    p = _par()
    p.update(gov_t1_s=0.07, gov_t2_s=1.0, gov_t3_s=2.1)
    p.update(kw)
    return p


def test_tgov1_cancelling_leadlag_matches_lag():
    """T2 == T3 cancels the lead-lag, leaving a first-order lag of T1 (= t_response_s)."""
    import numpy as np
    p = _par()
    p.update(gov_t1_s=1.17, gov_t2_s=2.1, gov_t3_s=2.1)
    _, f_t, _ = pr.run_quam_trace(p, 20.0, governor_model="tgov1")
    _, f_l, _ = pr.run_quam_trace(p, 20.0)
    assert float(np.max(np.abs(f_t - f_l))) < 1e-9


def test_tgov1_shallower_nadir_same_settling():
    p = _tg()
    t, f_l, _ = pr.run_quam_trace(p, 40.0)
    _, f_t, _ = pr.run_quam_trace(p, 40.0, governor_model="tgov1")
    m_l, m_t = pr.metrics(t, f_l, 1.0), pr.metrics(t, f_t, 1.0)
    print("lag nadir", m_l["nadir_hz"], "tgov1 nadir", m_t["nadir_hz"])
    assert m_t["nadir_hz"] > m_l["nadir_hz"]
    assert abs(m_t["settling_hz"] - m_l["settling_hz"]) < 1e-3


def test_bad_governor_model_raises():
    from quam.power.dynamics import TransientDynamics, TransientDynamicsConfig
    with pytest.raises(ValueError):
        TransientDynamics(cfg=TransientDynamicsConfig(governor_model="bogus"))
    with pytest.raises(ValueError):
        TransientDynamics(cfg=TransientDynamicsConfig(governor_model="tgov1", gov_t1_s=0.0))
    with pytest.raises(ValueError):
        pr.run_quam_trace(_par(), 5.0, governor_model="bogus")


def test_provider_passes_governor_option():
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.power.provider import AnalyticPowerProvider
    for gm, want in (("tgov1", "tgov1"), (None, "lag")):
        dyn = {"disturbances": [{"t_s": 1.0, "type": "island"}]}
        if gm:
            dyn.update(governor_model=gm, gov_t1_s=0.07, gov_t2_s=1.0, gov_t3_s=2.1)
        scn = ScenarioConfig(name="gov_opt", seed=1, horizon_s=5.0, step_s=1.0,
                             n_microgrids=3, params={"dynamics": dyn})
        prov = AnalyticPowerProvider()
        prov.setup(scn, derive_rng(scn.seed, prov.name))
        world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
        prov.step(world)
        assert prov.freq.tcfg.governor_model == want
        if gm:
            assert prov.freq.tcfg.gov_t3_s == 2.1


def test_metrics_on_known_ramp():
    import numpy as np
    t = np.arange(0.0, 20.0, 0.02)
    f = 60.0 - 0.3 * np.clip(t - 1.0, 0.0, 2.0)          # ramps to 59.4 then flat
    m = pr.metrics(t, f, 1.0)
    assert abs(m["rocof_hz_s"] + 0.3) < 1e-6
    assert abs(m["nadir_hz"] - 59.4) < 1e-9
