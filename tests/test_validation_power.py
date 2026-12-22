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


def test_metrics_on_known_ramp():
    import numpy as np
    t = np.arange(0.0, 20.0, 0.02)
    f = 60.0 - 0.3 * np.clip(t - 1.0, 0.0, 2.0)          # ramps to 59.4 then flat
    m = pr.metrics(t, f, 1.0)
    assert abs(m["rocof_hz_s"] + 0.3) < 1e-6
    assert abs(m["nadir_hz"] - 59.4) < 1e-9
