"""Self-test: Stuxnet-style sensor replay with a physical setpoint drive.

Checks:
  1. LAYER 1 (governor): a recorded normal frequency trace is replayed to the operator view
     while a DER / governor setpoint ramps to an unsafe value. The TRUE frequency leaves the
     alarm band, the SHOWN one never does, UFLS / collapse (true-value logic) is not fooled,
     and no study arm changes the outcome (the tamper is inside the controller, no message
     reaches the gate).
  2. LAYER 2 (estimator, solver backend): the replay is invisible to the chi-squared bad-data
     check (residual stays at the clean level) and suppresses protective curtailment; the
     QMA primitive (augmented arm) rejects the untagged update and restores the clean outcome.
  3. Inert without the block / without the extension, deterministic, conflicts raise,
     no ground-truth peek.

Run:  python3 -m quam.threats._selftest_stuxnet_replay
"""
from __future__ import annotations

import ast
import inspect

from quam.paper import four_arm as fa
from quam.paper import sl_matrix as slm
from quam.threats import incident_common as ic
from quam.threats import stuxnet_replay as sx

_DYN = {"disturbances": [{"t_s": 1.0, "type": "island"}]}


def _gov(arm="none", horizon=180.0, **block):
    s = fa.ARMS[arm](slm._base(horizon=horizon).with_params(dynamics=_DYN))
    cfg = dict(start_s=100.0, end_s=horizon - 5.0, gen_loss_frac=0.1)
    cfg.update(block)
    return s.with_params(stuxnet_replay=cfg)


def _est(arm="none", horizon=24.0):
    s = fa.ARMS[arm](slm._fdi_base().with_(horizon_s=horizon))
    return s.with_params(stuxnet_replay=dict(mode="estimator", start_s=8.0, end_s=horizon - 1.0))


def main() -> int:
    # 1. layer 1
    clean = ic.run(slm._base(horizon=180.0).with_params(dynamics=_DYN).to_dict(), [])
    r = ic.run(_gov().to_dict(), [sx.extension("governor")])
    t = r["threat_stats"]["stuxnet_replay"]
    assert t["seam_live"] and t["replay_len"] == 30, t
    assert t["ticks_shown_alarm"] == 0 and t["max_shown_dev_hz"] < 0.4, t
    assert t["ticks_true_alarm"] >= 5 and t["max_true_dev_hz"] > 0.4, t
    assert t["first_true_alarm_s"] is not None and t["first_true_alarm_s"] >= 100.0
    assert (r["freq_stats"]["freq_nadir_hz"] or 0) <= clean["freq_stats"]["freq_nadir_hz"] or \
        r["freq_stats"].get("collapsed"), "the drive must worsen the true frequency"
    for arm in ("pqc", "augmented"):
        ra = ic.run(_gov(arm).to_dict(), [sx.extension("governor")])
        ta = ra["threat_stats"]["stuxnet_replay"]
        assert ta["ticks_shown_alarm"] == 0 and ta["ticks_true_alarm"] >= 5, (arm, ta)
    print(f"[1] true dev {t['max_true_dev_hz']} Hz (alarm from t={t['first_true_alarm_s']} s), "
          f"shown dev {t['max_shown_dev_hz']} Hz, shown alarms {t['ticks_shown_alarm']}; arms do not change it")

    # 2. layer 2
    base_clean = ic.run(fa.ARMS["none"](slm._fdi_base().with_(horizon_s=24.0)).to_dict(), [])
    a = ic.run(_est().to_dict(), [sx.extension("estimator")])
    ea, ec = a["estimator_stats"], base_clean["estimator_stats"]
    assert ea["se_n_bad_data_detected"] == 0 and ea["se_max_residual_J"] < 1e-9, ea
    assert ea["binding_curtail_kwh"] < 0.8 * ec["binding_curtail_kwh"], \
        "replay must suppress the protective curtailment"
    q = ic.run(_est("augmented").to_dict(), [sx.extension("estimator")])
    qc = ic.run(fa.ARMS["augmented"](slm._fdi_base().with_(horizon_s=24.0)).to_dict(), [])
    assert abs(q["estimator_stats"]["binding_curtail_kwh"] - qc["estimator_stats"]["binding_curtail_kwh"]) < 1e-6, \
        "QMA must reject the untagged replay and restore the clean outcome"
    print(f"[2] chi2 blind (J={ea['se_max_residual_J']:.1e}); curtail {ec['binding_curtail_kwh']:.2f} -> "
          f"{ea['binding_curtail_kwh']:.2f} kWh; QMA arm restores {qc['estimator_stats']['binding_curtail_kwh']:.2f}")

    # 3. inert, deterministic, conflicts, no ground-truth peek
    plain = ic.run(slm._base(horizon=180.0).with_params(dynamics=_DYN).to_dict(), [sx.extension("governor")])
    assert plain["eens_kwh"] == clean["eens_kwh"] and plain["freq_stats"] == clean["freq_stats"]
    r2 = ic.run(_gov().to_dict(), [sx.extension("governor")])
    assert r2["threat_stats"] == r["threat_stats"] and r2["eens_kwh"] == r["eens_kwh"]
    try:
        ic.run(_gov().with_params(der_fleet={"enabled": True}).to_dict(), [sx.extension("governor")])
        raise AssertionError("der_fleet conflict must raise")
    except ValueError:
        pass
    tree = ast.parse(inspect.getsource(sx))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Attribute)
                and isinstance(n.ctx, ast.Load) and n.attr in ("is_attack", "attack_label")]
    print("[3] inert without block, deterministic, conflict raises, no ground-truth reads")
    print("stuxnet_replay self-test: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
