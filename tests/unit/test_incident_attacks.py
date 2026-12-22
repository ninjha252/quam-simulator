"""Fast checks for the incident attacks (Industroyer2, FrostyGoop, Stuxnet replay,
Ukraine 2015). The full self-tests (``quam/threats/_selftest_*.py``) run in the slow tier;
these use short horizons and one or two arms each."""
from __future__ import annotations

import pytest

from quam.catalog import ATTACKS
from quam.paper import four_arm as fa
from quam.paper import sl_matrix as slm
from quam.threats import frostygoop as fg
from quam.threats import incident_common as ic
from quam.threats import industroyer2 as i2
from quam.threats import stuxnet_replay as sx
from quam.threats import ukraine2015 as u


def test_catalog_registers_all_four():
    for name in ("industroyer2", "frostygoop", "stuxnet_replay", "ukraine2015"):
        assert name in ATTACKS and ATTACKS[name].is_armed(ATTACKS[name].build())


def test_behavior_tables_are_complete():
    for mod in (i2, fg, sx, u):
        assert mod.BEHAVIORS
        for b in mod.BEHAVIORS:
            assert b.status in (ic.DOCUMENTED, ic.ASSUMED, ic.UNVERIFIED) and b.source


def _isl():
    return slm._base(horizon=60.0).with_dynamics(**fa._ISL).with_comms("ns3")


def test_industroyer2_collapses_undefended_and_pqc_stops_it():
    cfg = dict(targets=[{"rtu": "ied.mg0.0", "ioas": [0x1001, 0x1002, 0x1003]}],
               gen_loss_frac=0.6, start_s=10.0, end_s=50.0)
    r = ic.run(_isl().with_params(industroyer2=cfg).to_dict(), [i2.extension()])
    assert r["freq_stats"].get("collapsed")
    p = ic.run(fa.ARMS["pqc"](_isl()).with_params(industroyer2=cfg).to_dict(), [i2.extension()])
    assert not p["freq_stats"].get("collapsed")


def test_industroyer2_rejects_the_legacy_block():
    s = _isl().with_params(industroyer2=dict(start_s=10.0), industroyer=dict(start_s=10.0))
    with pytest.raises(ValueError):
        ic.run(s.to_dict(), [i2.extension()])


def test_frostygoop_cuts_load_and_secure_modbus_restores():
    clean = ic.run(slm._base(horizon=120.0).to_dict(), [])
    cfg = dict(start_s=20.0, end_s=60.0, restore_s=30.0)
    r = ic.run(slm._base(horizon=120.0).with_params(frostygoop=cfg).to_dict(), [fg.extension()])
    assert r["eens_kwh"] > clean["eens_kwh"] + 0.1
    a = ic.run(fa.ARMS["augmented"](slm._base(horizon=120.0)).with_params(frostygoop=cfg).to_dict(),
               [fg.extension()])
    assert a["threat_stats"]["frostygoop"]["writes_rejected"] == 0
    s = ic.run(slm._base(horizon=120.0).with_params(frostygoop={**cfg, "secure_modbus": True}).to_dict(),
               [fg.extension()])
    assert s["eens_kwh"] == clean["eens_kwh"]


def test_stuxnet_governor_hides_the_drive_from_the_operator_view():
    dyn = {"disturbances": [{"t_s": 1.0, "type": "island"}]}
    base = slm._base(horizon=180.0).with_params(dynamics=dyn)
    s = base.with_params(stuxnet_replay=dict(start_s=100.0, end_s=175.0, gen_loss_frac=0.1))
    r = ic.run(s.to_dict(), [sx.extension("governor")])
    t = r["threat_stats"]["stuxnet_replay"]
    assert t["ticks_shown_alarm"] == 0 and t["ticks_true_alarm"] >= 5


_KW = dict(foothold_s=10.0, dwell_s=30.0, open_spacing_s=20.0, detect_s=60.0, manual_restore_s=200.0)


def _ua(arm, stages, **ov):
    base = slm._base(horizon=400.0).with_params(qkd_topology="star").with_comms("ns3")
    s = fa.ARMS[arm](u.scenario(base, stages=stages, **{**_KW, **ov}))
    return ic.run(s.to_dict(), u.extensions())["threat_stats"]["ukraine2015"]


def test_ukraine_hijack_and_recovery_blocking():
    f = ["foothold", "hmi_hijack"]
    plain = _ua("none", f)
    assert len(plain["accepted_first_s"]) == 3
    brick = _ua("none", f + ["converter_brick"], brick_frac=1.0)
    for v, t in brick["restored_s"].items():
        assert t > plain["restored_s"][v] + 100.0
    assert not _ua("augmented", f)["accepted_first_s"]
    assert len(_ua("augmented", f, shed_frac=0.15)["accepted_first_s"]) == 3


def test_ukraine_preconditions():
    for bad in (["hmi_hijack"], ["foothold", "wiper"], ["foothold", "nope"]):
        with pytest.raises(ValueError):
            _ua("none", bad)
