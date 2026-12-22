"""Self-test: Ukraine 2015 staged campaign.

Checks (short timings, 700 s horizon; same logic as the 4.5 h study):
  1. Undefended S2 (HMI hijack): the gate admits each open command and the victims shed;
     they are restored remotely about ``detect_s`` after acceptance.
  2. Preconditions: a stage without the foothold raises; recovery blocking without the
     hijack raises; an unknown stage raises.
  3. Recovery blocking has a measured physical consequence: bricked converters push the
     restore time out to detect + manual_restore_s and raise the unserved energy; the wiper
     and the UPS outage each delay remote restore to their own clearing time.
  4. Arms (measured from the gate's accepted intents, never from labels): a full-substation
     hijack is refused by SL4 plausibility (and by Q-BA in the quantum arm); a subtler
     hijack (shed_frac 0.15) is admitted by the PQC, SL4 and augmented arms, i.e. valid
     credentials defeat signatures.
  5. Inert without the block, deterministic, no ground-truth reads.

Run:  python3 -m quam.threats._selftest_ukraine2015
"""
from __future__ import annotations

import ast
import inspect

from quam.paper import four_arm as fa
from quam.paper import sl_matrix as slm
from quam.threats import incident_common as ic
from quam.threats import ukraine2015 as u

H = 700.0
KW = dict(foothold_s=10.0, dwell_s=30.0, open_spacing_s=20.0, hold_period_s=60.0, detect_s=60.0,
          manual_restore_s=200.0, wiper_delay_s=150.0, ups_delay_s=90.0)
F = ["foothold", "hmi_hijack"]


def _base():
    return slm._base(horizon=H).with_params(qkd_topology="star").with_comms("ns3")


def _go(arm, stages, **ov):
    base = _base()
    s = fa.ARMS[arm](u.scenario(base, stages=stages, **{**KW, **ov}))
    r = ic.run(s.to_dict(), u.extensions())
    c = ic.run(fa.ARMS[arm](base).to_dict(), [])
    return r, r["threat_stats"]["ukraine2015"], round(r["eens_kwh"] - c["eens_kwh"], 3)


def main() -> int:
    # 1. undefended hijack
    r, st, d_s2 = _go("none", F)
    assert sorted(st["accepted_first_s"]) == ["mg1", "mg2", "mg3"], st["accepted_first_s"]
    assert d_s2 > 5.0, d_s2
    for v, t in st["restored_s"].items():
        assert 0.0 < t - st["accepted_first_s"][v] - KW["detect_s"] < 10.0, (v, t, st)
    print(f"[1] undefended: accepted {st['accepted_first_s']}, restored {st['restored_s']}, +{d_s2} kWh")

    # 2. preconditions
    for bad, why in ((["hmi_hijack"], "foothold"), (["foothold", "wiper"], "hmi_hijack"),
                     (["foothold", "nope"], "unknown")):
        try:
            _go("none", bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"stage set {bad} must raise ({why})")
    print("[2] missing foothold / recovery blocking without hijack / unknown stage all raise")

    # 3. recovery blocking
    _, sb, d_b = _go("none", F + ["converter_brick"], brick_frac=1.0)
    for v, t in sb["restored_s"].items():
        assert abs(t - (sb["accepted_first_s"][v] + KW["detect_s"] + KW["manual_restore_s"])) < 5.0, (v, t)
    _, sw, d_w = _go("none", F + ["wiper"])
    _, su, d_u = _go("none", F + ["ups"])
    clear_w = sw["hijack_s"] + KW["open_spacing_s"] * 3 + KW["wiper_delay_s"]
    clear_u = su["hijack_s"] + KW["open_spacing_s"] * 3 + KW["ups_delay_s"]
    assert all(abs(t - clear_w) < 6.0 for t in sw["restored_s"].values()), (sw["restored_s"], clear_w)
    assert all(abs(t - clear_u) < 6.0 for t in su["restored_s"].values()), (su["restored_s"], clear_u)
    assert d_b > d_w > d_u > d_s2, (d_b, d_w, d_u, d_s2)
    _, sa, d_all = _go("none", list(u.STAGES))
    assert d_all > d_s2 and sa["bricked"], (d_all, sa)
    print(f"[3] extra unserved kWh: S2 {d_s2}, +UPS {d_u}, +wiper {d_w}, +converters {d_b}, all {d_all}")

    # 4. arms, measured from accepted intents
    for arm in ("classical", "pqc", "quantum", "augmented"):
        _, sf, df = _go(arm, F)
        assert not sf["accepted_first_s"] and df == 0.0, (arm, "full hijack must be refused", sf)
    stopped = {}
    for arm in ("classical", "pqc", "quantum", "augmented"):
        _, ss, ds = _go(arm, F, shed_frac=0.15)
        stopped[arm] = (len(ss["accepted_first_s"]), ds)
    for arm in ("classical", "pqc", "augmented"):
        assert stopped[arm][0] == 3 and stopped[arm][1] > 1.0, (arm, stopped)
    print(f"[4] full hijack refused by every arm; subtle hijack (accepted victims, extra kWh): {stopped}")

    # 5. inert, determinism, no ground truth
    base = _base()
    clean = ic.run(base.to_dict(), [])
    assert ic.run(base.to_dict(), u.extensions())["eens_kwh"] == clean["eens_kwh"]
    a, _, _ = _go("none", F)
    b, _, _ = _go("none", F)
    assert a["eens_kwh"] == b["eens_kwh"] and a["threat_stats"]["ukraine2015"] == b["threat_stats"]["ukraine2015"]
    tree = ast.parse(inspect.getsource(u))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Attribute)
                and isinstance(n.ctx, ast.Load) and n.attr in ("is_attack", "attack_label")]
    print("[5] inert without block, deterministic, no ground-truth reads")
    print("ukraine2015 self-test: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
