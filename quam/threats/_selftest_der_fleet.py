"""H3 self-test: DER-fleet compromise via a trusted aggregator, + a guard on the classical ladder.

  [1] BITES -- curtailing the target's inverter fleet drops the islanded nadir.
  [2] AUTHENTICATION DOES NOT HELP -- the setpoints arrive through the legitimate,
      authenticated management channel, so QDS and SL4 leave the nadir unchanged.
  [3] LOCAL LIMITS BOUND IT -- an inverter-side cap on remotely commanded curtailment
      restores the nadir, whoever sends the command.
  [4] HETEROGENEOUS BY TARGET -- on the campus archetype the lost generation scales with
      the target's REAL inverter capacity (mg0 > mg1 > mg2) and the nadir follows.
  [5] CLASSICAL LADDER GUARD -- no IEC 62443 SL profile arms a QKD-driven blanket block
      (the QBER monitor or the secret-fraction degraded-mode policy). Both were mislabelled
      as classical controls and produced false "insider closed" wins (fixed 2026-09-23).
"""

from __future__ import annotations

import copy
import sys

import yaml

from quam.api import Scenario

_ISL = {"disturbances": [{"t_s": 5.0, "type": "island"}]}


def _n(r):
    fs = r.freq_stats if hasattr(r, "freq_stats") else r.get("freq_stats", {})
    # Collapse is the worst outcome; compare the physical crossing, never a fake nadir.
    return float(fs["collapse_frequency_hz"] if fs.get("collapsed") else fs.get("freq_nadir_hz", 60.0))


def _b():
    return (Scenario(name="h3", horizon_s=120.0, n_microgrids=4, coordination="consensus")
            .with_params(quantum_base_qber=0.01).with_dynamics(**_ISL))


def main() -> int:
    ok = True
    clean = _n(_b().run(validate=False))
    atk = lambda: _b().with_attack("der_fleet", target_mg="mg0", start_s=20.0, end_s=110.0)
    und = _n(atk().run(validate=False))
    ok1 = und < clean - 1e-6
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] BITES: nadir {clean:.4f} -> {und:.4f}")
    ok &= ok1

    q = _n(atk().with_defense("qds").run(validate=False))
    c = _n(atk().with_defense("sl4").run(validate=False))
    ok2 = abs(q - und) < 1e-9 and abs(c - und) < 1e-9
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] AUTHENTICATION DOES NOT HELP: QDS {q:.4f}, SL4 "
          f"{c:.4f} == undefended {und:.4f} (authenticated, trusted channel)")
    ok &= ok2

    lim = _n(atk().with_defense("der_local_limits").run(validate=False))
    ok3 = lim > und + 1e-6
    print(f"  [{'PASS' if ok3 else 'FAIL'}] [3] LOCAL LIMITS BOUND IT: nadir {und:.4f} -> {lim:.4f}")
    ok &= ok3

    from quam.catalog import attack_spec
    from quam.deploy.run import run_deployment
    base = yaml.safe_load(open("quam/deploy/examples/campus.yaml"))
    rows = []
    for i in range(3):
        s = copy.deepcopy(base); s["power_backend"] = "analytic"
        s["threat"] = dict(attack_spec("der_fleet").build(target_mg=f"mg{i}", start_s=20.0, end_s=110.0))
        s["threat"]["dynamics"] = dict(_ISL)
        r = run_deployment(s, validate=False)
        st = (r.get("threat_stats") or {}).get("der_fleet", {})
        rows.append((float(st.get("gen_loss_kw", 0.0)), _n(r)))
    ok4 = rows[0][0] > rows[1][0] > rows[2][0] and rows[0][1] <= rows[1][1] <= rows[2][1]
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] HETEROGENEOUS BY TARGET (campus): lost generation "
          f"{[r[0] for r in rows]} kW, nadir {[round(r[1], 4) for r in rows]}")
    ok &= ok4

    from quam.defenses.config import get_defense_config as g
    armed = [(l, k) for l in ("sl1", "sl2", "sl3", "sl4")
             for k in ("block_during_intrusion", "block_priority_in_degraded")
             if getattr(g(l), k)]
    ok5 = not armed
    print(f"  [{'PASS' if ok5 else 'FAIL'}] [5] CLASSICAL LADDER GUARD: no SL profile arms a "
          f"QKD-driven blanket block" + (f" -- VIOLATED: {armed}" if armed else ""))
    ok &= ok5

    print("DER-FLEET COMPROMISE + CLASSICAL LADDER GUARD (H3) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
