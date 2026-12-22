"""G8 self-test: zones-and-conduits enforced in the live message path.

  [1] LEGIT-UNTOUCHED -- with no attack, arming segmentation drops ZERO messages
      and delivery counts are identical to the undefended run. Segmentation must
      not break the microgrid it protects.
  [2] POST-BREACH -- attacker already inside the control zone (every threat's
      default placement): segmentation drops 0 attack packets and cannot help.
      Reported as a RESULT, not hidden -- it is what segmentation is FOR.
  [3] IT-FOOTHOLD PIVOT -- attacker on the operator workstation (the Ukraine 2015
      initial vector). Without segmentation Industroyer pivots through the EMS
      and collapses the island; with SL2 the operator->field flow is denied and
      the nadir is RESTORED. Isolated: command_auth is forced False, so the
      62351-5 auth that SL2 also carries cannot be what stops it.
  [4] NO-GROUND-TRUTH -- the enforcement decision in LayeredCommsProvider._admit
      never reads ``is_attack`` / ``attack_label`` (AST-checked), per the
      project's no-peeking discipline. It uses only physical ingress + dst.
  [5] PHYSICAL-INGRESS -- a message whose CLAIMED src is an in-zone MGCC but which
      physically enters at the operator workstation is denied: segmentation keys
      on where a packet enters, not the forgeable header RBAC checks.
  [6] OPT-IN -- without ``delivery_gated_effects`` Industroyer keeps its original
      emission-time breaker model, so every pre-existing result is unchanged.
"""

from __future__ import annotations

import ast
import inspect
import sys
import textwrap

from quam.api import Scenario

_ISL = {"disturbances": [{"t_s": 5.0, "type": "island"}]}


def _b(**pp):
    return (Scenario(name="seg", horizon_s=120.0, n_microgrids=4, coordination="consensus")
            .with_params(quantum_base_qber=0.05, **pp).with_dynamics(**_ISL).with_comms("ns3"))


def _nadir(r):
    fs = r.freq_stats
    # Collapse is the worst outcome; use its physical crossing for numeric comparisons.
    return float(fs["collapse_frequency_hz"] if fs.get("collapsed") else fs.get("freq_nadir_hz", 60.0))


def _deliv(r):
    c = r.comms_stats
    return (int(c.get("delivered_on_time", 0)), int(c.get("delivered_late", 0)),
            int(c.get("dropped_loss", 0)))


def main() -> int:
    ok = True

    # [1] legit traffic untouched
    r_none = _b().run(validate=False)
    r_sl2 = _b().with_defense("sl2").run(validate=False)
    drops = int(r_sl2.comms_stats.get("dropped_segmentation", -1))
    same = _deliv(r_none) == _deliv(r_sl2)
    ok1 = drops == 0 and same
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] LEGIT-UNTOUCHED: no attack, SL2 armed -> "
          f"{drops} segmentation drops; (on_time, late, loss) {_deliv(r_sl2)} vs undefended "
          f"{_deliv(r_none)} -- identical")
    ok &= ok1

    clean = _nadir(_b(delivery_gated_effects=True).run(validate=False))

    def ind(entry, arm):
        kw = {"delivery_gated_effects": True}
        if entry:
            kw["attack_entry_node"] = entry
        s = _b(**kw).with_attack("industroyer", mode="iec104", command_auth=False)
        if arm != "none":
            s = s.with_defense(arm)
        r = s.run(validate=False)
        return _nadir(r), r.comms_stats.get("dropped_segmentation", 0)

    # [2] post-breach
    pb_none, _ = ind(None, "none")
    pb_sl2, pb_drops = ind(None, "sl2")
    ok2 = pb_drops == 0 and pb_sl2 < clean - 1e-6 and abs(pb_sl2 - pb_none) < 1e-9
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] POST-BREACH: attacker already in the control "
          f"zone -> segmentation drops {pb_drops} attack packets, nadir {pb_sl2:.4f} == "
          f"undefended {pb_none:.4f} (clean {clean:.4f}). Segmentation CANNOT help once the "
          f"attacker is inside -- a result, not a defect")
    ok &= ok2

    # [3] IT foothold pivot
    it_none, _ = ind("hmi.ops", "none")
    it_sl2, it_drops = ind("hmi.ops", "sl2")
    ok3 = (it_none < clean - 1e-6) and (abs(it_sl2 - clean) < 1e-6) and it_drops > 0
    print(f"  [{'PASS' if ok3 else 'FAIL'}] [3] IT-FOOTHOLD PIVOT: attacker on the operator "
          f"workstation -> undefended nadir {it_none:.4f} (pivot through the EMS succeeds); "
          f"SL2 denies operator->field ({it_drops} packets) -> nadir {it_sl2:.4f} RESTORED "
          f"to clean. command_auth forced False, so this is segmentation alone")
    ok &= ok3

    # [4] no ground truth in the enforcement decision
    from quam.comms.delivery import LayeredCommsProvider
    src = textwrap.dedent(inspect.getsource(LayeredCommsProvider._admit))
    names = {n.attr for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Attribute)}
    peeks = sorted(names & {"is_attack", "attack_label"})
    ok4 = not peeks
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] NO-GROUND-TRUTH: _admit's enforcement reads "
          f"{'no ground-truth fields' if ok4 else peeks} -- only physical ingress + dst, "
          f"what a boundary firewall can actually observe (AST-checked)")
    ok &= ok4

    # [5] keys on physical ingress, not the forged src
    from quam.comms import enclaves as E
    claimed_ok = E.is_permitted("mgcc.mg0", "ied.mg0.0")      # what RBAC would see
    ingress_ok = E.is_permitted("hmi.ops", "ied.mg0.0")       # what the router sees
    ok5 = claimed_ok and not ingress_ok and it_drops > 0
    print(f"  [{'PASS' if ok5 else 'FAIL'}] [5] PHYSICAL-INGRESS: the forged src mgcc.mg0 -> "
          f"ied would be PERMITTED (that is what RBAC checks), but the packet physically "
          f"enters at hmi.ops and is DENIED -- a forged header does not move a packet "
          f"across a router")
    ok &= ok5

    # [6] opt-in: default Industroyer model unchanged
    d_none = _nadir(_b(attack_entry_node="hmi.ops")
                    .with_attack("industroyer", mode="iec104", command_auth=False)
                    .with_defense("sl2").run(validate=False))
    ok6 = d_none < clean - 1e-6
    print(f"  [{'PASS' if ok6 else 'FAIL'}] [6] OPT-IN: WITHOUT delivery_gated_effects the "
          f"original emission-time breaker model still applies (nadir {d_none:.4f} even with "
          f"segmentation dropping its packets), so pre-existing results are unchanged. That "
          f"default is the LESS faithful model; switching it is a re-baselining decision")
    ok &= ok6

    print("ZONES-AND-CONDUITS ENFORCED IN THE LIVE PATH (G8) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
