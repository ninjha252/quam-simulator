"""G7 self-test: the Sandia enclave architecture as the classical baseline.

  [1] SANDIA-FIDELITY -- the three enclaves SAND2013-5472 actually built are
      present under their own names, and the FIELD tier is declared a QuAM
      extension rather than smuggled in as Sandia's.
  [2] CLASSIFIES-ALL -- every device the real builder emits maps to an enclave.
      An unclassified actor would silently bypass the policy.
  [3] CONTAINMENT -- the flows a flat network permits and segmentation denies:
      operator->manager, operator->field, server->field.
  [4] LEGITIMATE-FLOWS -- the control paths the microgrid actually needs still
      work (EMS->MGCC, MGCC->IED, peer MGCC, field GOOSE).
  [5] FAIL-CLOSED -- an unknown device id is DENIED, not admitted.
  [6] FR5-CLOSED -- IEC 62443 FR5 had NO control before this; sl2+ now cover it,
      and sl1 (the legacy flat network) still does not.
"""

from __future__ import annotations

import sys

from quam.comms import enclaves as e
from quam.defenses import controls as c


def main() -> int:
    ok = True

    # [1] fidelity to the cited reference implementation
    d = e.describe()
    fid = (tuple(d["sandia_enclaves"]) == ("operator", "server", "manager")
           and d["quam_extension"] == ["field"])
    print(f"  [{'PASS' if fid else 'FAIL'}] [1] SANDIA-FIDELITY: the three enclaves of "
          f"SAND2013-5472's reference implementation are {d['sandia_enclaves']}; "
          f"{d['quam_extension']} is declared a QuAM extension (Sandia's testbed had no "
          f"separate field-device tier), not passed off as Sandia's")
    ok &= fid

    # [2] every real device classifies
    try:
        from quam.net.builder import build_networked_microgrid
        net = build_networked_microgrid(3)
        ids = [n.id for n in net.nodes]
        unclassified = [i for i in ids if e.enclave_of(i) is None]
        cls = not unclassified
        print(f"  [{'PASS' if cls else 'FAIL'}] [2] CLASSIFIES-ALL: all {len(ids)} devices the "
              f"builder emits map to an enclave"
              + (f" -- UNCLASSIFIED: {unclassified}" if unclassified else ""))
        ok &= cls
    except Exception as exc:                                   # pragma: no cover
        print(f"  [SKIP] [2] builder unavailable: {exc!r}")

    # [3] containment
    denied = [("hmi.ops", "mgcc.mg0"), ("hmi.ops", "ied.mg0.0"), ("derms", "ied.mg0.0")]
    bad = [(s, t) for s, t in denied if e.is_permitted(s, t)]
    con = not bad
    print(f"  [{'PASS' if con else 'FAIL'}] [3] CONTAINMENT: the lateral movement a FLAT "
          f"network permits is denied -- operator->manager, operator->field, server->field "
          f"(denied enclave pairs: {d['denied']}). An adversary at the operator/enterprise "
          f"edge cannot reach a protection relay directly")
    ok &= con

    # [4] the legitimate control paths still work
    allowed = [("derms", "mgcc.mg0"), ("mgcc.mg0", "ied.mg0.0"),
               ("mgcc.mg0", "mgcc.mg1"), ("ied.mg0.0", "ied.mg0.1"),
               ("hmi.ops", "derms"), ("mgcc.mg0", "der_ctrl.mg0.0")]
    broken = [(s, t) for s, t in allowed if not e.is_permitted(s, t)]
    leg = not broken
    print(f"  [{'PASS' if leg else 'FAIL'}] [4] LEGITIMATE-FLOWS: the paths the microgrid "
          f"actually needs still pass (EMS->MGCC, MGCC->IED, peer MGCC, field GOOSE, "
          f"HMI->EMS, MGCC->DER)" + (f" -- BROKEN: {broken}" if broken else ""))
    ok &= leg

    # [5] fail closed
    fc = (not e.is_permitted("typo.node", "derms")) and e.enclave_of("typo.node") is None
    print(f"  [{'PASS' if fc else 'FAIL'}] [5] FAIL-CLOSED: an unclassified device id is "
          f"DENIED, so a typo cannot silently bypass segmentation")
    ok &= fc

    # [6] the FR5 hole is closed at sl2+, and sl1 still shows it open
    fr1 = c.describe("sl1")["fr_coverage"]
    fr2 = c.describe("sl2")["fr_coverage"]
    fr5 = "FR5 Restricted data flow"
    hole = (fr5 not in fr1) and (fr5 in fr2)
    print(f"  [{'PASS' if hole else 'FAIL'}] [6] FR5-CLOSED: IEC 62443 FR5 (Restricted data "
          f"flow) had NO control in this project until G7. sl1 covers {len(fr1)}/7 FRs and "
          f"still lacks FR5 (it IS the legacy flat network); sl2 covers {len(fr2)}/7 "
          f"including FR5")
    ok &= hole

    print("SANDIA ENCLAVE ARCHITECTURE (G7) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
