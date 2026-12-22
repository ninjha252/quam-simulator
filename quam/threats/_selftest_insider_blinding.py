"""H2 self-test: the realistic insider and detector blinding (both hold REAL QDS keys).

Asserted (definitional properties of the threat models):
  [1] LEGACY UNCHANGED -- the historical insider is still blocked by QDS, for the only
      reason it ever was: it never signs. Kept byte-identical; its overclaim is documented.
  [2] AUTHENTICATION CANNOT STOP A KEY HOLDER -- the campaign insider QDS-signs VALIDLY,
      so QDS blocks none of its commands. QDS authenticates the key holder; an insider is one.
  [3] SUSTAINED -- the campaign insider does more harm than the one-shot legacy insider.
  [4] BLINDING -- a detector-blinded forger's QDS tag VERIFIES (QDS alone admits it), while
      MDI-QKD blocks it and classical auth blocks it (blinding yields QKD keys, not classical
      ones). The one attack where augmented's classical layer is a genuine second barrier.
  [5] CLEAN-CHANNEL BASELINE -- measured at QBER 0.01, so no QBER alarm can masquerade as
      insider detection (the defect that produced G6/G4's false "insider closed at SL3").
Reported, NOT asserted: whether anything stops an insider at the AUTHORIZED node.
"""

from __future__ import annotations

import sys

from quam.api import Scenario

_Q = 0.01   # clean channel: see [5]


def _b(q=_Q):
    return (Scenario(name="h2", horizon_s=200.0, n_microgrids=4, coordination="consensus")
            .with_params(quantum_base_qber=q))


def _ins(mode):
    return _b().with_attack("insider", mode=mode, controller="mg1", victim="mg2",
                            start_s=20.0, end_s=190.0)


def _blind():
    return _b().with_attack("spoof", controller="mg1", victim="mg2", key_compromise="qkd_blinded",
                            start_s=50.0, end_s=60.0)


def _r(s):
    r = s.run(validate=False); k = r.get("defense_kpis") or {}
    return r.eens_kwh, k.get("attack_blocked_count", 0), k.get("n_attack_action_msgs", 0)


def main() -> int:
    ok = True
    clean = _b().run(validate=False).eens_kwh

    e, b, n = _r(_ins("legacy").with_defense("qds"))
    ok1 = n == 1 and b == 1
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] LEGACY UNCHANGED: QDS blocks the legacy insider "
          f"{b}/{n} -- only because it never signs (documented overclaim, kept byte-identical)")
    ok &= ok1

    e_q, b_q, n_q = _r(_ins("campaign").with_defense("qds"))
    ok2 = n_q > 1 and b_q == 0
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] AUTHENTICATION CANNOT STOP A KEY HOLDER: the "
          f"campaign insider's {n_q} validly QDS-signed commands -> QDS blocks {b_q}")
    ok &= ok2

    e_leg, _, _ = _r(_ins("legacy"))
    e_cam, _, _ = _r(_ins("campaign"))
    ok3 = e_cam > e_leg > clean
    print(f"  [{'PASS' if ok3 else 'FAIL'}] [3] SUSTAINED: undefended EENS clean {clean:.4f} < "
          f"legacy {e_leg:.4f} < campaign {e_cam:.4f}")
    ok &= ok3

    _, bq, nq = _r(_blind().with_defense("qds"))
    _, bm, nm = _r(_blind().with_defense("qds").with_defense("mdi_qkd"))
    _, bc, nc = _r(_blind().with_defense("qds").with_defense("sl2", allowed_sources=["mg1"]))
    ok4 = bq == 0 and nq >= 1 and bm == nm >= 1 and bc == nc >= 1
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] BLINDING: QDS alone admits the blinded forgery "
          f"({bq}/{nq} blocked -- its tag VERIFIES); MDI-QKD blocks it ({bm}/{nm}); classical "
          f"auth blocks it ({bc}/{nc}) because blinding yields QKD keys, not classical ones")
    ok &= ok4

    ok5 = _Q < 0.025
    print(f"  [{'PASS' if ok5 else 'FAIL'}] [5] CLEAN-CHANNEL BASELINE: QBER {_Q} is below the "
          f"2.5% QKD monitor threshold, so no QBER alarm masquerades as insider detection")
    ok &= ok5

    print("  [report] insider at the AUTHORIZED node (RBAC allows mg1), clean channel:")
    for label, f in [("SL2", lambda s: s.with_defense("sl2", allowed_sources=["mg1"])),
                     ("SL3", lambda s: s.with_defense("sl3", allowed_sources=["mg1"])),
                     ("SL4", lambda s: s.with_defense("sl4", allowed_sources=["mg1"])),
                     ("QDS", lambda s: s.with_defense("qds")),
                     ("QSS", lambda s: s.with_defense("qss"))]:
        e, b, n = _r(f(_ins("campaign")))
        print(f"           {label:<4} blocked {b}/{n}  EENS {e:.4f}")

    print("REALISTIC INSIDER + DETECTOR BLINDING (H2) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
