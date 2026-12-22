"""H1 self-test: selective QDS scope + the QKD-failure policy, under a downgrade attack.

The downgrade attack: zero the quantum channel's key rate (a real starvation of the QDS
pools, unlike the ``key_exhaust`` QBER nudge), then forge a command with stolen
long-term keys. Asserts the MECHANICS each policy is defined to have -- not which
policy "wins".

  [1] STARVATION IS REAL -- QKD down -> 0 legitimate commands can be QDS-signed.
  [2] QKD UP -- every policy blocks a classical-key forgery and blocks no legit command.
  [3] QKD DOWN, classical key stolen --
        fail_closed        forgery blocked, ALL legit commands blocked (availability)
        fallback_classical forgery ADMITTED (the downgrade attack succeeds)
        fallback_pqc       forgery blocked, no legit command blocked
        hybrid_pqc         forgery blocked, no legit command blocked
  [4] QKD DOWN, ALL long-term keys stolen -- PQC fallback/hybrid are defeated; only
      fail_closed still holds integrity. No policy wins every cell.
  [5] SCOPE -- QDS only guards destinations in ``qds_protected_mgs``.
  [6] NO GROUND TRUTH -- PolicyGate.decide reads no is_attack / attack_label.
"""

from __future__ import annotations

import ast
import inspect
import sys
import textwrap

from quam.api import Scenario

_LEGIT = {"signer": "mg1", "dst": "mg2", "period_s": 20.0, "start_s": 30.0, "end_s": 380.0}


def _run(policy="fail_closed", down=False, kc="classical", scope=None, forge=True):
    pp = {"quantum_base_qber": 0.05, "legit_traffic": dict(_LEGIT), "qkd_failure_policy": policy}
    if scope is not None:
        pp["qds_protected_mgs"] = list(scope)
    s = (Scenario(name="h1", horizon_s=400.0, n_microgrids=4, coordination="consensus")
         .with_params(**pp).with_defense("qds"))
    if down:
        s = s.with_attack("quantum_channel_attack", attack="pns", pns_key_fraction=0.0,
                          start_s=0.0, end_s=400.0)
    if forge:
        s = s.with_attack("spoof", victim="mg2", key_compromise=kc, start_s=200.0, end_s=220.0)
    r = s.run(validate=False)
    k = r.get("defense_kpis") or {}
    lt = (r.get("threat_stats") or {}).get("legit_traffic", {})
    n, blk = k.get("n_attack_action_msgs", 0), k.get("attack_blocked_count", 0)
    fbr = k.get("false_block_rate")
    return {"forgery_blocked": bool(n) and blk >= n,
            "legit_blocked": (fbr if isinstance(fbr, float) and fbr == fbr else 0.0),
            "signed": lt.get("legit_signed", 0), "emitted": lt.get("legit_emitted", 0)}


def main() -> int:
    ok = True

    up, dn = _run(down=False, forge=False), _run(down=True, forge=False)
    ok1 = up["signed"] == up["emitted"] > 0 and dn["signed"] == 0 and dn["emitted"] > 0
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] STARVATION IS REAL: legit QDS-signed "
          f"{up['signed']}/{up['emitted']} with QKD up, {dn['signed']}/{dn['emitted']} with "
          f"the channel's key rate zeroed")
    ok &= ok1

    rows = {}
    for pol in ("fail_closed", "fallback_classical", "fallback_pqc", "hybrid_pqc"):
        for down in (False, True):
            rows[(pol, down)] = _run(pol, down)
    ok2 = all(rows[(p, False)]["forgery_blocked"] and rows[(p, False)]["legit_blocked"] == 0.0
              for p in ("fail_closed", "fallback_classical", "fallback_pqc", "hybrid_pqc"))
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] QKD UP: every policy blocks the classical-key "
          f"forgery and blocks no legitimate command")
    ok &= ok2

    fc, fcl, fp, hp = (rows[("fail_closed", True)], rows[("fallback_classical", True)],
                       rows[("fallback_pqc", True)], rows[("hybrid_pqc", True)])
    ok3 = (fc["forgery_blocked"] and fc["legit_blocked"] == 1.0
           and not fcl["forgery_blocked"]
           and fp["forgery_blocked"] and fp["legit_blocked"] == 0.0
           and hp["forgery_blocked"] and hp["legit_blocked"] == 0.0)
    print(f"  [{'PASS' if ok3 else 'FAIL'}] [3] QKD DOWN + classical key stolen: fail_closed "
          f"blocks the forgery but {fc['legit_blocked']:.0%} of legit commands; "
          f"fallback_classical ADMITS the forgery (the downgrade attack); fallback_pqc and "
          f"hybrid_pqc block it with {fp['legit_blocked']:.0%} / {hp['legit_blocked']:.0%} "
          f"legit blocked")
    ok &= ok3

    a_fc = _run("fail_closed", True, kc="all_long_term")
    a_fp = _run("fallback_pqc", True, kc="all_long_term")
    a_hp = _run("hybrid_pqc", True, kc="all_long_term")
    ok4 = a_fc["forgery_blocked"] and not a_fp["forgery_blocked"] and not a_hp["forgery_blocked"]
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] QKD DOWN + ALL long-term keys stolen: PQC "
          f"fallback and hybrid are defeated; only fail_closed holds integrity. No policy "
          f"wins every cell -- hence fail-closed for the safety-critical few, PQC for the rest")
    ok &= ok4

    in_scope = _run("fail_closed", False, scope=["mg2"])
    out_scope = _run("fail_closed", False, scope=["mg3"])
    ok5 = in_scope["forgery_blocked"] and not out_scope["forgery_blocked"]
    print(f"  [{'PASS' if ok5 else 'FAIL'}] [5] SCOPE: with mg2 protected the forgery at mg2 is "
          f"blocked; with only mg3 protected QDS does not guard mg2 and (no classical profile "
          f"armed here) the forgery is admitted")
    ok &= ok5

    # Scoped to the code H1 added. PolicyGate.decide ALSO contains a pre-existing,
    # intentional read of msg.is_attack: the ``oracle_block_attacks`` upper-bound
    # analysis branch, OFF by default and already documented/excluded by
    # _selftest_qds.py. A first version of this check scanned all of decide() and
    # flagged that branch -- a false positive, recorded so it is not reintroduced.
    from quam.defenses import gates, provider
    from quam.defenses.gates import PolicyGate
    dsrc = inspect.getsource(PolicyGate.decide)
    a = dsrc.index("if is_priority_auth and self.cfg.require_qds_signature")
    b = dsrc.index("if is_priority_auth and self.cfg.require_quantum_control_token")
    h1_src = [textwrap.dedent(dsrc[a:b]),
              textwrap.dedent(inspect.getsource(PolicyGate.set_qkd_outage)),
              textwrap.dedent(inspect.getsource(PolicyGate._qds_in_scope)),
              textwrap.dedent(inspect.getsource(gates._dst_mg)),
              textwrap.dedent(inspect.getsource(provider.PolicyDefenseProvider.step))]
    peek = sorted({n.attr for src in h1_src for n in ast.walk(ast.parse(src))
                   if isinstance(n, ast.Attribute)} & {"is_attack", "attack_label"})
    only_oracle = all(("oracle_block_attacks" in ln) for ln in dsrc.splitlines()
                      if "msg.is_attack" in ln and not ln.strip().startswith("#"))
    ok6 = not peek and only_oracle
    print(f"  [{'PASS' if ok6 else 'FAIL'}] [6] NO GROUND TRUTH: the H1 code (QDS/outage "
          f"block, scope, outage feed) reads {peek or 'no ground-truth fields'}; the only "
          f"is_attack read left in decide() is the pre-existing, default-OFF "
          f"oracle_block_attacks analysis branch")
    ok &= ok6

    print("QKD-FAILURE POLICY + SELECTIVE SCOPE (H1) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
