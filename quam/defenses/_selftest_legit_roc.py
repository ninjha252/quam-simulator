"""Self-test: realistic defense ROC with LEGITIMATE + forged traffic.

Motivation (the "it looks like a toy" concern): the shipped attack scenarios carry
ONLY attack traffic, so a crypto defense that rejects every forgery reads as a flat,
cost-free 100 % block. This test arms ``params["legit_traffic"]``
(:class:`~quam.scenarios.runner.LegitCommandTrafficProvider`) so the defense must
DISTINGUISH real commands from forged ones, and asserts the genuine classification
tradeoff that emerges — which is also the first FULL-scenario demonstration of the QDS
"admit direction" (a legit signed command is admitted end-to-end, long disclosed as
unit-level only).

The realistic picture (all numbers from a real ``run_scenario``):
  * A stealthy insider forges ``mg1→mg2`` priority actions; a legit authority issues
    real ``mg1→mg2`` priority actions (signed, when ``command_signing="qds"``).
  * **Classical (ACL + static control-signature):** admits the legit traffic BUT also
    admits ~94 % of the forgeries — it cannot tell a forged same-source command from a
    real one (the T2 insider gap). High ``false_allow``.
  * **QDS:** admits ALL legit traffic (``true_allow≈1``, ``false_block≈0``) AND rejects
    ALL forgeries (``false_allow≈0``) — the cryptographic signature distinguishes the
    key-holder from the forger. It EARNS its block rate by also passing legit traffic
    the forger cannot imitate; the advantage is a ~0.94→0 drop in ``false_allow`` at NO
    ``false_block`` cost.

Checks:
  1. Admit direction: legit signed priority actions are EMITTED and ADMITTED end-to-end
     under QDS (``n_legit_action_msgs>0``, ``true_allow≈1``, ``false_block≈0``).
  2. The ROC contrast: classical ``false_allow`` is high (>0.8 — forgeries pass) while
     QDS ``false_allow≈0``, with QDS's ``false_block`` NO WORSE than classical's — the
     genuine crypto advantage, not a free 100 %.
  3. Inert by default: absent ``params["legit_traffic"]`` no legit messages appear
     (byte-identity is covered globally by the regression harness).
  4. Determinism + no ground-truth peeking (the provider SETS ``is_attack=False``,
     never reads an attack label).

Run:  python3 -m quam.defenses._selftest_legit_roc
"""
from __future__ import annotations

import inspect


_INSIDER = {
    "attacks": ["insider"], "attack_start_s": 100, "attack_end_s": 500,
    "defense": "hardened", "defense_allowed_control_sources": ["mg1"],
    "insider": {"controller": "mg1", "victim": "mg2",
                "subtle_shed_min": 0.08, "subtle_shed_max": 0.20, "rate_per_s": 0.2},
}
_LEGIT = {"signer": "mg1", "dst": "mg2", "period_s": 40.0, "start_s": 60.0, "end_s": 520.0}


def _run(command_signing=None, legit=True):
    from quam.scenarios.runner import run_scenario
    p = dict(_INSIDER)
    p["insider"] = dict(_INSIDER["insider"])
    if legit:
        p["legit_traffic"] = dict(_LEGIT)
    if command_signing is not None:
        p["command_signing"] = command_signing
    s = run_scenario({"name": "legit_roc", "horizon_s": 600.0, "params": p})
    return s["defense_kpis"], s.get("threat_stats", {})


def _check_admit_direction() -> None:
    k, ts = _run(command_signing="qds")
    n_legit = int(k.get("n_legit_action_msgs", 0))
    assert n_legit >= 5, f"expected legit traffic to flow, got {n_legit} legit action msgs"
    assert int(ts.get("legit_traffic", {}).get("legit_signed", 0)) == n_legit, (
        "every legit command should be QDS-signed under command_signing='qds'"
    )
    true_allow = float(k.get("true_allow_rate") or 0.0)
    false_block = float(k.get("false_block_rate") or 0.0)
    assert true_allow >= 0.99, f"QDS did NOT admit legit signed traffic (true_allow={true_allow})"
    assert false_block <= 0.01, f"QDS wrongly blocked legit traffic (false_block={false_block})"
    print(f"[1] admit direction (full scenario, not unit-level): {n_legit} legit signed priority "
          f"actions ADMITTED end-to-end under QDS (true_allow={true_allow:.2f}, false_block={false_block:.2f}) OK")


def _check_roc_contrast() -> None:
    kq, _ = _run(command_signing="qds")
    kc, _ = _run(command_signing="none")

    fa_qds = float(kq.get("false_allow_rate") or 0.0)
    fa_cls = float(kc.get("false_allow_rate") or 0.0)
    fb_qds = float(kq.get("false_block_rate") or 0.0)
    fb_cls = float(kc.get("false_block_rate") or 0.0)
    ta_qds = float(kq.get("true_allow_rate") or 0.0)
    ta_cls = float(kc.get("true_allow_rate") or 0.0)

    # Classical admits legit but CANNOT tell same-source forgeries apart -> high false_allow.
    assert ta_cls >= 0.99, f"classical should still admit legit (true_allow={ta_cls})"
    assert fa_cls >= 0.80, (
        f"classical should let same-source forgeries THROUGH (false_allow={fa_cls}); if this is "
        f"~0 the attack is not actually evading the classical layer (test scenario misconfigured)"
    )
    # QDS blocks the forgeries...
    assert fa_qds <= 0.01, f"QDS should reject the forgeries (false_allow={fa_qds})"
    # ...while ALSO admitting legit -> its advantage is a big false_allow drop at NO extra
    # false_block cost (it EARNS the block rate; it is not a free flat 100%).
    assert (fa_cls - fa_qds) >= 0.70, f"QDS false_allow advantage too small ({fa_cls}->{fa_qds})"
    assert fb_qds <= fb_cls + 1e-9, (
        f"QDS should not pay MORE false_block than classical for its lower false_allow "
        f"(qds={fb_qds}, classical={fb_cls})"
    )
    print(f"[2] ROC contrast: classical passes {fa_cls*100:.0f}% of forgeries (can't distinguish "
          f"same-source) while admitting legit; QDS drops false_allow to {fa_qds*100:.0f}% at NO extra "
          f"false_block ({fb_qds:.2f} vs {fb_cls:.2f}) -- it EARNS the block rate OK")


def _check_inert_by_default() -> None:
    k, _ = _run(command_signing="qds", legit=False)
    assert int(k.get("n_legit_action_msgs", 0)) == 0, (
        "LegitCommandTrafficProvider must emit nothing absent params['legit_traffic']"
    )
    print("[3] inert by default: absent params['legit_traffic'] no legit messages appear "
          "(byte-identity covered globally by the regression harness) OK")


def _check_determinism_and_no_peek() -> None:
    import ast
    from quam.scenarios.runner import LegitCommandTrafficProvider

    k1, _ = _run(command_signing="qds")
    k2, _ = _run(command_signing="qds")
    for key in ("true_allow_rate", "false_allow_rate", "false_block_rate", "n_legit_action_msgs"):
        assert k1.get(key) == k2.get(key), f"non-deterministic KPI {key}: {k1.get(key)} vs {k2.get(key)}"

    src = inspect.getsource(LegitCommandTrafficProvider)
    tree = ast.parse(src)
    reads = [n.attr for n in ast.walk(tree)
             if isinstance(n, ast.Attribute) and n.attr in ("is_attack", "attack_label")
             and isinstance(n.ctx, ast.Load)]
    assert not reads, f"LegitCommandTrafficProvider READS a ground-truth label {reads} (it must only SET is_attack=False)"
    print("[4] determinism (identical KPIs across runs) + no ground-truth peeking (the provider only "
          "SETS is_attack=False on its own messages, never READS an attack label) OK")


def main() -> int:
    _check_admit_direction()
    _check_roc_contrast()
    _check_inert_by_default()
    _check_determinism_and_no_peek()
    print("LEGIT ROC SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
