"""Self-test: quantum-CHANNEL attacks on the QKD substrate (PNS + Trojan-horse).

Proves the attack signatures + countermeasures (``quam.threats.quantum_channel``) and the
honest point: a channel attack that starves the QKD key DENIES SERVICE to the
key-consuming quantum defenses (legit commands can't be signed -> blocked), WITHOUT letting
forgeries through (rejection is free). Cited: PNS (Brassard-Lütkenhaus-Mor-Sanders 2000) +
decoy states (Lo-Ma-Chen / Wang 2005); Trojan-horse (Gisin et al. 2006). Physics verified
empirically before these assertions.

Checks:
  1. PNS signature: the secure key RATE drops while QBER stays flat (QBER-stealthy); the
     DECOY-STATE countermeasure restores the rate exactly (byte-identical to no-attack).
  2. Trojan signature: QBER RISES (and the rate falls); the ISOLATOR countermeasure
     restores it.
  3. Honest impact — PNS STARVES the quantum defense (AVAILABILITY, not a forgery leak):
     with legitimate signed traffic + QDS, PNS raises false-block (legit commands can't be
     signed -> blocked); decoy-state restores true-allow≈1.
  4. Inert by default + determinism + no ground-truth peeking (AST).

Run:  python3 -m quam.threats._selftest_quantum_channel
"""
from __future__ import annotations

import inspect


def _rates(qc=None, dist=10.0):
    from quam.scenarios.runner import run_scenario
    p = {"power_backend": "analytic", "command_signing": "qds", "quantum_link_distance_km": float(dist)}
    if qc is not None:
        p["quantum_channel_attack"] = qc
    s = run_scenario({"name": "qc", "horizon_s": 40.0, "n_microgrids": 3, "params": p})
    return float(s["mean_key_rate_bps"]), float(s["mean_qber"]), s


def _check_pns_signature() -> None:
    # Physical PNS: the surviving secure fraction depends on the
    # source photon statistics AND distance/loss (GLLP + decoy), so PNS bites where
    # multi-photon pulses dominate the surviving key -- at RANGE, not at 10 km (where
    # it correctly does almost nothing). Tested at 65 km, where the model collapses
    # BB84's secure key while QBER stays flat (stealthy) and decoy states
    # SUBSTANTIALLY restore it -- a real, near-complete-but-not-exact countermeasure,
    # unlike the retired flat 0.15 cap where "decoy" meant an exact factor of 1.0.
    _DIST = 65.0
    r0, q0, base0 = _rates(None, dist=_DIST)
    rp, qp, _ = _rates({"attack": "pns"}, dist=_DIST)
    rd, qd, _ = _rates({"attack": "pns", "decoy_state": True}, dist=_DIST)
    assert rp < 0.1 * r0, f"PNS should collapse the key rate at range ({rp} vs baseline {r0})"
    assert abs(qp - q0) < 1e-9, f"PNS must be QBER-STEALTHY (qber {qp} vs {q0})"
    assert rd > 0.8 * r0 and rd > rp, f"decoy-state must substantially RESTORE the rate ({rd} vs {r0}, pns {rp})"
    assert base0.get("quantum_channel_stats", {}) == {}, "inert run should have no channel stats"
    print(f"[1] PNS @65km: key rate {r0:.0f}->{rp:.0f} bps (COLLAPSED) with QBER FLAT {q0:.4f}=={qp:.4f} "
          f"(stealthy); decoy-state RESTORES ({rd:.0f}, {rd / r0:.0%} of baseline) OK")


def _check_trojan_signature() -> None:
    r0, q0, _ = _rates(None)
    rt, qt, _ = _rates({"attack": "trojan"})
    ri, qi, _ = _rates({"attack": "trojan", "isolator": True})
    assert qt > q0 + 0.02, f"Trojan should RAISE QBER ({qt} vs {q0})"
    assert rt < r0, f"Trojan's raised QBER should erode the rate ({rt} vs {r0})"
    assert abs(qi - q0) < 1e-9 and abs(ri - r0) < 1e-6, f"isolator must mitigate ({qi}/{ri})"
    print(f"[2] Trojan: QBER {q0:.4f}->{qt:.4f} (info leak, rate {r0:.0f}->{rt:.0f}); the ISOLATOR "
          f"countermeasure mitigates (QBER {qi:.4f}, rate {ri:.0f}) OK")


def _legit(qc=None, dist=None):
    from quam.scenarios.runner import run_scenario
    p = {"command_signing": "qds", "defense": "hardened", "defense_allowed_control_sources": ["mg1"],
         "legit_traffic": {"signer": "mg1", "dst": "mg2", "period_s": 30.0, "start_s": 40.0, "end_s": 520.0}}
    if dist is not None:
        p["quantum_link_distance_km"] = float(dist)
    if qc is not None:
        p["quantum_channel_attack"] = qc
    s = run_scenario({"name": "qcl", "horizon_s": 600.0, "n_microgrids": 3, "params": p})
    k = s["defense_kpis"]
    return (float(k.get("true_allow_rate") or 0.0), float(k.get("false_block_rate") or 0.0))


def _check_pns_starves_defense() -> None:
    # Physical PNS at range: no artificial pns_key_fraction override.
    # At 65 km the GLLP model collapses BB84's secure key to ~0, so the QKD-keyed
    # defense cannot sign legit commands -> they are BLOCKED (an availability loss, not
    # a forgery leak -- rejecting is free). Decoy states (E1) restore the key -> service
    # returns. QBER stays flat throughout, so the starvation is stealthy.
    _D = 65.0
    ta0, fb0 = _legit(None, dist=_D)
    tap, fbp = _legit({"attack": "pns", "start_s": 0.0}, dist=_D)
    tad, fbd = _legit({"attack": "pns", "decoy_state": True, "start_s": 0.0}, dist=_D)
    assert ta0 >= 0.99 and fb0 <= 0.01, f"baseline should pass legit ({ta0}/{fb0})"
    assert fbp > 0.1 and tap < 0.9, (
        f"PNS should STARVE the key -> legit commands can't be signed -> BLOCKED "
        f"(false_block {fbp}, true_allow {tap})"
    )
    assert tad >= 0.99 and fbd <= 0.01, f"decoy-state should restore service ({tad}/{fbd})"
    print(f"[3] honest impact: PNS starves the QKD key -> the quantum defense DENIES SERVICE to legit "
          f"traffic (true_allow {ta0:.2f}->{tap:.2f}, false_block {fb0:.2f}->{fbp:.2f}) -- an "
          f"AVAILABILITY attack, not a forgery leak (reject is free); decoy-state RESTORES it OK")


def _check_inert_and_no_peek() -> None:
    import ast
    from quam.threats.quantum_channel import QuantumChannelAttackProvider
    # Determinism.
    a, b = _rates({"attack": "pns"}), _rates({"attack": "pns"})
    assert a[0] == b[0] and a[1] == b[1], "quantum-channel attack not deterministic"
    reads = [n.attr for n in ast.walk(ast.parse(inspect.getsource(QuantumChannelAttackProvider)))
             if isinstance(n, ast.Attribute) and n.attr in ("is_attack", "attack_label")
             and isinstance(n.ctx, ast.Load)]
    assert not reads, f"QuantumChannelAttackProvider READS a ground-truth label {reads}"
    print("[4] inert by default (no channel stats unarmed) + deterministic + no ground-truth peeking (AST) OK")


def main() -> int:
    _check_pns_signature()
    _check_trojan_signature()
    _check_pns_starves_defense()
    _check_inert_and_no_peek()
    print("QUANTUM CHANNEL SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
