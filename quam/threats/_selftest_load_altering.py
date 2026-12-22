"""Self-test for the T2 threat: load-altering / false-setpoint attacks.

A COMMAND-path threat (vs T1's measurement-path FDI): the adversary forces load
off (or issues a false shed command) — acting through the ALREADY-VALIDATED
machinery (attack → PolicyDefense verdict → accepted control-intent → the power
provider's forced-shed floor → the two-law dispatch → EENS). No new physics, no
``harm_gain``: the shed fraction is the physical attack input; harm emerges.

Two honest results:

  1. **Graded load-altering harm.** Sweeping the forced-shed fraction (the
     load-altering magnitude) raises **critical EENS** monotonically — the real
     energy balance + two-law critical accounting turn the attack into lost
     critical load once the forced shed drives served below the critical block.

  2. **The plausibility gap (detection contrast).** The hardened policy defense
     BLOCKS the OVERT spoof (forged/unauthorized source) — false-allow → 0, EENS
     back to baseline — but the SUBTLE INSIDER (valid credentials, a small shed
     under the plausibility threshold) **EVADES the same defense** (false-allow 1.0)
     and still causes EENS. The classic "authenticated-but-malicious" command that
     passes plausibility but mis-dispatches.

Analytic backend (fast, no pandapower). Run:
    python3 -m quam.threats._selftest_load_altering
"""

from __future__ import annotations


def main() -> int:
    from quam.scenarios.runner import run_scenario

    def spoof(shed, defense="none"):
        s = run_scenario({"name": f"sp_{shed}_{defense}", "params": {
            "attacks": ["spoof"], "attack_start_s": 100, "attack_end_s": 500,
            "defense": defense, "spoof": {"forced_shed_frac": shed}}})
        return s

    def insider(defense="hardened"):
        s = run_scenario({"name": f"ins_{defense}", "params": {
            "attacks": ["insider"], "attack_start_s": 100, "attack_end_s": 500,
            "defense": defense}})
        return s

    base = run_scenario({"name": "la_base"})["eens_kwh"]

    # 1) Graded load-altering harm: forced-shed magnitude -> critical EENS.
    crit = []
    for sh in (0.2, 0.4, 0.6, 0.8):
        s = spoof(sh, "none")
        crit.append((sh, s.get("eens_critical_kwh", 0.0)))
    crit_seq = [c for _, c in crit]
    assert all(crit_seq[i + 1] >= crit_seq[i] - 1e-9 for i in range(len(crit_seq) - 1)) \
        and crit_seq[-1] > crit_seq[0] > 0.0, f"load-altering harm not graded/monotone: {crit}"
    print(f"[1] load-altering forced-shed -> critical EENS graded/monotone: "
          f"{[(sh, round(c,3)) for sh,c in crit]} kWh OK")

    # 2) The plausibility gap: hardened BLOCKS the overt spoof but the subtle insider EVADES.
    ov = spoof(0.75, "hardened")
    far_overt = ov["defense_kpis"].get("false_allow_rate")
    assert far_overt is not None and far_overt <= 0.01, f"hardened did not block the overt spoof: {far_overt}"
    assert ov["eens_kwh"] <= base * 1.2, f"blocked spoof still moved EENS: {ov['eens_kwh']} vs base {base}"

    ins = insider("hardened")
    far_ins = ins["defense_kpis"].get("false_allow_rate")
    assert far_ins is not None and far_ins >= 0.5, f"subtle insider did NOT evade hardened: {far_ins}"
    assert ins["eens_kwh"] > base + 1e-6, f"evading insider caused no EENS: {ins['eens_kwh']} vs base {base}"
    print(f"[2] plausibility gap @hardened: overt spoof BLOCKED (false_allow={far_overt}, "
          f"eens={ov['eens_kwh']:.3f}≈base {base:.3f}); subtle insider EVADES "
          f"(false_allow={far_ins}, eens={ins['eens_kwh']:.3f} > base) OK")

    print("LOAD-ALTERING (T2) SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
