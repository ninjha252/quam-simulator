"""Self-test for the T3 threat: replay + content-modifying MITM, and the
classical replay/integrity detection baseline they defeat.

NOTE: the demonstrated gap is **content-integrity**, NOT
freshness. A staleness/freshness check IS enabled at ``hardened``
(``enforce_staleness`` → ``should_ignore_as_stale``) and WOULD catch a genuinely
stale replay — T3's commands are fresh (``blocked_stale`` = 0). So the honest
finding is content-integrity / non-repudiation → the **QDS** motivation;
QSTT (freshness) is a separate future motivation, not what T3 demonstrates.
NOTE: the identical-replay catch is contingent on the
``block_repeated_commands`` gate knob (enabled by ``hardened``; the ``paranoid``
degraded-threshold preset falls back to the ``none`` gate and catches neither).

Command-path threats through the ALREADY-VALIDATED chain (attack → PolicyDefense →
accepted intent → forced-shed → two-law → EENS). No new physics, no ``harm_gain``.

The classical defenses under test (``quam/defenses/gates.py``):
  * **Replay detection** — ``SignatureTracker`` (opt-in ``block_repeated_commands``):
    hashes ``(src,dst,action,shed,duration)`` and blocks a command repeated
    ``> max_repetitions`` within a cooldown.
  * **Command "signature"** — ``control_signature_value`` is a **static shared
    string** (``"quam_ctrl_v1"``), NOT a cryptographic MAC over the payload.

Two honest results (both @ the ``hardened`` profile, which enables both defenses):
  1. **Identical replay is CAUGHT.** An attacker re-sending the *identical* control
     command is blocked after the first repeats (false-allow low) — the replay
     detector works.
  2. **Content-modifying MITM / polymorphic replay EVADES.** An attacker that
     VARIES the command payload each time (a MITM tampering the commanded shed, or
     a polymorphic replay) defeats BOTH classical defenses at once: every variant
     has a different hash (replay detector can't match it) AND the static-string
     signature does not bind the content (so the tampered payload verifies). Result:
     the tampered commands are accepted → materially higher EENS.

This is the **content-integrity / non-repudiation gap** that motivates the
**QDS** primitive (information-theoretic content-integrity a static string cannot
provide). (Freshness itself is NOT the gap here — see the F-2 note above.) The
demonstrator uses a content-varying injector as the MITM vehicle;
a true intercept-modify MITM has the IDENTICAL detection gap (the static signature
binds no content), noted honestly.

Analytic backend (fast). Run:  python3 -m quam.threats._selftest_replay_mitm
"""

from __future__ import annotations


def main() -> int:
    from quam.scenarios.runner import run_scenario

    base = run_scenario({"name": "rm_base"})["eens_kwh"]

    def insider(defense, smin, smax, rate=0.2):
        s = run_scenario({"name": f"rm_{defense}_{smin}_{smax}", "params": {
            "attacks": ["insider"], "attack_start_s": 100, "attack_end_s": 500,
            "defense": defense,
            "insider": {"subtle_shed_min": smin, "subtle_shed_max": smax, "rate_per_s": rate}}})
        return s["eens_kwh"], s["defense_kpis"].get("false_allow_rate")

    # 1) Identical replay (fixed shed, re-sent) @ hardened -> caught by replay detection.
    e_id, far_id = insider("hardened", 0.16, 0.16)
    assert far_id is not None and far_id < 0.30, \
        f"identical replay NOT caught by replay detection (far={far_id})"

    # 2) Content-modifying MITM / polymorphic replay (varying shed) @ the SAME hardened
    #    profile -> evades both replay detection (new hash) and the static signature.
    e_mm, far_mm = insider("hardened", 0.08, 0.20)
    assert far_mm is not None and far_mm > 0.70, \
        f"content-varying MITM did NOT evade (far={far_mm})"
    assert far_mm > far_id + 0.3, f"no detection gap: far identical={far_id} vs varying={far_mm}"
    assert e_mm > e_id + 1e-6 and e_mm > base + 1e-6, \
        f"MITM did not cause more harm: base={base} identical={e_id} varying={e_mm}"

    print(f"[1] identical replay @hardened -> CAUGHT by replay detection: false_allow={far_id:.3f}, "
          f"eens={e_id:.3f} (base {base:.3f})")
    print(f"[2] content-modifying MITM / polymorphic replay @hardened -> EVADES (static signature binds no "
          f"content; new hash each time): false_allow={far_mm:.3f}, eens={e_mm:.3f} > identical {e_id:.3f}")
    print("    => CONTENT-INTEGRITY gap (not freshness; stale-check is live) -> the QDS motivation")
    print("REPLAY/MITM (T3) SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
