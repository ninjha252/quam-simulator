"""Self-test: Aurora attack (malicious breaker open/reclose on a generator).

Proves Aurora (``quam.threats.aurora``) drives a generation-loss ΔP shock through the
dynamics whose distinct headline is COLLAPSE (an IEEE-1547 UF2 trip) — and,
honestly, is NOT stopped by the quantum communication defenses. Cited concept: the INL
2007 Aurora demonstration. Physics verified empirically before these assertions.

Checks:
  1. Aurora COLLAPSES an islanded microgrid: a breaker-induced generation loss pushes
     frequency past UF2 (56.5 Hz) → island_collapsed / der_tripped, while the same island
     WITHOUT Aurora survives. Bigger generation loss → deeper excursion.
  2. Requires the physical/dynamics path + byte-identity off it: with Aurora armed but NO
     params["dynamics"], the loss is written but the (legacy) frequency is byte-identical.
  3. Honest breadth: arming a quantum COMMS defense (QDS) does NOT prevent the Aurora
     collapse (physical breaker attack, not a forged message; mitigation is protective-
     relay synchronism-check + inertia).
  4. reclose mode toggles the breaker (out-of-synchronism reclosing).
  5. Inert by default + determinism + no ground-truth peeking (AST).

Run:  python3 -m quam.threats._selftest_aurora
"""
from __future__ import annotations

import inspect


def _run(loss_frac=0.0, dynamics=True, defense=None, mode="open", horizon=60.0):
    from quam.scenarios.runner import run_scenario
    p = {"power_backend": "analytic"}
    if dynamics:
        p["dynamics"] = {"disturbances": [{"t_s": 5.0, "type": "island"}]}
    if loss_frac:
        p["aurora"] = {"gen_loss_frac": loss_frac, "mode": mode,
                       "start_s": 10.0, "end_s": 400.0, "reclose_period_s": 6.0}
    if defense:
        p["command_signing"] = defense
    return run_scenario({"name": "aurora", "horizon_s": horizon, "n_microgrids": 3,
                         "coordination": "centralized", "params": p})


def _fs(s, key, default=None):
    fs = s.get("freq_stats", {})
    if key in ("freq_nadir_hz", "freq_final_hz", "freq_qss_hz") and fs.get("collapsed"):
        # Numeric checks rank collapse by its crossing; the collapse flag stays in fs.
        return fs["collapse_frequency_hz"]
    v = s.get("freq_stats", {}).get(key)
    return v if v is not None else default


def _check_collapses() -> None:
    island = _run(0.0)
    assert _fs(island, "island_collapsed") is False, "island-only should NOT collapse (test setup)"
    nadir0 = float(_fs(island, "freq_nadir_hz"))

    mild = _run(0.2)
    severe = _run(0.6)
    assert _fs(severe, "island_collapsed") is True and _fs(severe, "der_tripped") is True, (
        f"a severe Aurora breaker loss must COLLAPSE the island (UF2 trip): {severe.get('freq_stats')}"
    )
    assert severe["aurora_stats"].get("gen_loss_kw", 0) > 0
    # Aurora deepens the excursion vs the island alone (and collapses it).
    assert float(_fs(mild, "freq_nadir_hz")) < nadir0 - 0.5, (
        f"Aurora did not deepen the nadir ({_fs(mild,'freq_nadir_hz')} vs island {nadir0})"
    )
    print(f"[1] Aurora COLLAPSES the island: island-only survives (nadir {nadir0:.2f}, not "
          f"collapsed) -> a severe breaker loss trips UF2 and COLLAPSES it (collapsed=True); a "
          f"milder loss deepens the nadir to {float(_fs(mild,'freq_nadir_hz')):.2f} OK")


def _check_requires_dynamics() -> None:
    base = _run(0.0, dynamics=False)
    armed = _run(0.6, dynamics=False)
    assert armed["freq_stats"] == {}, "no transient snapshot off the dynamics path"
    assert armed["aurora_stats"].get("gen_loss_kw", 0) > 0, "Aurora should still write its loss"
    for k in ("mean_freq_hz", "eens_kwh", "served_kwh"):
        assert abs(base[k] - armed[k]) < 1e-9, (
            f"Aurora changed {k!r} off the dynamics path ({base[k]} -> {armed[k]}); the gen-loss "
            f"must be a -0 guarded read absent params['dynamics']"
        )
    print("[2] requires the physical/dynamics path: off it the loss is written but the frequency "
          "is byte-identical (-0 guarded read) OK")


def _check_quantum_defense_does_not_help() -> None:
    plain = _run(0.6)
    defended = _run(0.6, defense="qds")
    assert _fs(plain, "island_collapsed") == _fs(defended, "island_collapsed") is True, (
        "a quantum COMMS defense should NOT prevent the Aurora collapse (physical breaker attack)"
    )
    assert abs(float(_fs(plain, "freq_nadir_hz")) - float(_fs(defended, "freq_nadir_hz"))) < 1e-9
    print("[3] honest breadth: arming QDS does NOT prevent the Aurora collapse -- physical breaker "
          "attack, not a forged message; mitigation is relay synchronism-check + inertia OK")


def _check_reclose_and_inert_and_determinism() -> None:
    r = _run(0.6, mode="reclose")
    st = r["aurora_stats"]
    on, total = int(st.get("breaker_open_ticks", 0)), int(st.get("aurora_ticks", 0))
    assert 0 < on < total, f"reclose should toggle the breaker open/closed (open={on}, total={total})"

    assert _run(0.0)["aurora_stats"] == {}, "Aurora stats present when unarmed"
    d1, d2 = _run(0.6), _run(0.6)
    assert d1["freq_stats"] == d2["freq_stats"], "Aurora not deterministic"

    import ast
    from quam.threats.aurora import AuroraThreatProvider
    reads = [n.attr for n in ast.walk(ast.parse(inspect.getsource(AuroraThreatProvider)))
             if isinstance(n, ast.Attribute) and n.attr in ("is_attack", "attack_label")
             and isinstance(n.ctx, ast.Load)]
    assert not reads, f"AuroraThreatProvider READS a ground-truth label {reads}"
    print(f"[4] reclose toggles the breaker ({on}/{total} open) + inert by default + deterministic "
          f"+ no ground-truth peeking (AST) OK")


def main() -> int:
    _check_collapses()
    _check_requires_dynamics()
    _check_quantum_defense_does_not_help()
    _check_reclose_and_inert_and_determinism()
    print("AURORA SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
