"""Self-test: MadIoT (Manipulation of demand via IoT) load-altering attack.

Proves MadIoT (``quam.threats.madiot``) drives a REAL frequency transient through the
dynamics and — honestly — is NOT stopped by the quantum communication defenses.
Cited concept: Soltan, Mittal, Poor, "BlackIoT," USENIX Security 2018. The physics was
verified empirically (a demand surge → swing-equation excursion) BEFORE these assertions.

Checks:
  1. MadIoT physically bites: on an islanded (vulnerable) microgrid, a demand surge
     DEEPENS the frequency excursion and lowers the settled frequency vs no MadIoT, and
     severity is MONOTONE in the surge fraction (bigger botnet → worse): lower settled
     frequency, then collapse, then earlier collapse / more EENS.
  2. Requires the physical/dynamics path + byte-identity off it: with MadIoT armed but NO
     params["dynamics"], the surge is written but the (legacy grid-tied) frequency is
     unaffected (+0 guarded read) → mean_freq/eens byte-identical to no-MadIoT.
  3. The honest breadth: arming a quantum COMMS defense (command_signing="qds") does NOT
     reduce the MadIoT frequency harm — it is a physical demand attack, not a forged
     message; mitigation is physical (UFLS + inertia, both in the transient dynamics).
  4. Inert by default (no madiot_stats absent params["madiot"]) + determinism.
  5. No ground-truth peeking (AST): the provider authors its own surge, never reads a label.
  6. Oscillate mode toggles the botnet on/off (a repeated demand shock).

Run:  python3 -m quam.threats._selftest_madiot
"""
from __future__ import annotations

import inspect


def _run(surge_frac=0.0, dynamics=True, defense=None, mode="step", horizon=70.0):
    from quam.scenarios.runner import run_scenario
    p = {"power_backend": "analytic"}
    if dynamics:
        p["dynamics"] = {"disturbances": [{"t_s": 5.0, "type": "island"}]}
    if surge_frac:
        p["madiot"] = {"surge_frac": surge_frac, "mode": mode,
                       "start_s": 10.0, "end_s": 400.0, "period_s": 16.0}
    if defense:
        p["command_signing"] = defense
    s = run_scenario({"name": "madiot", "horizon_s": horizon, "n_microgrids": 3,
                      "coordination": "centralized", "params": p})
    return s


def _fs(s, key, default=None):
    fs = s.get("freq_stats", {})
    if key in ("freq_nadir_hz", "freq_final_hz", "freq_qss_hz") and fs.get("collapsed"):
        # Numeric checks rank collapse by its crossing; the collapse flag stays in fs.
        return fs["collapse_frequency_hz"]
    v = s.get("freq_stats", {}).get(key)
    return float(v) if isinstance(v, (int, float)) else default


def _check_bites_and_monotone() -> None:
    island = _run(0.0)                       # island only (the vulnerable condition)
    n0, q0 = _fs(island, "freq_nadir_hz"), _fs(island, "freq_qss_hz")
    assert n0 is not None and q0 is not None, "dynamics did not produce a transient baseline"

    runs = []
    for sf in (0.1, 0.3, 0.6):
        s = _run(sf)
        assert s["madiot_stats"].get("surge_kw", 0) > 0, "MadIoT wrote no surge"
        runs.append({
            "collapsed": bool(s["freq_stats"].get("collapsed")),
            "t_collapse_s": s["freq_stats"].get("t_collapse_s"),
            "eens": float(s["eens_kwh"]),
            "qss": _fs(s, "freq_qss_hz"),
        })
    # Severity ordering. Collapse is absorbing at 57 Hz, so a collapsed run has no settled
    # frequency and ranks worse than any survivor; among collapsed runs, earlier collapse
    # and larger EENS are worse. A bigger surge must never be less severe.
    detail = [(r["collapsed"], r["t_collapse_s"], r["eens"], r["qss"]) for r in runs]
    assert not all(r["collapsed"] for r in runs), (
        f"sweep not discriminating: all surges collapsed (collapsed, t_collapse_s, eens, qss): {detail}")
    for i in range(len(runs) - 1):
        a, b = runs[i], runs[i + 1]
        msg = f"severity not monotone in surge at pair {i}->{i+1} (collapsed, t_collapse_s, eens, qss): {detail}"
        if not a["collapsed"] and not b["collapsed"]:
            assert a["qss"] > b["qss"], msg
        elif not a["collapsed"] and b["collapsed"]:
            pass
        elif a["collapsed"] and not b["collapsed"]:
            raise AssertionError(msg)
        else:
            assert b["t_collapse_s"] <= a["t_collapse_s"] + 1e-9, msg
            assert b["eens"] >= a["eens"] - 1e-9, msg
    sev = [("collapsed@t=%.2fs, EENS %.2f" % (r["t_collapse_s"], r["eens"])) if r["collapsed"]
           else "%.2f Hz" % r["qss"] for r in runs]
    # A meaningful surge deepens the excursion below the island-only nadir.
    big = _run(0.4)
    nb, qb = _fs(big, "freq_nadir_hz"), _fs(big, "freq_qss_hz")
    assert nb < n0 - 0.5, f"MadIoT did not deepen the nadir ({nb} vs island {n0})"
    assert qb < q0 - 1.0, f"MadIoT did not suppress recovery ({qb} vs island {q0})"
    print(f"[1] MadIoT bites: island-only nadir {n0:.2f}/qss {q0:.2f} -> MadIoT(0.4) nadir "
          f"{nb:.2f}/qss {qb:.2f}; severity monotone in surge (0.1/0.3/0.6) {sev} OK")


def _check_requires_dynamics() -> None:
    base = _run(0.0, dynamics=False)             # no dynamics, no madiot
    armed = _run(0.4, dynamics=False)            # madiot armed, but NO dynamics path
    assert armed["freq_stats"] == {}, "no transient snapshot should exist off the dynamics path"
    assert armed["madiot_stats"].get("surge_kw", 0) > 0, "MadIoT should still write its surge"
    for k in ("mean_freq_hz", "eens_kwh", "served_kwh"):
        assert abs(base[k] - armed[k]) < 1e-9, (
            f"MadIoT changed {k!r} off the dynamics path ({base[k]} -> {armed[k]}); the surge "
            f"must be a +0 guarded read absent params['dynamics']"
        )
    print("[2] requires the physical/dynamics path: off it the surge is written but the "
          "frequency is byte-identical (+0 guarded read) OK")


def _check_quantum_defense_does_not_help() -> None:
    plain = _run(0.4)
    defended = _run(0.4, defense="qds")
    np_, dp_ = _fs(plain, "freq_nadir_hz"), _fs(defended, "freq_nadir_hz")
    assert abs(np_ - dp_) < 1e-9, (
        f"a quantum COMMS defense should NOT change MadIoT frequency harm ({np_} vs {dp_}) -- "
        f"MadIoT is a physical demand attack, not a forged message"
    )
    print(f"[3] honest breadth: arming QDS leaves MadIoT's frequency harm UNCHANGED "
          f"(nadir {np_:.2f} == {dp_:.2f}) -- quantum comms crypto can't stop a physical demand "
          f"attack; mitigation is physical (UFLS + inertia) OK")


def _check_inert_and_determinism() -> None:
    unarmed = _run(0.0)
    assert unarmed["madiot_stats"] == {}, "MadIoT stats present when unarmed"
    d1, d2 = _run(0.4), _run(0.4)
    assert d1["freq_stats"] == d2["freq_stats"] and d1["madiot_stats"] == d2["madiot_stats"], \
        "MadIoT not deterministic"
    print("[4] inert by default (no madiot_stats unarmed) + deterministic OK")


def _check_no_peek() -> None:
    import ast
    from quam.threats.madiot import MadIoTThreatProvider
    src = inspect.getsource(MadIoTThreatProvider)
    reads = [n.attr for n in ast.walk(ast.parse(src))
             if isinstance(n, ast.Attribute) and n.attr in ("is_attack", "attack_label")
             and isinstance(n.ctx, ast.Load)]
    assert not reads, f"MadIoTThreatProvider READS a ground-truth label {reads}"
    print("[5] no ground-truth peeking: MadIoT authors its own physical surge, never reads a "
          "label (AST) OK")


def _check_oscillate() -> None:
    s = _run(0.4, mode="oscillate")
    ms = s["madiot_stats"]
    on, total = int(ms.get("madiot_on_ticks", 0)), int(ms.get("madiot_ticks", 0))
    assert 0 < on < total, f"oscillate should toggle the botnet on/off (on={on}, total={total})"
    print(f"[6] oscillate mode: botnet toggles on {on}/{total} ticks (repeated demand shock) OK")


def main() -> int:
    _check_bites_and_monotone()
    _check_requires_dynamics()
    _check_quantum_defense_does_not_help()
    _check_inert_and_determinism()
    _check_no_peek()
    _check_oscillate()
    print("MADIOT SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
