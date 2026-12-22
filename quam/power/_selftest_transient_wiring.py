"""Scenario-level wiring + cross-feature integration self-test for transient dynamics.

The companion to ``_selftest_transient`` (which tests the pure ``TransientDynamics``
physics): this exercises the OPT-IN WIRING through the real ``run_scenario`` chain and,
critically, verifies that transient dynamics and PQC + HNDL —
the two independent deeper-simulator seams — COEXIST cleanly when armed together.
Satisfies the design's "+≥2 new regression checks" acceptance target and closes
a gap where transient dynamics shipped with only one check.

Checks:
  1. Wiring / byte-identity across representative scenarios: no ``params["dynamics"]`` →
     ``freq_stats=={}`` and every numeric metric unchanged; arming dynamics WITHOUT a
     disturbance (grid-tied delegation) is byte-identical; arming WITH a disturbance keeps
     the ENERGY metrics identical (report-only) while publishing a populated transient
     snapshot. Verified on two different scenario shapes (3-mg centralized, 4-mg consensus).
  2. Cross-stage coexistence: arming dynamics + PQC + HNDL TOGETHER — each stage's seam
     is independent, so the physical/energy metrics equal the baseline, the transient
     snapshot is populated (frequency differs), AND the PQC/HNDL ledgers populate with
     the correct headline (HNDL retro-breaks PQC post-CRQC, QKD stays 0) — no interference.

Run:  python3 -m quam.power._selftest_transient_wiring
"""
from __future__ import annotations


def _scn(n_microgrids=3, coordination="centralized", horizon_s=60.0, **params):
    base = {"name": "transient_wiring", "horizon_s": horizon_s, "n_microgrids": n_microgrids,
            "coordination": coordination, "params": {"power_backend": "analytic"}}
    base["params"].update(params)
    return base


def _numeric_keys(s):
    return [k for k in s if isinstance(s[k], (int, float))]


def _check_wiring_byte_identity() -> None:
    from quam.scenarios.runner import run_scenario

    for n_mg, coord in ((3, "centralized"), (4, "consensus")):
        base = run_scenario(_scn(n_mg, coord))
        assert base["freq_stats"] == {}, f"legacy path must publish no freq_stats ({n_mg}/{coord})"

        # Armed WITHOUT a disturbance → grid-tied delegation → byte-identical everywhere.
        inert = run_scenario(_scn(n_mg, coord, dynamics=True))
        for k in _numeric_keys(base):
            assert base[k] == inert[k], (
                f"[{n_mg}/{coord}] arming dynamics w/o a disturbance changed {k!r}: "
                f"{base[k]} -> {inert[k]}"
            )
        assert inert["freq_stats"].get("is_transient") is True

        # Armed WITH a disturbance → energy metrics identical (report-only), transient live.
        dist = run_scenario(_scn(n_mg, coord, dynamics={
            "disturbances": [{"t_s": 8.0, "type": "island"},
                             {"t_s": 10.0, "type": "gen_trip", "magnitude_kw": 30.0, "source": "smr"}]}))
        for k in ("eens_kwh", "served_kwh", "eens_critical_kwh"):
            assert abs(base[k] - dist[k]) < 1e-9, (
                f"[{n_mg}/{coord}] a disturbance changed the ENERGY metric {k!r} "
                f"({base[k]} -> {dist[k]}); UFLS is report-only"
            )
        assert dist["freq_stats"].get("is_transient") is True
    print("[1] wiring + byte-identity (3-mg centralized, 4-mg consensus): legacy freq_stats=={}; "
          "armed-no-disturbance byte-identical on all numeric metrics; armed-with-disturbance keeps "
          "eens/served identical (report-only) OK")


def _check_cross_stage_coexistence() -> None:
    """Transient dynamics + PQC + HNDL armed TOGETHER — independent seams."""
    from quam.scenarios.runner import run_scenario

    base = run_scenario(_scn(3, "centralized"))
    both = run_scenario(_scn(
        3, "centralized",
        dynamics={"disturbances": [{"t_s": 8.0, "type": "island"},
                                   {"t_s": 10.0, "type": "gen_trip", "magnitude_kw": 40.0, "source": "smr"}]},
        pqc={"key_exchange": "X25519"},
        hndl={"crqc_epoch_s": 30.0},
    ))

    # Physical/energy metrics unchanged (both new stages are non-physical seams).
    for k in ("eens_kwh", "served_kwh", "eens_critical_kwh"):
        assert abs(base[k] - both[k]) < 1e-9, (
            f"cross-stage: arming dynamics+pqc+hndl changed the ENERGY metric {k!r}: {base[k]} -> {both[k]}"
        )

    # Dynamics live: transient snapshot populated + frequency moved by the disturbance.
    fs = both["freq_stats"]
    # Numeric check uses the crossing on collapse; the reported nadir stays null.
    frequency = fs["collapse_frequency_hz"] if fs.get("collapsed") else fs.get("freq_nadir_hz", 60.0)
    assert fs.get("is_transient") is True and frequency < 60.0, (
        f"cross-stage: transient snapshot not live: {fs}"
    )
    assert both["mean_freq_hz"] != base["mean_freq_hz"], "cross-stage: frequency should reflect the transient"

    # PQC live: the key-establishment ledger grew, HNDL retro-broke the classical
    # X25519 link post-CRQC while QKD stays 0. (Armed with key_exchange="X25519";
    # a CRQC does not break ML-KEM, so the ML-KEM ledger would correctly stay at 0.)
    pqc = both["pqc_stats"]; hndl = both["hndl_stats"]
    assert pqc.get("total_established_secret_bits", 0) > 0, "cross-stage: PQC ledger empty"
    assert hndl.get("crqc_active") is True and hndl.get("recoverable_secret_bits", 0) > 0, (
        f"cross-stage: HNDL did not retro-break the classical link post-CRQC: {hndl}"
    )
    assert hndl.get("qkd_secret_bits_recoverable", 0) == 0, "cross-stage: QKD must stay 0-recoverable"
    print("[2] cross-stage coexistence: dynamics + PQC + HNDL armed together -> energy metrics "
          f"byte-identical to baseline; transient live (nadir {fs['freq_nadir_hz']} Hz); PQC "
          f"ledger grew ({pqc['total_established_secret_bits']} bits) + HNDL retro-broke it post-CRQC "
          f"({hndl['recoverable_secret_bits']} bits) while QKD stayed 0 — independent seams, no interference OK")


def main() -> int:
    _check_wiring_byte_identity()
    _check_cross_stage_coexistence()
    print("TRANSIENT WIRING SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
