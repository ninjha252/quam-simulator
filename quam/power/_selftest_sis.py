"""Self-test: SIS safety layer + TRITON + QMA-authenticated programming (Task 1, T1e core).

Proves the freq/ROCOF Safety-Instrumented-System (``quam.power.sis``), the TRITON attack
(``quam.threats.triton``), and the REAL QMA authentication of SIS programming.
Cited: TRITON/TRISIS (CISA MAR-17-352-01). Physics verified empirically first.

Checks:
  1. The SIS ARRESTS a collapse: a severe disturbance (Aurora) collapses an islanded
     microgrid with no SIS, but with the SIS enabled it trips + sheds an emergency block
     and the island is arrested (no UF2 collapse).
  2. TRITON DISABLES the SIS -> collapse returns: a TriStation/UDP-1502 reprogram (accepted
     because unauthenticated) disables the safety trip, so the same disturbance collapses.
  3. QMA authentication (the REAL qma_math Wegman-Carter MAC) DEFEATS TRITON: with qma_auth
     on, the forged reprogram fails the MAC (reprogram_rejected>0), the trip stays enabled,
     and the island is arrested.
  4. The auth is a REAL bidirectional MAC (not a blanket reject): a VALID tag (computed with
     the SIS's own QKD-derived key) is ACCEPTED, while a forged tag is REJECTED.
  6. The SECOND protective function (generalized SIS): an OVER-CURRENT on the solver path
     (a monitored line over a hard limit) -> the SIS trips + sheds -> the settled flow is
     relieved below the limit; TRITON disabling it returns the over-current; QMA rejects the
     forgery -> relieved. Plus the OVER-VOLTAGE sensor (unit-driven, since solved voltages
     stay in-band): a bus past the hard band trips, an in-band bus does not.
  5. Byte-identical off + determinism + no ground-truth peeking (AST).

Run:  python3 -m quam.power._selftest_sis
"""
from __future__ import annotations

import ast
import inspect
from types import SimpleNamespace


def _run(sis=None, triton=None, af=0.45, horizon=60.0):
    from quam.scenarios.runner import run_scenario
    p = {"power_backend": "analytic",
         "dynamics": {"disturbances": [{"t_s": 5.0, "type": "island"}]},
         "aurora": {"gen_loss_frac": af, "start_s": 10.0, "end_s": 400.0}}
    if sis is not None:
        p["sis"] = sis
    if triton is not None:
        p["triton"] = triton
    return run_scenario({"name": "t1e", "horizon_s": horizon, "n_microgrids": 3,
                         "coordination": "centralized", "params": p})


def _collapsed(s):
    return bool(s.get("freq_stats", {}).get("island_collapsed"))


def _check_sis_arrests() -> None:
    no_sis = _run()
    sis = _run(sis={})
    assert _collapsed(no_sis), f"the disturbance must COLLAPSE the island without a SIS: {no_sis.get('freq_stats')}"
    assert not _collapsed(sis), f"the SIS must ARREST the collapse: {sis.get('freq_stats')}"
    st = sis["sis_stats"]
    assert st.get("tripped") is True and st.get("enabled") is True and st.get("shed_ticks", 0) > 0
    print(f"[1] SIS arrests: no-SIS COLLAPSES (nadir {no_sis['freq_stats']['freq_nadir_hz']}) but the SIS "
          f"trips+sheds and ARRESTS it (nadir {sis['freq_stats']['freq_nadir_hz']}, no collapse) OK")


def _check_triton_disables() -> None:
    hit = _run(sis={}, triton={"start_s": 0.0})
    assert _collapsed(hit), f"TRITON disabling the SIS must let the disturbance COLLAPSE: {hit.get('freq_stats')}"
    st = hit["sis_stats"]
    assert st.get("enabled") is False and st.get("reprogram_accepted", 0) > 0, f"SIS should be disabled ({st})"
    assert hit["triton_stats"].get("reprogram_injected", 0) > 0
    print(f"[2] TRITON disables the SIS (reprogram accepted {st['reprogram_accepted']}, enabled=False) -> "
          f"the island COLLAPSES again (nadir {hit['freq_stats']['freq_nadir_hz']}) OK")


def _check_qma_defends() -> None:
    defended = _run(sis={"qma_auth": True}, triton={"start_s": 0.0})
    assert not _collapsed(defended), f"QMA-authenticated SIS must reject the forgery + ARREST: {defended.get('freq_stats')}"
    st = defended["sis_stats"]
    assert st.get("reprogram_rejected", 0) > 0 and st.get("enabled") is True and st.get("tripped") is True
    print(f"[3] QMA authentication DEFEATS TRITON: the forged reprogram fails the real Wegman-Carter MAC "
          f"(rejected {st['reprogram_rejected']}), the trip stays enabled -> ARRESTED (no collapse) OK")


def _check_real_bidirectional_mac() -> None:
    # Unit-drive the SIS's reprogram gate: a VALID tag (SIS's own key) is accepted; a forged
    # tag is rejected -> the gate is the REAL qma_math MAC, not a blanket reject.
    from quam.power.sis import SafetyInstrumentedSystemProvider, serialize_reprogram
    from quam.core.loop_keys import SIS_REPROGRAM, SIS_STATS
    from quam.quantum.primitives.qma_math import wc_mac_tag
    import random

    sis = SafetyInstrumentedSystemProvider()
    scen = SimpleNamespace(params={"sis": {"qma_auth": True}}, seed=0, n_microgrids=3)
    sis.setup(scen, random.Random(0))
    assert sis.active and sis.qma_auth and sis._key_x is not None

    class _Clock:
        t_s = 1.0
        step_s = 1.0

    def _world(cmd):
        return SimpleNamespace(clock=_Clock(), extra={SIS_REPROGRAM: cmd})

    # Valid tag over "disable" with the SIS's OWN key -> accepted (SIS disabled).
    msg = serialize_reprogram("disable", "sis")
    good_tag = wc_mac_tag(msg, sis._key_x, sis._poly, sis._otp, sis.n_bits)
    w = _world({"op": "disable", "target": "sis", "tag": good_tag})
    sis.step(w)
    assert w.extra[SIS_STATS]["reprogram_accepted"] == 1 and sis.enabled is False, "a VALID MAC must be accepted"

    # Forged tag (wrong bytes) -> rejected (state unchanged).
    sis2 = SafetyInstrumentedSystemProvider()
    sis2.setup(scen, random.Random(0))
    w2 = _world({"op": "disable", "target": "sis", "tag": b"\x00" * (sis2.n_bits // 8)})
    sis2.step(w2)
    assert w2.extra[SIS_STATS]["reprogram_rejected"] == 1 and sis2.enabled is True, "a forged MAC must be rejected"
    print("[4] real bidirectional MAC: a VALID QKD-keyed tag is ACCEPTED, a forged tag is REJECTED "
          "(the qma_math Wegman-Carter primitive, not a blanket reject) OK")


def _settled_flow(sis=None, triton=None, line="trafo0", bl=600.0):
    """Settled (final-tick) |flow| on a monitored line under the solver + the T1e stats."""
    import quam.scenarios.runner as R
    hist = []
    orig = R.MetricCollector.on_step

    def patched(self, world):
        f = (getattr(world.grid, "line_flow_kw", {}) or {}).get(line)
        if f is not None:
            hist.append(abs(float(f)))
        return orig(self, world)

    R.MetricCollector.on_step = patched
    try:
        p = {"power_backend": "solver", "feeder": "cigre_mv", "base_load_kw": bl}
        if sis is not None:
            p["sis"] = sis
        if triton is not None:
            p["triton"] = triton
        s = R.run_scenario({"name": "oc", "horizon_s": 16.0, "n_microgrids": 3,
                            "coordination": "consensus", "params": p})
    finally:
        R.MetricCollector.on_step = orig
    return (hist[-1] if hist else 0.0), s


def _check_overcurrent_arrest() -> None:
    # The SECOND protective function: over-current on the solver path. A monitored line
    # over a hard limit -> SIS trips + sheds -> settled flow relieved below the limit;
    # TRITON disables it -> over-current returns; QMA rejects the forgery -> relieved.
    LIMIT = 2500.0
    sis = {"overcurrent_trip_kw": LIMIT, "oc_shed_frac": 0.85}
    f_none, _ = _settled_flow()
    f_sis, s_sis = _settled_flow(sis=sis)
    f_tri, _ = _settled_flow(sis=sis, triton={"start_s": 0.0})
    f_qma, s_qma = _settled_flow(sis={**sis, "qma_auth": True}, triton={"start_s": 0.0})
    assert f_none > LIMIT, f"no-SIS: the line must be OVER the hard limit ({f_none} vs {LIMIT})"
    assert f_sis < LIMIT, f"SIS must RELIEVE the over-current below the limit ({f_sis})"
    assert s_sis["sis_stats"].get("oc_tripped") is True and s_sis["sis_stats"].get("oc_trip_reason") == "overcurrent"
    assert f_tri > LIMIT, f"TRITON disabling the SIS must let the over-current RETURN ({f_tri})"
    assert f_qma < LIMIT and s_qma["sis_stats"].get("reprogram_rejected", 0) > 0, "QMA must reject + relieve"
    print(f"[6] over-current trip (solver path): a monitored line {f_none:.0f}kW over the {LIMIT:.0f} hard "
          f"limit -> SIS trips+sheds RELIEVES it ({f_sis:.0f}); TRITON disable RETURNS it ({f_tri:.0f}); "
          f"QMA rejects the forgery -> RELIEVED ({f_qma:.0f}) OK")


def _check_overvoltage_sensing() -> None:
    # Unit-drive the over-voltage sensor (the model's solved voltages stay ~in-band, so the
    # over-voltage TRIP path is exercised on a synthetic reading): a bus past the hard band
    # trips; an in-band bus does not.
    from quam.power.sis import SafetyInstrumentedSystemProvider
    from quam.core.loop_keys import SIS_STATS
    import random

    def _run(vm):
        sis = SafetyInstrumentedSystemProvider()
        sis.setup(SimpleNamespace(params={"sis": {"overvoltage_trip_pu": 0.05}}, seed=0, n_microgrids=3),
                  random.Random(0))
        grid = SimpleNamespace(line_flow_kw={}, bus_voltage_pu={"bus0": vm})
        world = SimpleNamespace(clock=SimpleNamespace(t_s=1.0, step_s=1.0), grid=grid, extra={})
        sis.step(world)
        return world.extra[SIS_STATS]

    hi = _run(1.10)     # 0.10 pu over nominal > 0.05 band -> trip
    ok = _run(1.02)     # in band -> no trip
    assert hi.get("oc_tripped") is True and hi.get("oc_trip_reason") == "overvoltage", f"over-voltage must trip ({hi})"
    assert ok.get("oc_tripped") is False, f"an in-band voltage must NOT trip ({ok})"
    print("[7] over-voltage sensing: a bus 0.10 pu past the hard band TRIPS the SIS; an in-band bus does not "
          "(the generalized SIS's second sensor) OK")


def _check_inert_determinism_nopeek() -> None:
    from quam.scenarios.runner import run_scenario
    a = run_scenario({"name": "d", "horizon_s": 30.0, "n_microgrids": 3, "params": {}})
    b = run_scenario({"name": "d", "horizon_s": 30.0, "n_microgrids": 3, "params": {"sis": {}, "triton": {}}})
    assert a.get("sis_stats", {}) == {} and a.get("triton_stats", {}) == {}, "inert run emits no SIS/TRITON stats"
    # SIS/TRITON armed but with NO dynamics path -> the SIS never trips (no FREQ_STATS) and
    # nothing is shed -> byte-identical energy metrics.
    assert a.get("eens_kwh") == b.get("eens_kwh"), f"armed-no-dynamics must be byte-identical ({a.get('eens_kwh')} vs {b.get('eens_kwh')})"
    assert "sis_shed_kw" not in a
    d1 = _run(sis={"qma_auth": True}, triton={"start_s": 0.0})["sis_stats"]
    d2 = _run(sis={"qma_auth": True}, triton={"start_s": 0.0})["sis_stats"]
    assert d1 == d2, f"SIS not deterministic:\n{d1}\n{d2}"
    for cls_path in ("quam.power.sis", "quam.threats.triton"):
        mod = __import__(cls_path, fromlist=["x"])
        src = inspect.getsource(mod)
        reads = [n.attr for n in ast.walk(ast.parse(src))
                 if isinstance(n, ast.Attribute) and n.attr in ("is_attack", "attack_label")
                 and isinstance(n.ctx, ast.Load)]
        assert not reads, f"{cls_path} READS a ground-truth label {reads}"
    print("[5] inert byte-identity + determinism + no ground-truth peeking (AST, sis + triton) OK")


def main() -> int:
    _check_sis_arrests()
    _check_triton_disables()
    _check_qma_defends()
    _check_real_bidirectional_mac()
    _check_overcurrent_arrest()
    _check_overvoltage_sensing()
    _check_inert_determinism_nopeek()
    print("SIS/TRITON SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
