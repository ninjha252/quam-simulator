"""Standalone self-test for the SeQUeNCe live co-simulation quantum backend.

Two outcomes, both exit 0 (skip-green when the dedicated venv is absent):

  * **venv present** -> spawn the real worker and exercise the acceptance
    tests:
      - AT-2/AT-3/AT-4: graceful fallback (missing venv / missing worker
        script / a handshake that never responds) degrades cleanly to the
        analytic backend within a bounded wait, never hangs the scenario.
      - AT-5: determinism -- the FULL published trace (not just key/event
        counts) is bit-identical across two independent same-seed runs.
      - AT-6: every published qber/rate/fidelity value stays in its valid
        range across the whole run.
      - AT-7: cold-start default (no key completed yet) is the documented
        healthy default, not NaN/an exception/a stale cross-link value.
      - AT-8: zero-order hold -- a tick with no new key completion republishes
        the exact previous value (not re-derived, not reset to zero).
      - AT-9: the REAL ``KeyExhaustionAttack`` (unmodified, driving the
        provider through the same generic ``world.quantum.link_qber``
        mutation it always uses) visibly raises the SeQUeNCe-backed QBER
        during its attack window and recovers after, on BOTH chain links.
      - AT-10: the mandatory RNG-ownership patch guard actually fires when
        skipped (proving it is a real guard, not a no-op), and passes clean
        when applied.
  * **venv absent** -> print a clear "fallback active" message and exit 0;
    verify the provider still runs a step (delegating to the analytic
    backend) so the seam is proven even without the dependency.

Run:  python3 -m quam.quantum._selftest_sequence
"""

from __future__ import annotations

import json
import os

from quam.core import ScenarioConfig, SimClock, WorldState
from quam.core.rng import derive_rng
from quam.quantum.analytic import fidelity_from_qber

from . import sequence_provider as sp
from .sequence_provider import SequenceQuantumLinkProvider


def _venv_available() -> bool:
    return os.path.exists(sp._venv_python_path())


def _make_scenario(**overrides) -> ScenarioConfig:
    base = dict(name="sequence_selftest", seed=11, horizon_s=10.0, step_s=1.0, n_microgrids=3)
    base.update(overrides)
    return ScenarioConfig(**base)


def _run_trace(seed: int, n_ticks: int = 10, n_microgrids: int = 3):
    scenario = _make_scenario(seed=seed, horizon_s=float(n_ticks), n_microgrids=n_microgrids)
    prov = SequenceQuantumLinkProvider()
    prov.setup(scenario, derive_rng(scenario.seed, prov.name))
    assert prov.backend == "sequence", prov.describe()
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))
    trace = []
    for i in range(n_ticks):
        world.clock.t_s = float(i) * scenario.step_s
        prov.step(world)
        trace.append({
            "qber": dict(world.quantum.link_qber),
            "rate": dict(world.quantum.link_key_rate_bps),
            "fid": dict(world.quantum.link_fidelity),
        })
    prov.teardown()
    return trace, prov


def _check_at2_venv_missing() -> None:
    orig = sp._venv_python_path
    sp._venv_python_path = lambda: "/nonexistent/path/to/python"
    scenario = _make_scenario()
    prov = SequenceQuantumLinkProvider()
    prov.setup(scenario, derive_rng(scenario.seed, prov.name))
    assert prov.backend == "analytic", prov.describe()
    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    prov.step(world)
    assert set(world.quantum.link_qber) == set(prov._fallback.links)
    sp._venv_python_path = orig
    print("AT-2 PASS: missing venv -> clean analytic fallback, scenario still runs")


def _check_at3_worker_missing() -> None:
    orig = sp._worker_script_path
    sp._worker_script_path = lambda: "/nonexistent/worker_broken.py"
    scenario = _make_scenario()
    prov = SequenceQuantumLinkProvider()
    prov.setup(scenario, derive_rng(scenario.seed, prov.name))
    assert prov.backend == "analytic", prov.describe()
    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    prov.step(world)
    assert set(world.quantum.link_qber) == set(prov._fallback.links)
    sp._worker_script_path = orig
    print("AT-3 PASS: worker spawn/import failure -> clean analytic fallback")


def _check_at4_handshake_timeout(tmp_dir: str) -> None:
    import time

    stub_path = os.path.join(tmp_dir, "_hang_worker_stub.py")
    with open(stub_path, "w") as f:
        f.write("import sys, time\nsys.stdin.readline()\ntime.sleep(9999)\n")
    orig_worker = sp._worker_script_path
    orig_timeout = sp._HANDSHAKE_TIMEOUT_S
    sp._worker_script_path = lambda: stub_path
    sp._HANDSHAKE_TIMEOUT_S = 3.0
    try:
        scenario = _make_scenario()
        prov = SequenceQuantumLinkProvider()
        t0 = time.time()
        prov.setup(scenario, derive_rng(scenario.seed, prov.name))
        elapsed = time.time() - t0
        assert prov.backend == "analytic", prov.describe()
        assert elapsed < 8.0, f"handshake wait was not bounded: {elapsed}s"
        print(f"AT-4 PASS: hung worker caught by bounded handshake wait "
              f"({elapsed:.2f}s), did not hang the scenario")
    finally:
        sp._worker_script_path = orig_worker
        sp._HANDSHAKE_TIMEOUT_S = orig_timeout
        os.remove(stub_path)


def _check_at5_determinism() -> None:
    tr1, _ = _run_trace(seed=999)
    tr2, _ = _run_trace(seed=999)
    assert tr1 == tr2, "full published trace differs across same-seed runs"
    print("AT-5 PASS: full trace (qber/rate/fidelity, every tick/link) bit-identical "
          "across independent same-seed subprocess runs")


def _check_at6_at7_ranges_and_coldstart() -> None:
    trace, prov = _run_trace(seed=42)
    for tick in trace:
        for link, q in tick["qber"].items():
            assert 0.0 <= q <= 0.5, f"AT-6 FAILED: qber {q} out of [0,0.5] for {link}"
        for link, r in tick["rate"].items():
            assert r >= 0.0, f"AT-6 FAILED: negative rate {r} for {link}"
        for link, f in tick["fid"].items():
            assert 0.0 <= f <= 1.0, f"AT-6 FAILED: fidelity {f} out of [0,1] for {link}"
    print("AT-6 PASS: all qber/rate/fidelity values stayed in valid ranges")

    # AT-7: force a cold-start response (canned) and check the exact healthy default.
    scenario = _make_scenario()
    prov2 = SequenceQuantumLinkProvider()
    prov2.setup(scenario, derive_rng(scenario.seed, prov2.name))
    canned = {
        "ok": True, "cmd": "step", "t_s": 1.0,
        "link_qber": {l: None for l in prov2.links},
        "link_key_rate_bps": {l: 0.0 for l in prov2.links},
        "n_keys_total": {l: 0 for l in prov2.links},
    }
    prov2._read_line = lambda timeout: json.dumps(canned)
    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    prov2.step(world)
    expected_qber = prov2._cold_start_qber
    expected_fid = fidelity_from_qber(expected_qber, prov2.noise_model)
    for link in prov2.links:
        assert world.quantum.link_qber[link] == expected_qber
        assert world.quantum.link_key_rate_bps[link] == 0.0
        assert abs(world.quantum.link_fidelity[link] - expected_fid) < 1e-12
    # BUG FOUND 2026-07-08 (real regression-suite hang, reproduced 3x, root-
    # caused via faulthandler stack dump): this real worker subprocess was
    # spawned by `prov2.setup()` above and then abandoned once `_read_line`
    # was monkeypatched -- teardown() was never called, leaking a live
    # worker.py process every single run. Two such leaks per
    # `_selftest_sequence.py` invocation (this one + AT-8's below) accumulate
    # across a long regression run until enough concurrent SeQUeNCe worker
    # processes are alive that a LATER, unrelated setup() handshake starves
    # past its own 10s timeout -- not a bug in sequence_provider.py's
    # timeout/queue mechanics themselves, confirmed by direct stack-trace
    # diagnosis (queue.get() was genuinely still waiting, correctly, on a
    # handshake response a resource-starved system was too loaded to deliver).
    prov2.teardown()
    print(f"AT-7 PASS: cold-start default applied exactly "
          f"(qber={expected_qber}, rate=0.0, fidelity={expected_fid:.4f})")


def _check_at8_zoh() -> None:
    scenario = _make_scenario()
    prov = SequenceQuantumLinkProvider()
    prov.setup(scenario, derive_rng(scenario.seed, prov.name))
    canned = {
        "ok": True, "cmd": "step", "t_s": 2.0,
        "link_qber": {l: 0.0234375 for l in prov.links},
        "link_key_rate_bps": {l: 2500.0 for l in prov.links},
        "n_keys_total": {l: 21 for l in prov.links},  # same count both ticks -> no new completion
    }
    prov._read_line = lambda timeout: json.dumps(canned)
    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    world.clock.t_s = 1.0
    prov.step(world)
    snap1 = dict(world.quantum.link_qber)
    world.clock.t_s = 2.0
    prov.step(world)
    snap2 = dict(world.quantum.link_qber)
    assert snap1 == snap2 == {l: 0.0234375 for l in prov.links}
    assert all(world.quantum.link_key_rate_bps[l] == 2500.0 for l in prov.links)
    prov.teardown()  # see the matching note in _check_at6_at7_ranges_and_coldstart above
    print("AT-8 PASS: ZOH republishes the exact held value on a no-new-completion tick")


def _check_at9_key_exhaustion() -> None:
    from quam.threats.provider import AnalyticThreatProvider

    scenario = _make_scenario(
        horizon_s=45.0,
        params={
            "attacks": ["key_exhaust"],
            "attack_start_s": 20.0, "attack_end_s": 40.0,
            "key_exhaust": {"rate_per_s": 5.0},
        },
    )
    quantum = SequenceQuantumLinkProvider()
    quantum.setup(scenario, derive_rng(scenario.seed, quantum.name))
    assert quantum.backend == "sequence", quantum.describe()
    threat = AnalyticThreatProvider()
    threat.setup(scenario, derive_rng(scenario.seed, threat.name))

    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    per_tick = []
    for i in range(45):
        world.clock.t_s = float(i) * 1.0
        world.extra["messages"] = []
        quantum.step(world)
        threat.step(world)
        per_tick.append({l: world.quantum.link_qber[l] for l in quantum.links})
    quantum.teardown()

    pre = per_tick[10:20]
    during = per_tick[25:40]

    def mean_over(window, link):
        return sum(t[link] for t in window) / len(window)

    detail = []
    for link in quantum.links:
        m_pre = mean_over(pre, link)
        m_during = mean_over(during, link)
        assert m_during > m_pre * 1.3, (
            f"AT-9 FAILED: {link} did not rise measurably ({m_pre:.4f} -> {m_during:.4f})"
        )
        detail.append(f"{link}: {m_pre:.4f}->{m_during:.4f}")
    print("AT-9 PASS: real KeyExhaustionAttack visibly raises SeQUeNCe-backed QBER "
          "(windowed mean, attack > 1.3x pre-attack baseline): " + ", ".join(detail))


def _check_at10_rng_ownership_guard() -> None:
    """AT-10: the RNG-ownership guard must actually fire when
    skipped -- proving it is a real guard, not a no-op, and pass clean when
    the patch is applied. Runs directly in the worker's own venv interpreter.
    """
    import subprocess

    script = f"""
import sys
sys.path.insert(0, {os.path.dirname(sp._worker_script_path())!r})
import worker as w
from sequence.kernel.timeline import Timeline
from sequence.topology.node import QKDNode
from sequence.components.optical_channel import QuantumChannel, ClassicalChannel
from sequence.qkd.BB84 import pair_bb84_protocols

Timeline.seed(1)
tl = Timeline(0); tl.show_progress = False
qc_fwd = QuantumChannel("qc_fwd", tl, distance=10000.0, polarization_fidelity=0.97, attenuation=0.0002)
qc_bwd = QuantumChannel("qc_bwd", tl, distance=10000.0, polarization_fidelity=0.97, attenuation=0.0002)
cc_fwd = ClassicalChannel("cc_fwd", tl, distance=10000.0)
cc_bwd = ClassicalChannel("cc_bwd", tl, distance=10000.0)
alice = QKDNode("alice", tl, stack_size=1); alice.set_seed(1)
bob = QKDNode("bob", tl, stack_size=1); bob.set_seed(2)
qc_fwd.set_ends(alice, bob.name); qc_bwd.set_ends(bob, alice.name)
cc_fwd.set_ends(alice, bob.name); cc_bwd.set_ends(bob, alice.name)
pair_bb84_protocols(alice.protocol_stack[0], bob.protocol_stack[0])

try:
    w._assert_rng_ownership_patched(alice, bob, qc_fwd, qc_bwd)
    print("GUARD_DID_NOT_FIRE")
    sys.exit(1)
except AssertionError:
    pass

w._patch_rng_ownership(alice, bob, qc_fwd, qc_bwd)
w._assert_rng_ownership_patched(alice, bob, qc_fwd, qc_bwd)
print("GUARD_OK")
"""
    result = subprocess.run(
        [sp._venv_python_path(), "-c", script], capture_output=True, text=True, timeout=30,
    )
    assert "GUARD_OK" in result.stdout and result.returncode == 0, (
        f"AT-10 FAILED: rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr[-500:]!r}"
    )
    print("AT-10 PASS: RNG-ownership guard fires when patch is skipped, passes clean when applied")


def main() -> int:
    have_venv = _venv_available()

    if not have_venv:
        scenario = _make_scenario()
        prov = SequenceQuantumLinkProvider()
        prov.setup(scenario, derive_rng(scenario.seed, prov.name))
        assert prov.backend == "analytic"
        world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
        prov.step(world)
        assert set(world.quantum.link_qber) == set(prov._fallback.links)
        print("sequence_worker venv absent -> analytic fallback active")
        print(f"  backend = {prov.backend!r}; fallback reason = {prov._fallback_reason}")
        print("SEQUENCE SELFTEST SKIP-GREEN (fallback)")
        return 0

    import tempfile
    with tempfile.TemporaryDirectory() as tmp_dir:
        _check_at2_venv_missing()
        _check_at3_worker_missing()
        _check_at4_handshake_timeout(tmp_dir)
    _check_at5_determinism()
    _check_at6_at7_ranges_and_coldstart()
    _check_at8_zoh()
    _check_at9_key_exhaustion()
    _check_at10_rng_ownership_guard()

    print("SEQUENCE SELFTEST OK (real SeQUeNCe BB84 co-simulation)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
