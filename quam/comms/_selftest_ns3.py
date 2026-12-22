"""Self-test: interim ns-3-informed comms backend (Task 1, T1a).

Proves the ``Ns3CommsProvider`` (``quam.comms.ns3_provider``) opt-in backend and its
one load-bearing property — a **persistent, cross-tick drop-tail packet queue** — vs
the base ``LayeredCommsProvider``'s stateless per-tick closed-form ``rho``. This is
the packet-level fidelity the four ns-3-enabled attacks (Industroyer relay-flood DoS,
protocol-flood DoS, Maroochy jamming) layer on. Physics verified empirically before
these assertions.

Checks:
  1. Byte-identity: the DEFAULT (no ``comms_backend``) and an explicit
     ``comms_backend="layered"`` produce identical ``comms_stats`` + power/quantum
     metrics, and NS3_STATS is empty for both (the ns-3 backend is fully opt-in).
  2. Persistent-queue MEMORY (the ns-3 delta): under the ns-3 backend a sustained
     link flood's cumulative buffer-overflow drops GROW with flood duration, and the
     single-link backlog SATURATES at the drop-tail buffer — whereas the analytic
     backend's ``max_link_rho`` is duration-INVARIANT (memoryless) and it emits no
     queue-backlog accounting at all.
  3. Delivery impact: a flood on a link carrying real control traffic degrades
     delivery under the ns-3 backend (``dropped_congestion`` rises from 0), proving
     the queue actually gates delivered traffic (the seam the attacks exploit).
  4. Determinism + no-overflow-without-a-flood (same seed -> identical NS3_STATS; an
     unflooded ns-3 run still queues baseline telemetry -- so it is NOT byte-identical
     to the layered backend, only the OFF path is -- but it never OVERFLOW-drops).
  5. Drain-after-stop (the memory works in BOTH directions): a link saturated by a
     flood that then goes IDLE drains its backlog to zero over ticks (not frozen),
     via a direct unit drive of the queue -- the congestion-collapse-then-recovery
     the message-windowed ns-3 attacks (T1b-T1e) rely on.

Run:  python3 -m quam.comms._selftest_ns3
"""
from __future__ import annotations

FLOOD_LINK = "derms|mgcc.mg0"     # cap/tick = 125_000 B; buffer default = 150_000 B
FLOOD_BYTES = 200_000.0           # > service -> backlog accumulates toward saturation


def _run(backend, horizon, flood_link=None, flood_bytes=0.0, seed=None):
    from quam.scenarios.runner import run_scenario
    params = {"comms_backend": backend}
    if flood_link is not None:
        params["congestion"] = {"injected_offered_bytes": {flood_link: float(flood_bytes)}}
    overrides = {"name": f"{backend}", "horizon_s": horizon, "n_microgrids": 3, "params": params}
    if seed is not None:
        overrides["seed"] = int(seed)
    return run_scenario(overrides)


def _check_byte_identity() -> None:
    a = _run("layered", 20.0)                    # explicit layered
    from quam.scenarios.runner import run_scenario
    d = run_scenario({"name": "default", "horizon_s": 20.0, "n_microgrids": 3, "params": {}})
    assert a["comms_stats"] == d["comms_stats"], "explicit 'layered' != default comms_stats"
    assert a.get("ns3_stats", {}) == {} == d.get("ns3_stats", {}), "layered/default must emit NO ns3_stats"
    for k in ("mean_qber", "mean_key_rate_bps"):
        assert a.get(k) == d.get(k), f"metric {k} drifted between default and explicit layered"
    print(f"[1] byte-identity: default == comms_backend='layered' (comms_stats + metrics), "
          f"NS3_STATS empty for both OK")


def _check_persistent_queue_memory() -> None:
    # ns-3: cumulative overflow GROWS with flood duration; backlog saturates at buffer.
    ov = {}
    peak_backlog = None
    buffer_bytes = None
    for h in (3.0, 8.0, 20.0):
        n = _run("ns3", h, FLOOD_LINK, FLOOD_BYTES)["ns3_stats"]
        ov[h] = float(n["bytes_dropped_overflow"])
        peak_backlog = float(n["peak_backlog_bytes"])
        buffer_bytes = float(n["buffer_bytes"])
    assert ov[3.0] < ov[8.0] < ov[20.0], f"ns-3 overflow must ACCUMULATE with duration: {ov}"
    assert abs(peak_backlog - buffer_bytes) < 1.0, (
        f"a sustained flood must saturate the drop-tail buffer "
        f"(peak_backlog {peak_backlog} vs buffer {buffer_bytes})")
    # layered: memoryless — max_link_rho is duration-invariant, no queue accounting.
    rho = {}
    for h in (3.0, 20.0):
        s = _run("layered", h, FLOOD_LINK, FLOOD_BYTES)
        rho[h] = float(s["comms_stats"]["max_link_rho"])
        assert s.get("ns3_stats", {}) == {}, "layered backend must emit no NS3_STATS under flood"
    assert abs(rho[3.0] - rho[20.0]) < 1e-9, f"layered max_link_rho must be duration-INVARIANT: {rho}"
    print(f"[2] persistent-queue MEMORY: ns-3 overflow accumulates {ov[3.0]:.0f}->{ov[8.0]:.0f}->"
          f"{ov[20.0]:.0f}B, backlog saturates at buffer {buffer_bytes:.0f}B; layered is memoryless "
          f"(max_link_rho {rho[3.0]:.3f}=={rho[20.0]:.3f}, no queue accounting) OK")


def _check_delivery_impact() -> None:
    # A flood on a CONTROL-carrying link degrades delivery under ns-3 (drops rise from 0).
    ctrl_link = "mgcc.mg0|mgcc.mg2"   # busiest delivered inter-MGCC link (empirically)
    base = _run("ns3", 15.0)["comms_stats"]
    flooded = _run("ns3", 15.0, ctrl_link, 5.0e8)["comms_stats"]
    assert base["dropped_congestion"] == 0, f"no-flood ns-3 should not drop for congestion ({base})"
    assert flooded["dropped_congestion"] > 0, (
        f"flooding a control link must drop real traffic under ns-3 "
        f"({flooded['dropped_congestion']} congestion drops)")
    print(f"[3] delivery impact: flooding a control link drops real traffic under ns-3 "
          f"(dropped_congestion 0->{flooded['dropped_congestion']}) OK")


def _check_determinism_and_inert() -> None:
    a = _run("ns3", 15.0, FLOOD_LINK, FLOOD_BYTES, seed=7)["ns3_stats"]
    b = _run("ns3", 15.0, FLOOD_LINK, FLOOD_BYTES, seed=7)["ns3_stats"]
    assert a == b, f"ns-3 backend not deterministic for a fixed seed:\n{a}\n{b}"
    # Inert beyond baseline telemetry: no configured flood -> no overflow drops.
    clean = _run("ns3", 15.0)["ns3_stats"]
    assert clean["bytes_dropped_overflow"] == 0.0, (
        f"unflooded ns-3 must not overflow-drop ({clean['bytes_dropped_overflow']})")
    assert clean["backend"] == "ns3"
    print(f"[4] determinism (same seed -> identical NS3_STATS) + no overflow without a flood OK")


def _check_drain_after_stop() -> None:
    # Direct unit drive of the queue: saturate a link, then feed IDLE (empty) ticks
    # and assert the backlog DRAINS to zero (the bug: idle links froze their backlog).
    from quam.comms.ns3_provider import Ns3CommsProvider
    from quam.comms.qos import LinkLoadAccount
    p = Ns3CommsProvider()
    p._q_buffer_bytes = 150_000.0
    p._q_step_ms = 1000.0
    LK = "n1|n2"
    BW = 1_000_000.0                 # cap/tick at step 1 s = 125_000 B (< the 200 kB flood)
    for _ in range(3):               # 3 ticks of above-service flood -> saturate
        acc = LinkLoadAccount(step_s=1.0)
        acc.add(LK, 200_000.0, 100, BW)
        p._advance_queue(acc, 1.0)
    saturated = sum(p._q_backlog.get(LK, {}).values())
    assert abs(saturated - 150_000.0) < 1.0, f"flood must saturate the buffer ({saturated})"
    traj = []
    for _ in range(4):               # flood STOPS: idle (empty) accounts
        p._advance_queue(LinkLoadAccount(step_s=1.0), 1.0)
        traj.append(sum(p._q_backlog.get(LK, {}).values()))
    assert traj[0] < saturated, f"an idle link must DRAIN, not freeze ({saturated}->{traj})"
    assert traj == sorted(traj, reverse=True), f"backlog must be monotone non-increasing ({traj})"
    assert traj[-1] == 0.0, f"backlog must FULLY drain when idle ({traj})"
    print(f"[5] drain-after-stop: saturated {saturated:.0f}B then idle -> backlog decays "
          f"{'->'.join(f'{t:.0f}' for t in traj)}=0 (memory BOTH directions) OK")


def main() -> int:
    _check_byte_identity()
    _check_persistent_queue_memory()
    _check_delivery_impact()
    _check_determinism_and_inert()
    _check_drain_after_stop()
    print("NS3 BACKEND SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
