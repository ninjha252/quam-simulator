"""Self-test: Maroochy-class shared-medium wireless attack (Task 1, T1d).

Proves ``quam.threats.maroochy`` — RF jamming + broadcast injection over a shared field-
radio segment. Cited: the Maroochy Shire 2000 insider-over-radio incident (MIT/Madnick).
Physics verified empirically first.

Checks:
  1. RF JAMMING denies the field-radio segment on the ns-3 backend (the microgrid's PMU/PDC
     telemetry is dropped -- ~97% denied), while it is a complete NO-OP on the analytic
     ``layered`` backend (which has no RF medium) -- a PHY-layer denial only the packet-
     fidelity ns-3 path represents.
  2. Priority INDEPENDENCE (physical != congestion): jamming denies the segment far more
     completely than a same-link QUEUE FLOOD of comparable volume -- the flood is strict-
     priority-queued so higher-priority telemetry partly survives, but a jammed MEDIUM
     denies every frame regardless of L2 priority.
  3. BROADCAST injection: a single rogue transmission is received by EVERY node on the
     shared segment (N distinct recipients), unlike a point-to-point injection.
  4. Byte-identical off + determinism + no ground-truth peeking (AST).

Run:  python3 -m quam.threats._selftest_maroochy
"""
from __future__ import annotations

import ast
import inspect

_UPLINK = "|".join(sorted(("pdc.mg0", "mgcc.mg0")))


def _segment(t=0, npmu=2):
    seg = {"|".join(sorted((f"pdc.mg{t}", f"mgcc.mg{t}")))}
    for k in range(npmu):
        seg.add("|".join(sorted((f"pmu.mg{t}.{k}", f"pdc.mg{t}"))))
    return seg


def _run(params, count_segment=True, count_inject=False):
    """Run a scenario; count legit delivered frames crossing the segment + inject reach."""
    import quam.scenarios.runner as R
    from quam.core.loop_keys import DELIVERED_MESSAGES
    seg = _segment()
    n = {"seg_legit": 0, "inject_dsts": set()}
    orig = R.MetricCollector.on_step

    def patched(self, world):
        for m in world.extra.get(DELIVERED_MESSAGES, []) or []:
            path = (m.payload or {}).get("net_path", [])
            crosses = any("|".join(sorted((u, v))) in seg for u, v in zip(path, path[1:]))
            if count_segment and crosses and not m.is_attack:
                n["seg_legit"] += 1
            if count_inject and m.is_attack and m.attack_label == "maroochy_broadcast_inject":
                n["inject_dsts"].add(m.dst)
        return orig(self, world)

    R.MetricCollector.on_step = patched
    try:
        s = R.run_scenario({"name": "mrq", "n_microgrids": 3, "coordination": "consensus",
                            "horizon_s": 40.0, "params": params})
    finally:
        R.MetricCollector.on_step = orig
    return n, s


def _check_jamming_denies_segment() -> None:
    # ns-3: jamming denies the field telemetry; layered: jamming is a no-op.
    ns_base, _ = _run({"comms_backend": "ns3"})
    ns_jam, s_jam = _run({"comms_backend": "ns3", "maroochy": {"mode": "jam", "start_s": 0.0}})
    lay_base, _ = _run({"comms_backend": "layered"})
    lay_jam, s_lay = _run({"comms_backend": "layered", "maroochy": {"mode": "jam", "start_s": 0.0}})
    assert ns_base["seg_legit"] > 20, f"expected real field telemetry on the segment ({ns_base['seg_legit']})"
    assert ns_jam["seg_legit"] < 0.2 * ns_base["seg_legit"], (
        f"ns-3 jamming must DENY the field segment ({ns_base['seg_legit']}->{ns_jam['seg_legit']})")
    assert s_jam["ns3_stats"].get("jam_dropped", 0) > 0, "ns-3 must record jam drops"
    assert lay_jam["seg_legit"] == lay_base["seg_legit"], (
        f"jamming must be a NO-OP on the layered backend ({lay_base['seg_legit']}->{lay_jam['seg_legit']})")
    assert s_lay.get("ns3_stats", {}) == {}, "layered backend emits no ns3_stats"
    print(f"[1] RF jamming: ns-3 DENIES the field segment ({ns_base['seg_legit']}->{ns_jam['seg_legit']}, "
          f"jam_dropped {s_jam['ns3_stats']['jam_dropped']}) but is a NO-OP on layered "
          f"({lay_base['seg_legit']}=={lay_jam['seg_legit']}) -- a PHY denial only ns-3 represents OK")


def _check_priority_independence() -> None:
    # Jam vs a same-link QUEUE FLOOD (priority 100): jam is far more complete because it
    # ignores L2 priority, where the flood is strict-priority-queued.
    base, _ = _run({"comms_backend": "ns3"})
    jam, _ = _run({"comms_backend": "ns3", "maroochy": {"mode": "jam", "start_s": 0.0}})
    flood, _ = _run({"comms_backend": "ns3",
                     "protocol_flood": {"start_s": 0.0, "targets": [_UPLINK], "msgs_per_pair": 4}})
    b, j, f = base["seg_legit"], jam["seg_legit"], flood["seg_legit"]
    assert j < f, f"jam must deny MORE completely than a same-link queue flood (jam left {j}, flood left {f})"
    assert f > j + 0.2 * b, (
        f"a strict-priority queue flood must leave materially more telemetry than a jam "
        f"(flood {f} vs jam {j}, base {b})")
    print(f"[2] priority-independence: jam denies {100*(b-j)/b:.0f}% of the segment (physical, "
          f"priority-blind) but a same-link QUEUE FLOOD denies only {100*(b-f)/b:.0f}% (strict priority "
          f"protects higher-priority telemetry) -- jamming != congestion OK")


def _check_broadcast_injection() -> None:
    n, s = _run({"comms_backend": "ns3", "maroochy": {"mode": "inject", "start_s": 0.0}},
                count_segment=False, count_inject=True)
    assert len(n["inject_dsts"]) >= 3, (
        f"a broadcast injection must reach MULTIPLE segment nodes ({sorted(n['inject_dsts'])})")
    assert s["maroochy_stats"].get("inject_msgs", 0) > 0
    print(f"[3] broadcast injection: one rogue transmission reaches {len(n['inject_dsts'])} distinct "
          f"segment nodes {sorted(n['inject_dsts'])} (shared medium) OK")


def _check_inert_determinism_nopeek() -> None:
    from quam.scenarios.runner import run_scenario
    a = run_scenario({"name": "d", "n_microgrids": 3, "coordination": "consensus",
                      "horizon_s": 30.0, "params": {"comms_backend": "ns3"}})
    b = run_scenario({"name": "d", "n_microgrids": 3, "coordination": "consensus",
                      "horizon_s": 30.0, "params": {"comms_backend": "ns3", "maroochy": False}})
    assert a.get("maroochy_stats", {}) == {}, "inert run must emit no maroochy_stats"
    assert a.get("ns3_stats", {}).get("jam_dropped") == 0, "inert run must record no jam drops"
    assert a.get("comms_stats") == b.get("comms_stats"), "inert maroochy must be byte-identical"
    d1, _ = _run({"comms_backend": "ns3", "maroochy": {"mode": "both", "start_s": 0.0}})
    d2, _ = _run({"comms_backend": "ns3", "maroochy": {"mode": "both", "start_s": 0.0}})
    assert d1 == d2, f"maroochy not deterministic:\n{d1}\n{d2}"
    from quam.threats.maroochy import MaroochyThreatProvider
    reads = [nd.attr for nd in ast.walk(ast.parse(inspect.getsource(MaroochyThreatProvider)))
             if isinstance(nd, ast.Attribute) and nd.attr in ("is_attack", "attack_label")
             and isinstance(nd.ctx, ast.Load)]
    assert not reads, f"MaroochyThreatProvider READS a ground-truth label {reads}"
    print("[4] inert byte-identity + determinism + no ground-truth peeking (AST) OK")


def main() -> int:
    _check_jamming_denies_segment()
    _check_priority_independence()
    _check_broadcast_injection()
    _check_inert_determinism_nopeek()
    print("MAROOCHY SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
