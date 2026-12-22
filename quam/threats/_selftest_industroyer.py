"""Self-test: Industroyer / CrashOverride — IEC-104 injection + SIPROTEC flood (Task 1, T1b).

Proves ``quam.threats.industroyer`` models the two coupled Industroyer sub-attacks and
their countermeasures. Cited: ESET/Dragos CRASHOVERRIDE (IEC-104 command injection);
Siemens SIPROTEC CVE-2015-5374 (relay-flood DoS). Physics verified empirically first.

Checks:
  1. IEC-104 select-before-operate breaker-OPEN injection drives a REAL breaker attack
     via the shared malicious-breaker-open physics (AURORA_GEN_LOSS_KW): on the
     dynamics path it deepens the frequency nadir and COLLAPSES an islanded microgrid.
  2. Countermeasures neutralise it, byte-identically: ``command_auth`` (authenticated
     APDUs) rejects every forged OPERATE -> nadir == no-attack; ``skip_select`` (no valid
     SELECT) is rejected by the stateful-RTU protocol check -> no breaker open.
  3. SIPROTEC flood DoS RIDES THE T1a ns-3 PERSISTENT QUEUE: the relay's access path
     saturates (peak backlog == buffer, massive overflow) and legit delivered traffic is
     DENIED (availability loss) -- while the memoryless ``layered`` backend produces NO
     queue accounting and denies NO legit traffic (only self-latency). Orthogonal to
     command integrity.
  4. Determinism + inert-by-default byte-identity + no ground-truth peeking (AST).

Run:  python3 -m quam.threats._selftest_industroyer
"""
from __future__ import annotations

import ast
import inspect


def _run_iec(loss_frac=0.6, dynamics=True, command_auth=False, skip_select=False,
             industroyer=True, horizon=60.0):
    from quam.scenarios.runner import run_scenario
    p = {"power_backend": "analytic"}
    if dynamics:
        p["dynamics"] = {"disturbances": [{"t_s": 5.0, "type": "island"}]}
    if industroyer:
        p["industroyer"] = {"mode": "iec104", "gen_loss_frac": loss_frac,
                            "start_s": 10.0, "end_s": 400.0,
                            "command_auth": command_auth, "skip_select": skip_select}
    return run_scenario({"name": "ind", "horizon_s": horizon, "n_microgrids": 3,
                         "coordination": "centralized", "params": p})


def _fs(s, key):
    fs = s.get("freq_stats", {})
    if key in ("freq_nadir_hz", "freq_final_hz", "freq_qss_hz") and fs.get("collapsed"):
        # Numeric checks rank collapse by its crossing; the collapse flag stays in fs.
        return fs["collapse_frequency_hz"]
    return s.get("freq_stats", {}).get(key)


def _applied_gen_loss_trajectory(loss_frac=0.6, end_s=400.0):
    """Peak INDUSTROYER_GEN_LOSS_KW the power provider actually subtracts over a run.

    Guards against the accumulation regression: a held-open breaker must apply a FIXED
    block each tick (== the declared gen_loss_kw), not a value that grows with the
    attack-window length.
    """
    import quam.scenarios.runner as R
    from quam.core.loop_keys import INDUSTROYER_GEN_LOSS_KW
    peak = {"v": 0.0}
    orig = R.MetricCollector.on_step

    def patched(self, world):
        v = float(world.extra.get(INDUSTROYER_GEN_LOSS_KW, 0.0) or 0.0)
        if v > peak["v"]:
            peak["v"] = v
        return orig(self, world)

    R.MetricCollector.on_step = patched
    try:
        s = R.run_scenario({"name": "ld", "horizon_s": max(end_s + 5.0, 30.0), "n_microgrids": 3,
                            "coordination": "centralized", "params": {
                                "power_backend": "analytic",
                                "dynamics": {"disturbances": [{"t_s": 5.0, "type": "island"}]},
                                "industroyer": {"mode": "iec104", "gen_loss_frac": loss_frac,
                                                "start_s": 10.0, "end_s": end_s}}})
    finally:
        R.MetricCollector.on_step = orig
    return peak["v"], float(s["industroyer_stats"]["gen_loss_kw"])


def _check_iec104_injection() -> None:
    base = _run_iec(industroyer=False)
    inj = _run_iec(0.6)
    nadir0 = float(_fs(base, "freq_nadir_hz"))
    assert _fs(base, "island_collapsed") is False, "island-only must not collapse (test setup)"
    assert _fs(inj, "island_collapsed") is True, f"IEC-104 injection must COLLAPSE the island: {inj.get('freq_stats')}"
    assert float(_fs(inj, "freq_nadir_hz")) < nadir0 - 0.5, "injection must deepen the nadir"
    st = inj["industroyer_stats"]
    assert st.get("operates", 0) > 0 and st.get("breaker_open_ticks", 0) > 0 and st.get("operates_rejected", 1) == 0
    # The applied breaker-loss is a FIXED block == the declared magnitude, and is
    # INDEPENDENT of the attack-window length (no accumulation across ticks).
    peak_short, decl_short = _applied_gen_loss_trajectory(0.6, end_s=13.0)
    peak_long, decl_long = _applied_gen_loss_trajectory(0.6, end_s=40.0)
    assert abs(peak_short - decl_short) < 1e-6 and abs(peak_long - decl_long) < 1e-6, (
        f"applied breaker-loss must equal the declared fixed block, not accumulate "
        f"(short {peak_short} vs {decl_short}, long {peak_long} vs {decl_long})")
    assert abs(peak_short - peak_long) < 1e-6, (
        f"applied breaker-loss must be window-length-INDEPENDENT ({peak_short} vs {peak_long})")
    print(f"[1] IEC-104 select-before-operate breaker-open injection: nadir {nadir0:.2f}->"
          f"{float(_fs(inj,'freq_nadir_hz')):.2f}, island COLLAPSED ({st['operates']} operates); applied "
          f"loss = fixed block {peak_long:.0f} kW (window-length-independent, no accumulation) OK")


def _check_countermeasures() -> None:
    base = _run_iec(industroyer=False)
    auth = _run_iec(0.6, command_auth=True)
    skip = _run_iec(0.6, skip_select=True)
    n0 = float(_fs(base, "freq_nadir_hz"))
    # command_auth: authenticated APDUs reject every OPERATE -> byte-identical to no-attack.
    assert float(_fs(auth, "freq_nadir_hz")) == n0 and _fs(auth, "island_collapsed") is False, (
        f"command_auth must neutralise the injection byte-identically ({_fs(auth,'freq_nadir_hz')} vs {n0})")
    assert auth["industroyer_stats"]["operates_rejected"] == auth["industroyer_stats"]["operates"] > 0
    # skip_select: OPERATE with no valid SELECT is rejected by the stateful-RTU check.
    assert float(_fs(skip, "freq_nadir_hz")) == n0 and _fs(skip, "island_collapsed") is False
    ss = skip["industroyer_stats"]
    assert ss["selects"] == 0 and ss["operates_rejected"] > 0 and ss["breaker_open_ticks"] == 0
    print(f"[2] countermeasures: command_auth rejects all {auth['industroyer_stats']['operates']} OPERATEs "
          f"(nadir=={n0:.2f}, byte-identical); skip_select rejected by stateful-RTU check (0 selects) OK")


def _legit_ontime(backend, flood, horizon=30.0):
    """Count legit (non-attack) DELIVERED_ON_TIME messages + return comms/ns3 stats."""
    import quam.scenarios.runner as R
    from quam.core.loop_keys import DELIVERED_MESSAGES
    from quam.comms.messages import DeliveryStatus
    n = {"v": 0}
    orig = R.MetricCollector.on_step

    def patched(self, world):
        for m in world.extra.get(DELIVERED_MESSAGES, []) or []:
            if not m.is_attack and m.status == DeliveryStatus.DELIVERED_ON_TIME:
                n["v"] += 1
        return orig(self, world)

    R.MetricCollector.on_step = patched
    try:
        p = {"comms_backend": backend}
        if flood:
            p["industroyer"] = {"mode": "siprotec_flood", "relay": "ied.mg0.0", "start_s": 0.0}
        s = R.run_scenario({"name": "f", "horizon_s": horizon, "n_microgrids": 3, "params": p})
    finally:
        R.MetricCollector.on_step = orig
    return n["v"], s


def _check_siprotec_flood() -> None:
    # ns-3: the flood saturates the relay path + denies legit traffic.
    n3_base, _ = _legit_ontime("ns3", flood=False)
    n3_flood, s3 = _legit_ontime("ns3", flood=True)
    ns3 = s3["ns3_stats"]
    assert abs(ns3["peak_backlog_bytes"] - ns3["buffer_bytes"]) < 1.0, "flood must SATURATE the relay-path buffer"
    assert ns3["bytes_dropped_overflow"] > 0, "flood must overflow the drop-tail queue"
    assert n3_flood < n3_base, f"ns-3 flood must DENY legit traffic ({n3_base}->{n3_flood})"
    # layered: memoryless -> no queue accounting and no legit denial (only self-latency).
    lay_base, _ = _legit_ontime("layered", flood=False)
    lay_flood, sl = _legit_ontime("layered", flood=True)
    assert sl.get("ns3_stats", {}) == {}, "layered backend must emit no ns3_stats under the flood"
    assert lay_flood >= lay_base, f"layered flood must NOT deny legit traffic ({lay_base}->{lay_flood})"
    print(f"[3] SIPROTEC flood (CVE-2015-5374) on the T1a ns-3 queue: relay path SATURATES "
          f"(backlog=buffer {ns3['buffer_bytes']:.0f}B, overflow {ns3['bytes_dropped_overflow']:.0f}B) + "
          f"DENIES legit traffic ({n3_base}->{n3_flood}); layered memoryless denies none ({lay_base}->{lay_flood}) OK")


def _check_determinism_inert_nopeek() -> None:
    a = _run_iec(0.6)["industroyer_stats"]
    b = _run_iec(0.6)["industroyer_stats"]
    assert a == b, f"IEC-104 injection not deterministic:\n{a}\n{b}"
    from quam.scenarios.runner import run_scenario
    clean = run_scenario({"name": "d", "horizon_s": 30.0, "n_microgrids": 3, "params": {}})
    assert clean.get("industroyer_stats", {}) == {}, "inert run must emit no industroyer_stats"
    assert "aurora_gen_loss_kw" not in clean, "inert run must not write the breaker-loss key"
    # No ground-truth peeking: the provider never READS is_attack/attack_label.
    from quam.threats.industroyer import IndustroyerThreatProvider
    reads = [nd.attr for nd in ast.walk(ast.parse(inspect.getsource(IndustroyerThreatProvider)))
             if isinstance(nd, ast.Attribute) and nd.attr in ("is_attack", "attack_label")
             and isinstance(nd.ctx, ast.Load)]
    assert not reads, f"IndustroyerThreatProvider READS a ground-truth label {reads}"
    print("[4] determinism + inert-by-default byte-identity + no ground-truth peeking (AST) OK")


def main() -> int:
    _check_iec104_injection()
    _check_countermeasures()
    _check_siprotec_flood()
    _check_determinism_inert_nopeek()
    print("INDUSTROYER SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
