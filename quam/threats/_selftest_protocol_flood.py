"""Self-test: protocol-flood DoS on the control backbone (Task 1, T1c).

Proves ``quam.threats.protocol_flood`` — a distributed botnet flood on the inter-MGCC
control backbone that denies the operator's RECOVERY channel while the grid is under
attack, so harm PERSISTS. Cited: Ukraine-2015 comms-denial / CrashOverride DoS module
(ESET/Dragos). The recovery seam is the QCKA ``restore_coord`` multicast (a
delivered+verified multicast restores coordinated control -> EENS drops). Physics verified
empirically first.

Checks:
  1. Recovery-denial coupling (elevated QBER raises EENS; the QCKA restore multicast
     recovers it): a concurrent backbone protocol flood DENIES the restore multicast so
     EENS stays elevated -- the operator's mitigation packet cannot get through under load.
  2. **ns-3 fidelity is DECISIVE** and is the whole point of Task 1: the memoryless
     ``layered`` backend lets the recovery multicast through under the SAME flood (EENS
     recovers) -- it UNDERSTATES the risk; only the T1a ns-3 PERSISTENT queue reveals the
     denial (EENS stays elevated). The "can the mitigation packet get through?" question is
     answered DIFFERENTLY by a real queue vs a per-tick formula.
  3. Byte-identical off + determinism + no ground-truth peeking (AST).

Run:  python3 -m quam.threats._selftest_protocol_flood
"""
from __future__ import annotations

import ast
import inspect


def _run(backend, flood=False, qcka=True, qber=None):
    from quam.comms.provider import hardware_baseline_qber
    qber = hardware_baseline_qber() + 0.04 if qber is None else qber
    from quam.scenarios.runner import run_scenario
    params = {"quantum_base_qber": qber, "comms_backend": backend}
    if qcka:
        params["qcka_multicast"] = {"enabled": True}
    if flood:
        params["protocol_flood"] = {"start_s": 0.0}
    return run_scenario({"name": "pf", "n_microgrids": 4, "coordination": "consensus",
                         "horizon_s": 120.0, "params": params})


def _e(s):
    return float(s.get("eens_kwh", 0.0))


def _admit(s):
    return int(dict(s.get("qcka_gate_stats", {}) or {}).get("gate_admitted", 0))


def _check_recovery_denial() -> None:
    degraded = _run("ns3", qcka=False)          # elevated QBER, no recovery
    recovered = _run("ns3", qcka=True)          # QCKA restore multicast delivered
    flooded = _run("ns3", qcka=True, flood=True)  # recovery + concurrent backbone flood
    e_deg, e_rec, e_fl = _e(degraded), _e(recovered), _e(flooded)
    assert e_deg > 0.3, f"expected an elevated-QBER EENS baseline, got {e_deg}"
    assert e_rec < e_deg - 0.1, f"the QCKA restore multicast must RECOVER (drop EENS): {e_rec} vs {e_deg}"
    assert _admit(recovered) > 100, f"recovery multicast should be admitted many times ({_admit(recovered)})"
    # The concurrent flood DENIES the recovery -> EENS stays elevated (harm persists).
    assert _admit(flooded) < 5, f"the flood must DENY the recovery multicast on ns-3 ({_admit(flooded)} admitted)"
    assert e_fl > e_deg - 0.02, f"denied recovery -> EENS must stay elevated ({e_fl} vs degraded {e_deg})"
    assert flooded["protocol_flood_stats"].get("flood_msgs", 0) > 0
    print(f"[1] recovery-denial: EENS degraded {e_deg:.4f} -> QCKA restore RECOVERS {e_rec:.4f} "
          f"(admit {_admit(recovered)}); a concurrent backbone flood DENIES the recovery "
          f"(admit {_admit(flooded)}) -> harm PERSISTS {e_fl:.4f} OK")


def _check_ns3_fidelity_decisive() -> None:
    # SAME flood, two backends: layered (memoryless) lets recovery through (understates
    # risk); ns-3 (persistent queue) denies it. The backends must DIVERGE.
    lay = _run("layered", qcka=True, flood=True)
    ns3 = _run("ns3", qcka=True, flood=True)
    e_lay, e_ns3 = _e(lay), _e(ns3)
    assert _admit(lay) > 100 and e_lay < 0.3, (
        f"memoryless layered backend must NOT deny the recovery (admit {_admit(lay)}, EENS {e_lay}) "
        f"-- it understates the risk")
    assert _admit(ns3) < 5 and e_ns3 > 0.3, (
        f"ns-3 persistent queue MUST deny the recovery (admit {_admit(ns3)}, EENS {e_ns3})")
    assert e_ns3 > e_lay + 0.1, (
        f"the two backends must DIVERGE materially on the recovery outcome ({e_ns3} vs {e_lay})")
    print(f"[2] ns-3 fidelity DECISIVE: same flood -> layered lets recovery through (admit {_admit(lay)}, "
          f"EENS {e_lay:.4f}, understated) but ns-3 DENIES it (admit {_admit(ns3)}, EENS {e_ns3:.4f}) -- "
          f"real queue vs per-tick formula answer 'can the mitigation get through?' differently OK")


def _check_inert_determinism_nopeek() -> None:
    from quam.scenarios.runner import run_scenario
    a = run_scenario({"name": "d", "n_microgrids": 4, "coordination": "consensus",
                      "horizon_s": 60.0, "params": {}})
    b = run_scenario({"name": "d", "n_microgrids": 4, "coordination": "consensus",
                      "horizon_s": 60.0, "params": {"protocol_flood": False}})
    assert a.get("protocol_flood_stats", {}) == {}, "inert run must emit no protocol_flood_stats"
    assert a.get("eens_kwh") == b.get("eens_kwh") and a.get("comms_stats") == b.get("comms_stats"), (
        "inert protocol_flood must be byte-identical")
    d1 = _run("ns3", qcka=True, flood=True)["protocol_flood_stats"]
    d2 = _run("ns3", qcka=True, flood=True)["protocol_flood_stats"]
    assert d1 == d2, f"protocol flood not deterministic:\n{d1}\n{d2}"
    from quam.threats.protocol_flood import ProtocolFloodThreatProvider
    reads = [nd.attr for nd in ast.walk(ast.parse(inspect.getsource(ProtocolFloodThreatProvider)))
             if isinstance(nd, ast.Attribute) and nd.attr in ("is_attack", "attack_label")
             and isinstance(nd.ctx, ast.Load)]
    assert not reads, f"ProtocolFloodThreatProvider READS a ground-truth label {reads}"
    print("[3] inert byte-identity + determinism + no ground-truth peeking (AST) OK")


def main() -> int:
    _check_recovery_denial()
    _check_ns3_fidelity_decisive()
    _check_inert_determinism_nopeek()
    print("PROTOCOL FLOOD SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
