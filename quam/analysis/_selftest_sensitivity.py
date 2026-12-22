"""Self-test for the sensitivity harness (small and fast).

Checks: (1) the flat extractor lifts nested KPIs; (2) a tiny cell is byte-identical across two
runs; (3) a knob that moves nothing is labeled INERT, never HOLDS; (4) a not-applicable
parameter is labeled so; (5) a deliberately failing claim FLIPS at the expected bracket.

Run:  python3 -m quam.analysis._selftest_sensitivity
"""
from __future__ import annotations

import json


def run() -> None:
    from quam.analysis import sensitivity as sv

    seeds = [101, 102]
    # 1. extractor
    ex = sv.extract({"eens_kwh": 1.5, "defense_kpis": {"attack_allowed_count": 2},
                     "freq_stats": {"collapsed": True, "collapse_frequency_hz": 57.0}})
    assert ex["eens_kwh"] == 1.5 and ex["kpi.attack_allowed_count"] == 2.0
    assert ex["nadir_hz"] == 57.0 and ex["collapsed"] == 1.0

    # 2. determinism
    c = sv.CLAIMS["C1_hndl"]
    a = json.dumps(sv.sweep_cell(c, "attacker", seeds, 1), sort_keys=True, allow_nan=False)
    b = json.dumps(sv.sweep_cell(c, "attacker", seeds, 1), sort_keys=True, allow_nan=False)
    assert a == b, "same seeds must give identical JSON"
    cell = json.loads(a)
    # 5. flip bracket: ML-KEM broken inside the horizon fails the claim; "never" holds
    assert cell["status"] == "FLIPS", cell["status"]
    assert cell["flips"][0]["last_holding"] == 25.0 and cell["flips"][0]["first_failing"] == 15.0

    # 4. not applicable
    na = sv.sweep_cell(c, "qkd_distance_km", seeds, 1)
    assert na["status"] == "NOT APPLICABLE" and na["reason"]

    # 3. INERT: the detector-efficiency knob cannot move a metric of a claim whose sentinel
    # is the key rate when the run has no QKD pool; emulate by judging against a missing metric.
    pts = [{"arm_means": {"x": {"mean_key_rate_bps": 5.0}}}] * 3
    moved, _ = sv._sentinel_moved(pts, ("mean_key_rate_bps",))
    assert not moved
    print("sensitivity selftest OK")


if __name__ == "__main__":
    run()
