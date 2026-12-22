"""W3: QuAM network model vs ns-3. The ns-3 part skips cleanly when the ns-3 build is absent
(build it with quam/validation/ns3_worker/build_ns3.sh); the QuAM-side export and metrics do not need it."""
from __future__ import annotations

import math

import pytest

from quam.validation.ns3_worker import compare as cmp
from quam.validation.ns3_worker import quam_side as qs


def _rec(i, delay, deadline=100, seed=1, src="a", dst="b", cls="C37_118", t_ms=0, deliver=None):
    return {"id": i, "seed": seed, "src": src, "dst": dst, "cls": cls, "t_ms": t_ms,
            "deadline_ms": deadline, "delay_ms": delay,
            "delivered_ms": (t_ms + delay) if delay is not None else None}


def test_metrics_on_known_trace():
    recs = [_rec(1, 50.0, t_ms=0), _rec(2, 60.0, t_ms=1000), _rec(3, 120.0, t_ms=2000), _rec(4, None, t_ms=3000)]
    m = cmp.message_metrics(recs)
    assert m["n_sent"] == 4 and m["n_lost"] == 1 and m["n_delivered"] == 3
    assert abs(m["mean_ms"] - 230.0 / 3) < 1e-9
    assert abs(m["jitter_ms"] - (10.0 + 60.0) / 2) < 1e-9          # |60-50|, |120-60|
    assert abs(m["late_of_delivered"] - 1 / 3) < 1e-9
    assert abs(m["miss_rate"] - 2 / 4) < 1e-9                       # one late + one lost
    assert abs(m["p95_ms"] - (60.0 + 0.9 * 60.0)) < 1e-9           # linear interpolation, numpy default


def test_wilson_interval_brackets_proportion():
    lo, hi = cmp.wilson(5, 1000)
    assert lo < 0.005 < hi and 0.0 < lo and hi < 0.02
    assert all(math.isnan(x) for x in cmp.wilson(0, 0))


def test_excluded_terms_are_zero():
    e = qs.excluded_terms_check()
    assert e["key_wait_ms_at_qber0"] == 0.0 and e["kak_extra_latency_ms"] == 0.0


def test_quam_normal_delay_is_path_latency_plus_serialization():
    r = qs.run_quam("normal", "quam_layered", 11)
    ctl = [m for m in r["messages"] if m["cls"] != "flood"]
    assert len(ctl) == 12 * int(qs.HORIZON_S)                      # 6 ordered pairs x 2 classes per tick
    got = [m for m in ctl if m["delay_ms"] is not None]
    assert len(got) >= 0.97 * len(ctl)
    c37 = [m["delay_ms"] for m in got if m["cls"] == "C37_118"]
    # 50 ms latency + 200 B x 8 / 1 Mbit/s = 1.6 ms, rounded to a whole ms by QuAM
    assert set(c37) == {52.0}


def test_flood_comes_from_quam_provider_inside_its_window_only():
    r = qs.run_quam("flood_rho0.51", "quam_layered", 11)
    fl = [m for m in r["messages"] if m["cls"] == "flood"]
    assert fl and all(m["prio"] == 100 for m in fl)
    assert min(m["t_ms"] for m in fl) >= qs.FLOOD_START_S * 1000
    assert max(m["t_ms"] for m in fl) <= qs.FLOOD_END_S * 1000
    assert all(int(m["src"][-1]) < int(m["dst"][-1]) for m in fl)  # flooded direction only


def test_emitted_traffic_identical_across_backends():
    a = qs.run_quam("flood_rho0.90", "quam_layered", 12)["messages"]
    b = qs.run_quam("flood_rho0.90", "quam_persistent_queue", 12)["messages"]
    keys = ("id", "cls", "src", "dst", "t_ms", "size", "prio")
    assert [tuple(x[k] for k in keys) for x in a] == [tuple(x[k] for k in keys) for x in b]


def test_link_down_reroutes_through_third_node():
    r = qs.run_quam("link_down", "quam_layered", 11)
    assert r["routes"]["mgcc.mg0>mgcc.mg1"] == ["mgcc.mg0", "mgcc.mg2", "mgcc.mg1"]
    assert r["routes"]["mgcc.mg0>mgcc.mg2"] == ["mgcc.mg0", "mgcc.mg2"]


def test_schedule_export_is_deterministic_and_paced():
    r = qs.run_quam("flood_rho0.51", "quam_layered", 11)
    net, nodes, links = qs.build_backbone(None)
    s1 = qs.schedule_text(r["messages"], nodes, links, r["routes"], 11, "paced", "prio")
    s2 = qs.schedule_text(r["messages"], nodes, links, r["routes"], 11, "paced", "prio")
    assert s1 == s2
    lines = s1.splitlines()
    assert lines[0] == "seed 11" and lines[1] == "queue prio"
    assert sum(1 for x in lines if x.startswith("link ")) == 3
    assert sum(1 for x in lines if x.startswith("route ")) == 6
    msgs = [x.split() for x in lines if x.startswith("msg ")]
    assert len(msgs) == len(r["messages"])
    times = [float(x[2]) for x in msgs]
    assert times == sorted(times)
    burst = qs.schedule_text(r["messages"], nodes, links, r["routes"], 11, "burst", "fifo")
    assert all(float(x.split()[7]) == 0.0 for x in burst.splitlines() if x.startswith("msg "))
    flood_pace = {float(x[7]) for x in msgs if x[6] == "3"}
    assert flood_pace == {0.5}                                      # 2 msgs per pair share the 1 s tick


def test_ns3_replay_matches_quam_on_idle_backbone():
    if not cmp.ns3_available():
        pytest.skip("ns-3 build absent (run quam/validation/ns3_worker/build_ns3.sh)")
    r = qs.run_quam("normal", "quam_layered", 11)
    net, nodes, links = qs.build_backbone(None)
    out = cmp.run_ns3(qs.schedule_text(r["messages"], nodes, links, r["routes"], 11, "paced", "prio"))
    recs = cmp.ns3_records(r["messages"], out, 11)
    m = cmp.message_metrics(cmp.select(recs, cls="C37_118"))
    # 50 ms + serialization of a 228 B packet (200 B + UDP/IP/PPP headers) at 1 Mbit/s = about 51.8 ms
    assert abs(m["mean_ms"] - 52.0) < 1.5
    assert m["loss_rate"] < 0.03
