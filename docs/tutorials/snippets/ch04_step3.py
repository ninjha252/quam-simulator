import quam

base = quam.Scenario(seed=7, horizon_s=6, n_microgrids=3).with_comms("ns3")

for label, scenario in (("no jitter", base),
                        ("jitter x1", base.with_params(jitter={"enabled": True, "scale": 1.0})),
                        ("jitter x5", base.with_params(jitter={"enabled": True, "scale": 5.0}))):
    stats = scenario.run().comms_stats
    print(f"{label:10s} mean jitter {stats['mean_jitter_ms']:6.2f} ms  "
          f"on_time {stats['delivered_on_time']}  late {stats['delivered_late']}")
