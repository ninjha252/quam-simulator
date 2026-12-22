import quam

base = quam.Scenario(seed=7, horizon_s=6, n_microgrids=3).with_comms("ns3")
flooded = base.with_attack("protocol_flood", start_s=1, msgs_per_pair=20)

for label, scenario in (("calm", base), ("flood", flooded)):
    result = scenario.run()
    stats = result.comms_stats
    print(f"{label:6s} on_time {stats['delivered_on_time']:4d}  late {stats['delivered_late']}  "
          f"loss {stats['dropped_loss']}  congestion drops {stats['dropped_congestion']:4d}  "
          f"mean queue {stats['mean_queue_delay_ms']:.2f} ms  "
          f"peak queue {result.stats('ns3')['peak_queue_delay_ms']:7.2f} ms")
    print(f"       delivered fraction {stats['delivered_fraction']:.3f}  "
          f"mean queue with drops {stats['mean_queue_delay_with_drops_ms']:.2f} ms")
