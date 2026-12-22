import quam

flooded = (quam.Scenario(seed=7, horizon_s=6, n_microgrids=3).with_comms("ns3")
           .with_attack("protocol_flood", start_s=1, msgs_per_pair=20))

for packets in (100, 10):
    result = flooded.with_params(ns3={"buffer_packets": packets}).run()
    ns3 = result.stats("ns3")
    print(f"buffer {packets:3d} packets ({ns3['buffer_bytes']:.0f} B): "
          f"peak queue delay {ns3['peak_queue_delay_ms']:7.1f} ms, "
          f"congestion drops {result.comms_stats['dropped_congestion']}, "
          f"on_time {result.comms_stats['delivered_on_time']}")
