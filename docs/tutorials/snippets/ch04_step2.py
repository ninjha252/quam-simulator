import quam

base = quam.Scenario(seed=7, horizon_s=6, n_microgrids=3)

for backend in ("layered", "ns3"):
    stats = base.with_comms(backend).run().comms_stats
    print(f"{backend:8s} on_time {stats['delivered_on_time']}  late {stats['delivered_late']}  "
          f"loss {stats['dropped_loss']}  queue {stats['mean_queue_delay_ms']:.2f} ms  "
          f"max rho {stats['max_link_rho']:.4f}")

ns3 = base.with_comms("ns3").run().stats("ns3")
print(f"ns3 backlog now {ns3['cur_backlog_bytes']:.0f} B on {ns3['links_backlogged']} links, "
      f"peak queue delay {ns3['peak_queue_delay_ms']:.2f} ms")
