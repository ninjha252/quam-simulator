import quam
from quam.core.interfaces import Provider
from quam.core.loop_keys import COMMS_STATS, NS3_STATS


class CommsTrace(Provider):
    """Record cumulative comms counters after each tick's comms step."""
    name = "comms_trace"

    def setup(self, scenario, rng):
        self.rows = []

    def step(self, world):
        stats = world.extra.get(COMMS_STATS, {})
        ns3 = world.extra.get(NS3_STATS, {})
        self.rows.append((world.clock.t_s, stats["dropped_loss"], stats["dropped_congestion"],
                          ns3["peak_queue_delay_ms"]))


trace = CommsTrace()
(quam.Scenario(seed=7, horizon_s=6, n_microgrids=3).with_comms("ns3")
 .with_attack("protocol_flood", start_s=2, msgs_per_pair=20)
 .with_provider(trace, after="comms").run())

print("t_s  loss  congestion_drops  peak_queue_delay_ms")
for t_s, loss, congestion, peak in trace.rows:
    print(f"{t_s:3.0f}  {loss:4d}  {congestion:16d}  {peak:19.1f}")
