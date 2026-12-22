import quam
from quam.threats import ukraine2015

base = quam.Scenario(name="ukraine", seed=7, horizon_s=2700, n_microgrids=4).with_comms("ns3")
scenario = ukraine2015.scenario(base, manual_restore_s=1200.0)   # all six stages
provider, anchor, _ = ukraine2015.extensions()[0]
stats = scenario.with_provider(provider, after=anchor).run().stats("ukraine2015")

print("bricked converters:", ", ".join(stats["bricked"]))
print()
for event in stats["events"]:
    print(f"{event['t_s']:7.0f} s  {event['stage']:<16} {event['what']}")
