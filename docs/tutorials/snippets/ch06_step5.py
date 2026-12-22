import quam
from quam.threats import ukraine2015

print("stages:", ", ".join(ukraine2015.STAGES))

# Timings are shortened from the module defaults (hours) to keep the run short.
base = quam.Scenario(name="ukraine", seed=7, horizon_s=2700, n_microgrids=4).with_comms("ns3")

def run(stages):
    scenario = ukraine2015.scenario(base, stages=stages, manual_restore_s=1200.0)
    provider, anchor, _ = ukraine2015.extensions()[0]
    return scenario.with_provider(provider, after=anchor).run()

reference = run(["foothold"])
print(f"\nfoothold only: EENS={reference.eens_kwh:.2f} kWh\n")

previous = 0.0
added = ["foothold", "hmi_hijack"]
for new in (None, "comms_denial", "converter_brick", "wiper+ups"):
    if new == "wiper+ups":
        added += ["wiper", "ups"]
    elif new:
        added.append(new)
    result = run(added)
    extra = result.eens_kwh - reference.eens_kwh
    last = max(result.threat_stats["ukraine2015"]["restored_s"].values())
    print(f"{new or 'hmi_hijack':<16} extra EENS={extra:7.2f} kWh  (adds {extra - previous:7.2f})"
          f"  last restore at {last:.0f} s")
    previous = extra
