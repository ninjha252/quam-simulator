import quam

base = quam.Scenario(name="distance", seed=7, horizon_s=4)
distances = (5, 25, 50, 75, 100)

for preset in ("ideal", "realistic"):
    rates = []
    for km in distances:
        scenario = base.with_params(quantum_hardware=preset).with_quantum("analytic", distance_km=km)
        rates.append(scenario.run().mean_key_rate_bps)
    print(preset)
    for km, rate in zip(distances, rates):
        print(f"  {km:>3} km  {rate:8.1f} bit/s  ({rate / rates[0]:6.1%} of the 5 km rate)")
