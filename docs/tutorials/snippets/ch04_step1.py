import quam

scenario = quam.Scenario(seed=7, horizon_s=6, n_microgrids=3)
stats = scenario.run().comms_stats

for key, value in stats.items():
    print(f"{key:26s} {value:.3f}" if isinstance(value, float) else f"{key:26s} {value}")
