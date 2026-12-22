import json
import quam

scenario = quam.Scenario(name="first", seed=7, horizon_s=5, n_microgrids=3)
first = scenario.run()
second = scenario.run()
other_seed = scenario.with_(seed=8).run()

record = {"scenario": scenario.to_dict(), "eens_kwh": first.eens_kwh}
print(json.dumps(record))

print("same seed, same result:", first.to_dict() == second.to_dict())
print("seed 8, same result:   ", first.to_dict() == other_seed.to_dict())
print(f"EENS seed 7: {first.eens_kwh:.6f}  seed 8: {other_seed.eens_kwh:.6f}")
