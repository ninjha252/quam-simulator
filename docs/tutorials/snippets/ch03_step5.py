import json
import quam

with open("examples/configs/campus.json") as handle:
    config = json.load(handle)

scenario = quam.Scenario.from_dict(config)
result = scenario.run()

print("config keys:", ", ".join(config))
print(f"{result.name}: {scenario.fields['n_microgrids']} microgrids, "
      f"{result['n_ticks']} ticks, backend {result.backend}")
print(f"served {result.served_kwh:.4f} kWh, EENS {result.eens_kwh:.6f} kWh")
