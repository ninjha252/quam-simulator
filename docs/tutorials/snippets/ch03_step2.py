import quam

print("base_kW  demand_kW  served_kW  served_kWh  EENS_kWh  critical_EENS_kWh")
for base in (100, 200, 300, 400, 500, 600, 650, 700, 750, 800):
    result = quam.Scenario(seed=7, horizon_s=6).with_power(
        "analytic", n_microgrids=3, base_load_kw=base, critical_load_kw=0.3 * base).run()
    demand = result["mean_served_kw"] + result["mean_shed_kw"]
    print(f"{base:7d}  {demand:9.1f}  {result['mean_served_kw']:9.1f}  {result.served_kwh:10.4f}  "
          f"{result.eens_kwh:8.4f}  {result.eens_critical_kwh:17.4f}")
