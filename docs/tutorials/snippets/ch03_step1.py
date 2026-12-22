import quam

scenario = quam.Scenario(seed=7, horizon_s=6).with_power(
    "analytic", n_microgrids=3, base_load_kw=100, critical_load_kw=30)
result = scenario.run()

print(f"mean served   {result['mean_served_kw']:.2f} kW")
print(f"mean shed     {result['mean_shed_kw']:.2f} kW")
print(f"served energy {result.served_kwh:.4f} kWh")
print(f"EENS          {result.eens_kwh:.4f} kWh")
print(f"critical EENS {result.eens_critical_kwh:.4f} kWh")
