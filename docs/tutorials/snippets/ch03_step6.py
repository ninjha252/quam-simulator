# requires: pandapower
import quam

base = quam.Scenario(seed=7, horizon_s=6).with_power(
    n_microgrids=3, base_load_kw=100, critical_load_kw=30)

for backend in ("analytic", "solver"):
    result = base.with_power(backend).run()
    v = result['bus_voltage_min']
    v_text = "None" if v is None else f"{v:.4f}"
    print(f"{backend:9s} ran as {result.backend:10s} served {result.served_kwh:.4f} kWh  "
          f"EENS {result.eens_kwh:.4f} kWh  bus voltage min {v_text}")
