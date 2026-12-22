import quam
from quam.quantum.analytic import HARDWARE_PRESETS

base = quam.Scenario(name="hardware", seed=7, horizon_s=4)

for preset in ("ideal", "realistic"):
    result = base.with_params(quantum_hardware=preset).run()
    print(f"{preset:<10} qber={result.mean_qber:.4f}  key_rate={result.mean_key_rate_bps:7.1f} bit/s")

hw = HARDWARE_PRESETS["realistic"]
print()
print(f"detector efficiency  {hw.detector_efficiency}")
print(f"dark count yield     {hw.dark_count_yield}")
print(f"detector error       {hw.e_detector}")
print(f"fibre loss           {hw.fiber_loss_db_per_km} dB/km")
