import quam

# Realistic QKD hardware is the default, so no hardware setting is needed.
result = quam.Scenario(name="quantum_default", seed=7, horizon_s=4).run()

print(f"mean_qber          {result.mean_qber:.4f}")
print(f"mean_key_rate_bps  {result.mean_key_rate_bps:.1f}")
print(f"quantum_backend    {result.quantum_backend}")
