import quam

result = quam.Scenario(name="first", seed=7, horizon_s=5, n_microgrids=3).run()

print(f"eens_kwh       {result.eens_kwh:.6f}")
print(f"served_kwh     {result.served_kwh:.6f}")
print(f"n_ticks        {result['n_ticks']}")
print(f"backend        {result.backend}")
print(f"quantum_backend {result.quantum_backend}")
