# requires: sequence
import quam

# The "sequence" backend runs a live BB84 co-simulation in SeQUeNCe.
result = quam.Scenario(name="substrate", seed=7, horizon_s=4).with_quantum("sequence").run()

print(f"quantum_backend  {result.quantum_backend}")

