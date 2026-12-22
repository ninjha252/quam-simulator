import os
import quam

base = quam.Scenario(name="env_switch", seed=7, horizon_s=4)

# The variable is read when the scenario runs, so set it before run().
os.environ["QUAM_QKD_HARDWARE"] = "ideal"

from_env = base.run()
explicit = base.with_params(quantum_hardware="realistic").run()

print(f"env=ideal, no parameter       qber={from_env.mean_qber:.4f}  key_rate={from_env.mean_key_rate_bps:7.1f}")
print(f"env=ideal, parameter=realistic qber={explicit.mean_qber:.4f}  key_rate={explicit.mean_key_rate_bps:7.1f}")
