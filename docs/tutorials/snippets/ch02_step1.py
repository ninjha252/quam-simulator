from quam.core.config import ScenarioConfig

cfg = ScenarioConfig(horizon_s=10, step_s=2)
print("horizon 10 s, step 2 s ->", cfg.n_steps, "ticks")

cfg = ScenarioConfig(horizon_s=10, step_s=4)
print("horizon 10 s, step 4 s ->", cfg.n_steps, "ticks")
