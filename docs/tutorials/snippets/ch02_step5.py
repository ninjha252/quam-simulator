import quam
from quam.core.interfaces import Provider


class QualityProbe(Provider):
    """Read the delivered control quality that the comms layer wrote this tick."""
    name = "quality_probe"

    def setup(self, scenario, rng):
        self.rows = []

    def step(self, world):
        values = list(world.comms.control_quality.values())
        mean = sum(values) / len(values) if values else float("nan")
        self.rows.append((world.clock.t_s, mean))


probe = QualityProbe()
scenario = quam.Scenario(seed=7, horizon_s=4, n_microgrids=3).with_provider(probe, after="comms")
result = scenario.run()

for t_s, quality in probe.rows:
    print(f"t={t_s:.0f} s  mean control quality {quality:.4f}")
print("ticks in result:", result["n_ticks"])
