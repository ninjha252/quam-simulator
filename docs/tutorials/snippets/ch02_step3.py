from quam.core.config import ScenarioConfig
from quam.core.interfaces import Provider
from quam.core.orchestrator import Orchestrator


class Droop(Provider):
    """Lower the grid frequency by 0.02 Hz every tick."""
    name = "droop"

    def setup(self, scenario, rng):
        pass

    def step(self, world):
        world.grid.frequency_hz -= 0.02


seen = []


def on_step(world):
    seen.append((world.clock.t_s, world.grid.frequency_hz))


Orchestrator(ScenarioConfig(horizon_s=4, step_s=1), [Droop()], on_step=on_step).run()
for t_s, f_hz in seen:
    print(f"t={t_s:.0f} s  frequency={f_hz:.2f} Hz")
