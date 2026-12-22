from quam.core.config import ScenarioConfig
from quam.core.interfaces import Provider
from quam.core.orchestrator import Orchestrator


class Recorder(Provider):
    name = "recorder"

    def setup(self, scenario, rng):
        self.times = []

    def step(self, world):
        self.times.append(world.clock.t_s)


recorder = Recorder()
Orchestrator(ScenarioConfig(horizon_s=3, step_s=1), [recorder]).run()
print(recorder.times)
