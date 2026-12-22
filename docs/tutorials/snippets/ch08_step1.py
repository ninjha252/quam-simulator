import quam
from quam import Provider


class SensorDropout(Provider):
    """Intermittently zeroes the delivered control quality on random links."""

    name = "sensor_dropout"

    def setup(self, scenario, rng):
        self.cfg = (getattr(scenario, "params", {}) or {}).get("sensor_dropout") or {}
        self.rng = rng
        self.dropped = 0

    def step(self, world):
        rate = float(self.cfg.get("rate", 0.1))
        for link in list(world.comms.control_quality):
            if self.rng.random() < rate:
                world.comms.control_quality[link] = 0.0
                self.dropped += 1
        # Publish a ledger that the result exposes as result.threat_stats.
        world.extra.setdefault("threat_stats", {})["sensor_dropout"] = {"dropped": self.dropped}


print("provider class:", SensorDropout.__name__)
print("provider name: ", SensorDropout.name)
print("methods:       ", ", ".join(m for m in ("setup", "step", "teardown") if m in vars(SensorDropout)))
