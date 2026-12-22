import quam
from quam import Provider


class SensorDropout(Provider):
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
        world.extra.setdefault("threat_stats", {})["sensor_dropout"] = {"dropped": self.dropped}


quam.register_attack(quam.ComponentSpec(
    name="sensor_dropout", kind="attack", params_key="sensor_dropout",
    summary="Intermittent telemetry dropout on control links.",
    options=(quam.Option("rate", 0.1, "per-link dropout probability per tick"),),
))
quam.register_provider("sensor_dropout", SensorDropout, after="comms")

base = quam.Scenario(name="dropout", seed=7, horizon_s=8, n_microgrids=3)
clean = base.run()
print(f"no dropout  EENS={clean.eens_kwh:.4f} kWh  control quality={clean.mean_control_quality:.3f}")
for rate in (0.1, 0.3, 0.6):
    result = base.with_attack("sensor_dropout", rate=rate).with_provider("sensor_dropout").run()
    dropped = result.threat_stats["sensor_dropout"]["dropped"]
    print(f"rate={rate:<4}   EENS={result.eens_kwh:.4f} kWh  control quality={result.mean_control_quality:.3f}"
          f"  dropped={dropped}")
