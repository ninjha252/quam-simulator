import quam
from quam import Provider


class SensorDropout(Provider):
    name = "sensor_dropout"

    def step(self, world):
        pass


quam.register_attack(quam.ComponentSpec(
    name="sensor_dropout", kind="attack", params_key="sensor_dropout",
    summary="Intermittent telemetry dropout on control links.",
    options=(quam.Option("rate", 0.1, "per-link dropout probability per tick"),),
))
# Run it after comms, so it sees the delivered control quality and the power layer still reacts.
quam.register_provider("sensor_dropout", SensorDropout, after="comms")

print("sensor_dropout" in quam.list_attacks())
info = quam.describe_attack("sensor_dropout")
print(info["summary"])
print("options:", ", ".join(f"{k}={v['default']}" for k, v in info["options"].items()))
