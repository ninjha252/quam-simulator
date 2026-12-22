# SPDX-License-Identifier: BSD-3-Clause
"""Add your own attack to QuAM. Standard library only.

A component needs two things: a PROVIDER (the behaviour, spliced into the
co-simulation chain at a position you choose) and a CATALOG ENTRY (the description,
so it is discoverable, validated and usable by name like a built-in).

Run: python3 examples/extend_custom_attack.py
"""
import quam
from _support import arguments, save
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


quam.register_attack(quam.ComponentSpec(
    name="sensor_dropout", kind="attack", params_key="sensor_dropout",
    summary="Intermittent telemetry dropout on control links.",
    options=(quam.Option("rate", 0.1, "per-link dropout probability per tick"),),
))
# Placement is a modelling decision: after comms, so it sees DELIVERED control
# quality; before the defense gate and the power solve, so the loss actually bites.
quam.register_provider("sensor_dropout", SensorDropout, after="comms")


if __name__ == "__main__":
    args = arguments(__doc__)
    base = quam.Scenario(name="dropout", seed=args.seed, horizon_s=8.0, n_microgrids=3)
    clean = base.run()
    rows = {"clean": {"eens_kwh": clean.eens_kwh,
                      "control_quality": clean.mean_control_quality}}
    print(f"  no dropout   EENS {clean.eens_kwh:.4f} kWh   control quality {clean.mean_control_quality:.3f}")

    for rate in (0.1, 0.3, 0.6):
        r = (base.with_attack("sensor_dropout", rate=rate)
                 .with_provider("sensor_dropout")
                 .run())
        rows[str(rate)] = {"eens_kwh": r.eens_kwh,
                           "control_quality": r.mean_control_quality}
        print(f"  rate={rate:<5} EENS {r.eens_kwh:.4f} kWh   control quality {r.mean_control_quality:.3f}")

    print("\n  it is now a first-class component:")
    print("   ", quam.describe_attack("sensor_dropout")["summary"])
    save(args, "custom_attack.json", rows)
