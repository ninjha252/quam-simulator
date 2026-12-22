# SPDX-License-Identifier: BSD-3-Clause
"""Four short studies through the public simulation API. Standard library only."""

import quam
from _support import arguments, save


class Ramp(quam.Provider):
    """Record a simple frequency ramp in a custom provider chain."""

    name = "ramp"

    def setup(self, scenario, rng):
        self.count = 0

    def step(self, world):
        self.count += 1
        world.grid.frequency_hz = 60.0 - 0.02 * self.count


def main():
    args = arguments(__doc__)
    base = quam.Scenario(name="small_studies", seed=args.seed, horizon_s=6,
                         n_microgrids=3)
    key = {}
    for qber in (0.01, 0.06):
        result = base.with_quantum("analytic", base_qber=qber).run()
        key[str(qber)] = result.mean_key_rate_bps
        print(f"QBER={qber:.2f} key={result.mean_key_rate_bps:.2f} bps")

    dynamics = base.with_dynamics().run()
    print(f"frequency mean={dynamics.mean_freq_hz:.4f} Hz")

    signed = (base.with_attack("spoof", controller="mg1", victim="mg2",
                               start_s=1, rate_per_s=1)
              .with_defense("qds").run())
    print(f"QDS forged_blocked={signed.defense_kpis.get('attack_blocked_count', 0)}")

    trace = []
    quam.Orchestrator(quam.ScenarioConfig(seed=args.seed, horizon_s=4), [Ramp()],
                      on_step=lambda world: trace.append(round(world.grid.frequency_hz, 3))).run()
    print(f"custom provider frequency={trace}")
    save(args, "small_experiment.json", {"key_rate_bps": key,
                                          "frequency_mean_hz": dynamics.mean_freq_hz,
                                          "forged_blocked": signed.defense_kpis.get("attack_blocked_count", 0),
                                          "custom_trace_hz": trace})


if __name__ == "__main__":
    main()
