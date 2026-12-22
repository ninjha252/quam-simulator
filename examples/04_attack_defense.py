# SPDX-License-Identifier: BSD-3-Clause
"""Compare a forged priority action with and without QDS. Standard library only."""

import quam
from _support import arguments, save


def main():
    args = arguments(__doc__)
    attack = (quam.Scenario(name="forged_command", seed=args.seed, horizon_s=8, n_microgrids=3)
              .with_attack("spoof", controller="mg1", victim="mg2", start_s=1,
                           rate_per_s=1))
    rows = {}
    for label, scenario in (("attack_only", attack), ("qds", attack.with_defense("qds"))):
        result = scenario.run()
        rows[label] = {"eens_kwh": result.eens_kwh,
                       "false_allow_rate": result.false_allow_rate,
                       "defense_kpis": result.defense_kpis}
        print(f"{label}: EENS={result.eens_kwh:.6f} kWh false_allow={result.false_allow_rate}")
    save(args, "attack_defense.json", rows)


if __name__ == "__main__":
    main()
