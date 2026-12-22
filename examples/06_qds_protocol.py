# SPDX-License-Identifier: BSD-3-Clause
"""Run QDS command signing and inspect its decision ledger. Standard library only."""

import quam
from _support import arguments, save


def main():
    args = arguments(__doc__)
    result = (quam.Scenario(name="qds_commands", seed=args.seed, horizon_s=8, n_microgrids=3)
              .with_attack("spoof", controller="mg1", victim="mg2", start_s=1,
                           rate_per_s=1)
              .with_defense("qds").run())
    kpis = result.defense_kpis
    save(args, "qds.json", {"defense_kpis": kpis, "mean_key_rate_bps": result.mean_key_rate_bps})
    print(f"QDS: actions={kpis.get('n_action_msgs', 0)} forged_blocked={kpis.get('attack_blocked_count', 0)} key={result.mean_key_rate_bps:.2f} bps")


if __name__ == "__main__":
    main()
