# SPDX-License-Identifier: BSD-3-Clause
"""Compare modeled PQC baseline accounting with QKD-backed QDS. Standard library only."""

import quam
from _support import arguments, save


def main():
    args = arguments(__doc__)
    base = (quam.Scenario(name="auth_baselines", seed=args.seed, horizon_s=8, n_microgrids=3)
            .with_attack("spoof", controller="mg1", victim="mg2", start_s=1,
                         rate_per_s=1, key_compromise="all_long_term"))
    rows = {}
    for label, scenario in (("pqc", base.with_defense("pqc")),
                            ("qds", base.with_defense("qds"))):
        result = scenario.run()
        rows[label] = {"eens_kwh": result.eens_kwh,
                       "false_allow_rate": result.false_allow_rate,
                       "mean_key_rate_bps": result.mean_key_rate_bps,
                       "pqc_stats": result.stats("pqc"),
                       "defense_kpis": result.defense_kpis}
        print(f"{label}: EENS={result.eens_kwh:.6f} kWh false_allow={result.false_allow_rate} key={result.mean_key_rate_bps:.2f} bps pqc_secret_bits={result.stats('pqc').get('total_established_secret_bits', 0)}")
    save(args, "pqc_vs_qkd.json", rows)


if __name__ == "__main__":
    main()
