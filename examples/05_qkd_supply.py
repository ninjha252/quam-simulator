# SPDX-License-Identifier: BSD-3-Clause
"""Compare QKD protocol supply and measured QBER. Standard library only."""

import quam
from _support import arguments, save


def main():
    args = arguments(__doc__)
    rows = []
    for protocol in ("bb84", "six_state", "b92"):
        result = (quam.Scenario(name=protocol, seed=args.seed, horizon_s=4)
                  .with_quantum("analytic", protocol=protocol, base_qber=0.03).run())
        row = {"protocol": protocol, "qber": result.mean_qber,
               "key_rate_bps": result.mean_key_rate_bps}
        rows.append(row)
        print(f"{protocol}: QBER={result.mean_qber:.4f} key={result.mean_key_rate_bps:.2f} bps")
    save(args, "qkd_supply.json", rows)


if __name__ == "__main__":
    main()
