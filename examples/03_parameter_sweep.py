# SPDX-License-Identifier: BSD-3-Clause
"""Sweep channel error and observe key supply. Standard library only."""

import quam
from _support import arguments, save


def main():
    args = arguments(__doc__)
    rows = []
    base = quam.Scenario(name="qber_sweep", seed=args.seed, horizon_s=4)
    for qber in (0.01, 0.04, 0.08):
        result = base.with_quantum("analytic", base_qber=qber).run()
        row = {"base_qber": qber, "observed_qber": result.mean_qber,
               "key_rate_bps": result.mean_key_rate_bps}
        rows.append(row)
        print(f"QBER input={qber:.2f} observed={result.mean_qber:.4f} key={result.mean_key_rate_bps:.2f} bps")
    save(args, "sweep.json", rows)


if __name__ == "__main__":
    main()
