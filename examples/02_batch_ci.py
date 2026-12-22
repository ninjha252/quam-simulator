# SPDX-License-Identifier: BSD-3-Clause
"""Estimate mean EENS and a 95% confidence interval across seeds. Standard library only."""

import quam
from _support import arguments, save


def main():
    args = arguments(__doc__)
    seeds = [args.seed + i for i in range(4)]
    batch = quam.run_batch({"name": "batch", "horizon_s": 4}, seeds, metrics=["eens_kwh"])
    stats = batch.metrics["eens_kwh"]
    save(args, "batch.json", {"seeds": seeds, "raw_eens_kwh": batch.raw["eens_kwh"],
                              "eens_kwh": stats.as_dict()})
    print(f"batch: n={stats.n} mean={stats.mean:.6f} kWh 95% CI=[{stats.ci_low:.6f}, {stats.ci_high:.6f}] ({stats.ci_method})")


if __name__ == "__main__":
    main()
