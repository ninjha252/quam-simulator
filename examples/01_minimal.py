# SPDX-License-Identifier: BSD-3-Clause
"""Run a minimal analytic scenario and read a Result. Standard library only."""

import quam
from _support import arguments, save


def main():
    args = arguments(__doc__)
    result = quam.Scenario(name="minimal", seed=args.seed, horizon_s=4).run()
    save(args, "minimal.json", result.to_dict())
    print(f"minimal: ticks={result['n_ticks']} EENS={result.eens_kwh:.6f} kWh served={result.served_kwh:.6f} kWh")


if __name__ == "__main__":
    main()
