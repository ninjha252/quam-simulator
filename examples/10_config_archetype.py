# SPDX-License-Identifier: BSD-3-Clause
"""Run a microgrid scenario from a JSON archetype. Standard library only."""

import json
from pathlib import Path
import quam
from _support import arguments, save


def main():
    args = arguments(__doc__, config=True)
    config = args.config or Path(__file__).with_name("configs") / "campus.json"
    scenario = quam.Scenario.from_dict(json.loads(config.read_text())).with_(seed=args.seed)
    result = scenario.run()
    save(args, "archetype.json", result.to_dict())
    print(f"{result.name}: microgrids={scenario.fields.get('n_microgrids')} EENS={result.eens_kwh:.6f} kWh backend={result.backend}")


if __name__ == "__main__":
    main()
