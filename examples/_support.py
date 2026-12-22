# SPDX-License-Identifier: BSD-3-Clause
"""Small command-line and output helpers for the standalone examples."""

import argparse
import json
import math
from pathlib import Path
import tempfile


def arguments(description, *, config=False):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--out", type=Path, help="output directory (default: a temporary directory)")
    parser.add_argument("--seed", type=int, default=7, help="fixed simulation seed")
    if config:
        parser.add_argument("--config", type=Path, help="scenario JSON file")
    return parser.parse_args()


def save(args, filename, data):
    def safe(value):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        if isinstance(value, dict):
            return {key: safe(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [safe(item) for item in value]
        return value

    directory = args.out or Path(tempfile.mkdtemp(prefix="quam-example-"))
    directory.mkdir(parents=True, exist_ok=True)
    (directory / filename).write_text(json.dumps(safe(data), indent=2, sort_keys=True,
                                             default=str, allow_nan=False) + "\n")
