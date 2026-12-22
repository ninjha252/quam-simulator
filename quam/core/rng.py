"""Deterministic, independent RNG streams derived from a single scenario seed."""
from __future__ import annotations

import hashlib
import random


def derive_rng(seed: int, stream: str) -> random.Random:
    """Return an independent :class:`random.Random` for a named stream.

    Independent streams (one per provider) keep results reproducible and
    decoupled: changing one domain's draw count does not perturb another's.
    """
    digest = hashlib.sha256(f"{seed}:{stream}".encode("utf-8")).hexdigest()
    return random.Random(int(digest[:16], 16))
