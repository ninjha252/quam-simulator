"""Pytest configuration for QuAM.

The canonical gate is still ``python3 -m quam.scenarios.regression`` — it is what
every stage report cites and what the paper's reproducibility claim rests on. These
tests are a convenience wrapper so ``pytest`` works for people who expect it, and so
CI can run a fast subset. They call exactly the same self-test entry points.
"""
from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "slow: full-chain runs; deselect with -m 'not slow'")


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--run-regression", action="store_true", default=False,
                     help="also run the full regression gate (several minutes)")


def pytest_collection_modifyitems(config: pytest.Config, items) -> None:
    """Keep marked long runs opt-in while preserving explicit marker selection."""
    if config.getoption("--run-regression") or config.getoption("markexpr"):
        return
    opt_in = pytest.mark.skip(reason="slow or external test: select explicitly with -m")
    for item in items:
        if item.get_closest_marker("slow") or item.get_closest_marker("external"):
            item.add_marker(opt_in)
