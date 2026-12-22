"""The full regression gate, behind ``--run-regression`` (it takes several minutes)."""
from __future__ import annotations

import pytest


@pytest.mark.slow
def test_full_regression(request: pytest.FixtureRequest) -> None:
    if not request.config.getoption("--run-regression"):
        pytest.skip("pass --run-regression to run the full gate (several minutes)")
    from quam.scenarios.regression import main

    assert main() == 0
