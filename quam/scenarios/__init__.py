"""Integration scenarios: wire all providers through the orchestrator.

``runner.run_scenario`` builds the canonical provider chain
(quantum -> comms -> threat -> power -> defense, with a per-tick bus reset in
front) and returns an aggregate metrics summary. ``regression`` asserts the
end-to-end properties of the core integration loop.
"""
from .runner import run_scenario, DEFAULTS

__all__ = ["run_scenario", "DEFAULTS"]
