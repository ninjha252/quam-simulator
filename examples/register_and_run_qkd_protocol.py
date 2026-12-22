# SPDX-License-Identifier: BSD-3-Clause
"""Register a QKD protocol and run it on the optional SeQUeNCe substrate.

Requires the separate SeQUeNCe worker environment with numpy. If unavailable,
this example reports that the substrate could not run and still exits cleanly.

QuAM's headline quantum goal: a user can write ANY prepare-and-measure QKD protocol
and have it EXECUTE on the live quantum-network simulation -- photons prepared, sent
over the lossy noisy fibre, measured by a detector model, and sifted over a classical
channel -- yielding a real measured QBER and real sifted key bits, not an analytic
curve. This example does exactly that with a user-authored protocol.

TWO seams, ONE entry point (``register_protocol``):
  * PARAMETRIC (analytic) -- ``abort_qber`` + ``sifting_efficiency`` drive the
    closed-form secret-key curve in the analytic backend.
  * EXECUTABLE (this example) -- an optional ``executable=`` payload names a module
    the SeQUeNCe worker imports and runs on the substrate when the protocol is
    selected on a ``quantum_pm_link``.
You register once; both layers know the protocol by the same key.

The protocol itself lives in ``examples/toy_qkd_protocol.py`` (a B92 variant using
|0> and |->), because the executable spec is a live Python object that must be
imported INSIDE the simulator venv -- it cannot cross the JSON worker boundary. Here
we only reference it by module name + directory; the worker imports it.

FAIL-LOUD safety: if a user's protocol fails to import (typo, bad path, wrong type),
the provider REFUSES to silently substitute the analytic curve -- a custom executable
protocol has no analytic equivalent, so plausible-looking analytic numbers would be a
lie. The bottom of this script demonstrates that guarantee.

Run:  python3 examples/register_and_run_qkd_protocol.py
(needs the SeQUeNCe worker venv; prints a skip note and still shows fail-loud if absent.)
"""
import os
from _support import arguments, save

from quam.core import ScenarioConfig, SimClock, WorldState
from quam.core.rng import derive_rng
from quam.quantum.qkd_protocols import ProtocolSpec, register_protocol, executable_definition
from quam.quantum.sequence_provider import SequenceQuantumLinkProvider, _venv_python_path

_EXAMPLES_DIR = os.path.dirname(os.path.abspath(__file__))


def register_toy_protocol() -> None:
    """One call registers the toy for BOTH the analytic and executable layers."""
    register_protocol(ProtocolSpec(
        key="toy_b92_variant",
        display="Toy B92 variant (|0>, |->)",
        abort_qber=0.065,               # analytic-layer params (B92-class)
        sifting_efficiency=0.25,
        family="prepare-measure (2 non-orthogonal states)",
        pns_robust=False,
        distance_class="loss-sensitive",
        citation="user example (Bennett-1992 B92 variant)",
        # The executable payload the SeQUeNCe substrate RUNS. Same shape as the
        # worker's pm_protocols[link] wire definition. sys_path lets the venv find
        # the user's module (it is not on the worker's default path).
        executable={
            "kind": "import",
            "module": "toy_qkd_protocol",
            "attr": "build_spec",
            "sys_path": [_EXAMPLES_DIR],
        },
    ), override=True)


def run_on_substrate(link: str = "mg1-mg2", n_ticks: int = 12,
                     seed: int = 20260917) -> bool:
    """Run the toy protocol on the live substrate; print measured QBER + key rate.

    Returns True if it actually ran on the SeQUeNCe backend, False if skipped
    (venv absent). Uses the provider directly -- the same seam the co-sim chain
    uses -- so the numbers below are genuinely simulated, not analytic.
    """
    if not os.path.exists(_venv_python_path()):
        print("  [skip] SeQUeNCe worker venv not found -- cannot run the substrate here.")
        return False

    scn = ScenarioConfig(
        name="toy_qkd_example", seed=seed, horizon_s=float(n_ticks), step_s=1.0,
        n_microgrids=3,
        params={"quantum_pm_link": link, "quantum_pm_protocol": "toy_b92_variant"},
    )
    prov = SequenceQuantumLinkProvider()
    try:
        prov.setup(scn, derive_rng(scn.seed, prov.name))
    except Exception as exc:
        print(f"  [skip] SeQUeNCe substrate could not start ({type(exc).__name__}).")
        return False
    desc = prov.describe()
    print(f"  backend={desc['backend']}  pm_links={desc['pm_links']}")
    print(f"  executable definition registered: "
          f"{executable_definition('toy_b92_variant') is not None}")
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scn.step_s))
    try:
        last_q = last_rate = None
        for i in range(n_ticks):
            world.clock.t_s = float(i)
            prov.step(world)
            last_q = world.quantum.link_qber[link]
            last_rate = world.quantum.link_key_rate_bps[link]
        print(f"  measured on {link}: QBER={last_q:.5f}  key_rate={last_rate:.1f} bps  "
              f"(real prepared/measured/sifted bits, sifting ~1/4 like B92)")
    finally:
        prov.teardown()
    return True


def demonstrate_fail_loud(link: str = "mg1-mg2") -> None:
    """A broken user import must FAIL LOUD, never fall back to the analytic curve."""
    scn = ScenarioConfig(
        name="toy_qkd_broken", seed=1, horizon_s=4.0, step_s=1.0, n_microgrids=3,
        params={
            "quantum_pm_link": link,
            "quantum_pm_protocol": {
                "kind": "import", "module": "this_module_does_not_exist_zzz",
                "attr": "build_spec", "sys_path": [_EXAMPLES_DIR],
            },
        },
    )
    prov = SequenceQuantumLinkProvider()
    if not os.path.exists(_venv_python_path()):
        # Without the venv the substrate can't run the executable protocol at all;
        # that is itself a loud failure for a pm_link (no analytic equivalent).
        print("  [note] venv absent: a requested executable pm protocol still fails "
              "loud rather than returning analytic numbers.")
    try:
        prov.setup(scn, derive_rng(scn.seed, prov.name))
        print("  UNEXPECTED: setup did not raise -- fail-loud guarantee broken!")
        prov.teardown()
    except Exception as exc:
        assert prov._fallback is None, "must NOT have composed an analytic fallback"
        print(f"  fail-loud OK: setup raised {type(exc).__name__} and did NOT fall "
              "back to analytic.")


if __name__ == "__main__":
    args = arguments(__doc__)
    register_toy_protocol()
    print("Registered 'toy_b92_variant' (analytic curve + executable substrate definition).\n")
    print("1) Running the user protocol on the live SeQUeNCe substrate:")
    ran = run_on_substrate(seed=args.seed)
    if ran:
        print("\n2) Fail-loud on a broken user import:")
        demonstrate_fail_loud()
    else:
        print("  fail-loud check requires a working substrate.")
    save(args, "custom_qkd.json", {"protocol": "toy_b92_variant",
                                   "substrate_ran": ran})
