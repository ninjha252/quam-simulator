# SPDX-License-Identifier: BSD-3-Clause
"""An executable QKD protocol imported by the optional SeQUeNCe worker.

Requires numpy and the SeQUeNCe worker environment when build_spec is called.

This is the module the protocol extension imports inside the simulator
venv (Python 3.12, where ``sequence`` and the worker's ``pm_protocol`` live). It is
NOT imported by the main QuAM process; the runner
(``examples/register_and_run_qkd_protocol.py``) only references it by name + path,
and the worker imports it via ``{"kind": "import", ...}`` (see that runner).

The protocol here is a genuine B92 *variant*: Bennett-1992 B92 sends the two
non-orthogonal states |0> and |+>; this one swaps the second state for |->
(i.e. |0> and |->). It is a real prepare-and-measure protocol -- two non-orthogonal
states really prepared, sent over the lossy fibre, measured, and sifted on the
anti-correlated (conclusive) click -- with an absolute sifting yield near 1/4, just
like standard B92. It exists to show that a user can express THEIR OWN executable
protocol as a ``PrepareMeasureSpec`` and have it run for real on the substrate.

The worker expects a zero-argument ``build_spec()`` (the
default ``attr``) that returns a ``pm_protocol.PrepareMeasureSpec``. Draw only from
numpy's legacy-global stream for the basis/symbol lists (never reseed, never a bare
``default_rng()``); only the alphabet LENGTH matters, relabelling symbols is free.
"""
from __future__ import annotations


def build_spec() -> PrepareMeasureSpec:
    import numpy
    from pm_protocol import PrepareMeasureSpec
    from sequence.utils.encoding import polarization
    bases = polarization["bases"]
    # basis index doubles as Alice's raw key bit: 0 -> |0>, 1 -> |->.
    z0 = bases[0][0]      # |0>  (Z-basis, symbol 0)
    xminus = bases[1][1]  # |->  (X-basis, symbol 1)
    state_table = {
        (0, 0): z0,       # raw bit 0 -> |0>
        (1, 0): xminus,   # raw bit 1 -> |->
    }

    def draw_preparation(num_pulses: int):
        # ONE legacy-global draw: Alice's raw bit == which of the two states
        # (symbol fixed at 0). Same single-draw shape as the built-in B92 spec.
        raw = numpy.random.choice([0, 1], num_pulses)
        symbols = numpy.zeros(num_pulses, dtype=int)
        return raw, symbols

    def announce(basis: int, symbol: int) -> int:
        # B92-family: no basis is leaked; Bob sifts from his own conclusive click.
        return 0

    def sift_bob(announcement: int, bob_basis: int, outcome: int):
        # Conclusive (anti-correlated) click rules out one of Alice's two states:
        #   Bob Z, |1> click (outcome 1): impossible for |0> -> Alice sent |-> -> bit 1.
        #   Bob X, |+> click (outcome 0): impossible for |-> -> Alice sent |0> -> bit 0.
        if int(bob_basis) == 0 and int(outcome) == 1:
            return 1
        if int(bob_basis) == 1 and int(outcome) == 0:
            return 0
        return None

    def sift_alice(basis: int, symbol: int) -> int:
        return int(basis)   # raw bit == state == basis index

    return PrepareMeasureSpec(
        name="toy_b92_variant",
        prep_bases=[0, 1], prep_symbols=[0], meas_bases=[0, 1],
        state_table=state_table,
        announce=announce, sift_bob=sift_bob, sift_alice=sift_alice,
        draw_preparation=draw_preparation,
    )


if __name__ == "__main__":
    from _support import arguments, save

    args = arguments(__doc__)
    save(args, "toy_protocol.json", {"protocol": "toy_b92_variant",
                                     "seed": args.seed,
                                     "worker_required_to_execute": True})
    print("toy_b92_variant: protocol definition ready; execution requires the SeQUeNCe worker")
