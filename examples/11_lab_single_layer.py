# SPDX-License-Identifier: BSD-3-Clause
"""Single-layer experiments with quam.lab: chain, QKD supply, MAC, and frequency response.

Every lab submodule runs here with small inputs and no external tools.
"""

import random

from quam.core.interfaces import Provider
import quam.lab as lab
from _support import arguments, save


class Ramp(Provider):
    """A tiny provider that lowers grid frequency by a seeded step each tick."""

    name = "ramp"

    def setup(self, scenario, rng):
        self.step_hz = 0.01 * (1 + rng.randint(0, 3))
        self.k = 0

    def step(self, world):
        self.k += 1
        world.grid.frequency_hz = 60.0 - self.step_hz * self.k


def main():
    args = arguments(__doc__)

    # chain.py: a bare orchestrator around one provider.
    _, trace = lab.run_chain([Ramp()], horizon_s=5.0, seed=args.seed,
                             record=lambda w: round(w.grid.frequency_hz, 4))
    print(f"chain: {len(trace)} ticks, final frequency {trace[-1]:.2f} Hz")

    # qkd.py: key yield per protocol at one QBER, and one protocol's QBER scan.
    table = lab.protocol_comparison(qber=0.03)
    best = table[0]
    print(f"qkd: {len(table)} protocols at QBER 0.03, best {best['protocol']} "
          f"r={best['secret_fraction']:.4f}; bb84 abort at {lab.abort_qber('bb84'):.3f}")
    scan = lab.qber_scan("bb84", [0.0, 0.03, 0.06, 0.09, 0.12])
    print("qkd scan: " + ", ".join(f"{p['qber']:.2f}->{p['secret_fraction']:.3f}" for p in scan))

    # mac.py: a keyed channel and an empirical forgery trial with a small tag.
    chan = lab.MacChannel(n_bits=32, seed=args.seed)
    otp = bytes(random.Random(args.seed).getrandbits(8) for _ in range(4))
    message = b"open breaker 1"
    tag = chan.tag(message, otp)
    genuine = chan.verify(message, tag, otp)
    altered = chan.verify(b"open breaker 2", tag, otp)
    forgery = lab.forgery_trial(n_bits=8, trials=500, seed=args.seed)
    print(f"mac: genuine={genuine} altered={altered} key_bits_used={chan.key_bits_used}; "
          f"forgeries {forgery['forgeries']}/{forgery['trials']} "
          f"(bound {forgery['bound_2_pow_minus_n']:.4f})")

    # transient.py: the same 100 kW generation loss with and without an SMR.
    response = {}
    for label, kwargs in (("grid_only", {}), ("with_smr", {"smr_kw": 500.0})):
        out = lab.frequency_response(gen_loss_kw=100.0, horizon_s=20.0, **kwargs)
        response[label] = {"nadir_hz": out["stats"]["nadir_hz"],
                           "rocof_hz_s": out["stats"]["rocof_hz_s"]}
        print(f"transient {label}: nadir={out['stats']['nadir_hz']:.2f} Hz "
              f"rocof={out['stats']['rocof_hz_s']:.2f} Hz/s")

    save(args, "lab_single_layer.json", {
        "seed": args.seed, "chain_trace": trace, "protocol_table": table,
        "qber_scan": scan,
        "mac": {"genuine": genuine, "altered": altered, "key_bits_used": chan.key_bits_used,
                "forgery": forgery},
        "transient": response,
    })


if __name__ == "__main__":
    main()
