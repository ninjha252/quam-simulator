# SPDX-License-Identifier: BSD-3-Clause
"""Compare queueing and loss under a short packet flood. Standard library only.

The ns3 backend is an in-process model informed by ns-3, not a live ns-3 link.
"""

import quam
from _support import arguments, save


def main():
    args = arguments(__doc__)
    base = quam.Scenario(name="comms", seed=args.seed, horizon_s=6, n_microgrids=3)
    rows = {}
    for label, scenario in (("layered", base.with_comms("layered")),
                            ("ns3", base.with_comms("ns3")),
                            ("ns3_flood", base.with_comms("ns3").with_attack(
                                "protocol_flood", start_s=1, msgs_per_pair=20))):
        stats = scenario.run().comms_stats
        rows[label] = stats
        print(f"{label}: on_time={stats.get('delivered_on_time', 0)} late={stats.get('delivered_late', 0)} loss={stats.get('dropped_loss', 0)} queue_ms={stats.get('mean_queue_delay_ms', 0):.3f}")
    save(args, "comms.json", rows)


if __name__ == "__main__":
    main()
