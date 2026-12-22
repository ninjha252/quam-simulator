#!/usr/bin/env python3
"""QuAM A5 companion -- regenerate a LARGER flood capture (control experiment).

The shipped `quam_attacks_all.pcap` carries only a few packets per flood (a
teachable subset). To show that Suricata's MISS on the SIPROTEC UDP/50000 flood
is STRUCTURAL (no matching signature) rather than a small-sample artifact, this
drives the same, unmodified attack over a longer window via the sanctioned
capture API (`quam.threats.wire.write_scenario_pcap`) -- it modifies NO attack or
comms source, it only runs the scenario -- and emits a ~112-packet UDP/50000
flood. Running that capture back through run_ids.py's Suricata config still
produces zero alerts (documented).

Requires the full QuAM stack (numpy/pandapower), so run it with that environment's Python:

    python3 quam/paper/ids/gen_bigflood.py /tmp/bigflood.pcap

Then:

    suricata -r /tmp/bigflood.pcap -S <ET Open + local.rules> -l /tmp/bf_out \
        --set stream.midstream=true --set vars.address-groups.HOME_NET=[10.0.0.0/8]
    cat /tmp/bf_out/fast.log        # -> empty: the 112-packet flood raises no alert

This is a scratch/control artifact; do not commit the generated pcap.
"""
from __future__ import annotations

import sys


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: gen_bigflood.py <out.pcap>", file=sys.stderr)
        return 2
    from quam.threats import wire

    overrides = {
        "name": "industroyer_bigflood",
        "horizon_s": 30.0,
        "n_microgrids": 3,
        "coordination": "centralized",
        "params": {
            "power_backend": "analytic",
            # SIPROTEC-style relay flood (CVE-2015-5374 mechanism), UDP/50000,
            # over a long window so many ticks each contribute captured packets.
            "industroyer": {
                "mode": "siprotec_flood",
                "start_s": 1.0,
                "end_s": 28.0,
                "flood_msgs_per_tick": 200,
            },
        },
    }
    manifest = wire.write_scenario_pcap(overrides, sys.argv[1])
    print("MANIFEST:", manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
