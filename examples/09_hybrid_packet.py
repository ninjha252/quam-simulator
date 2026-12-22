# SPDX-License-Identifier: BSD-3-Clause
"""Encode M1 to M5 on one modeled link and inspect per-mode costs.

Requires the optional cryptography package. M2 uses a modeled ML-KEM exchange;
M5 uses an asymptotic channel model, not physical quantum transmission.
"""

import importlib.util
import xml.etree.ElementTree as ET

from _support import arguments, save


def main():
    args = arguments(__doc__)
    if importlib.util.find_spec("cryptography") is None:
        print("Hybrid packet example requires the optional cryptography package.")
        return

    from quam.hybrid.modes import Level, LinkState, ModeSealer, QSDCChannel, Segment, resolve
    from quam.hybrid.packet import ReplayGuard, decode, encode
    from quam.hybrid.types import Mode

    modes = list(Mode)[1:]
    payloads = [f"value-{i}".encode() for i in range(1, 6)]
    link = LinkState.analytic(qber=0.0, seed=args.seed,
                              channel=QSDCChannel(saturation="flat", seed=args.seed))
    effective, events = resolve([Segment(value) for value in payloads],
                                [Level.L0] * len(modes), modes, link, "S")
    if effective != modes or events:
        raise RuntimeError(f"mode resolution changed: {events}")
    xml = "<root>" + "".join(f"<field>{value.decode()}</field>" for value in payloads) + "</root>"
    labels = {f"/root[1]/field[{i}]": mode for i, mode in enumerate(modes, 1)}
    packet = encode(xml, labels, method="POST", target="/demo", host="mgcc",
                    txn_id="demo:1", counter=1, sealer=ModeSealer(link),
                    mac_key=b"demo-mac-key", seed=args.seed)
    link.assert_consumed()
    decoded = decode(packet.http_bytes(), packet.quantum_frames,
                     packet.quantum_payloads, sealer=ModeSealer(link),
                     mac_key=b"demo-mac-key", replay=ReplayGuard())
    if ET.canonicalize(decoded.xml) != ET.canonicalize(xml):
        raise RuntimeError("packet round trip failed")
    link.ledger.packet(packet)
    costs = link.ledger.to_dict()
    save(args, "hybrid.json", {"mode_order": [mode.value for mode in modes],
                               "costs": costs, "sizes": packet.sizes()})
    for mode in modes:
        row = costs["per_mode"][mode.value]
        print(f"{mode.value}: QKD={row.get('qkd_pool_bits', 0)} bits incremental_wire={row.get('wire_bytes', 0)} bytes quantum={row.get('qubits_sent', 0)} states")
    print(f"shared HTTP/TLS wire={costs['per_mode']['M0']['wire_bytes']} bytes")


if __name__ == "__main__":
    main()
