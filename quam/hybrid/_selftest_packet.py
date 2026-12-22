"""Codec acceptance checks for BUILD_PLAN D1 and D3."""
from __future__ import annotations

import base64
import json
import xml.etree.ElementTree as ET

from quam.hybrid.packet import (IntegrityError, QuantumFrame, ReplayError,
                                ReplayGuard, TestSealer, decode, encode)
from quam.hybrid.types import Mode, iter_leaf_paths


NS = "urn:ieee:std:2030.5:ns"
QN = "urn:quam:hybrid:1"


def _path(root: str, leaf: str) -> str:
    return f"/{root}[1]/{leaf}[1]"


def _encode(xml: str, labels: dict, *, txn_id: str = "mgcc:txn-1",
            counter: int = 1, seed: int = 41):
    return encode(xml, labels, method="POST", target="/sep/resource",
                  host="mgcc.example", txn_id=txn_id, counter=counter,
                  sealer=TestSealer(b"seal-test-key"), mac_key=b"mac-test-key",
                  seed=seed)


def _decode(packet, replay=None, *, frame_override=None):
    return decode(packet.http_bytes(),
                  packet.quantum_frames if frame_override is None else frame_override,
                  packet.quantum_payloads, sealer=TestSealer(b"seal-test-key"),
                  mac_key=b"mac-test-key", replay=replay or ReplayGuard())


def _alter_envelope(packet, change):
    root = ET.fromstring(packet.envelope)
    change(root)
    body = ET.tostring(root, encoding="utf-8")
    head = packet.http_bytes().split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    lines = [b"Content-Length: " + str(len(body)).encode() if
             line.startswith(b"Content-Length: ") else line for line in lines]
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def _reject(http_bytes, frames, payloads):
    try:
        decode(http_bytes, frames, payloads, sealer=TestSealer(b"seal-test-key"),
               mac_key=b"mac-test-key", replay=ReplayGuard())
    except IntegrityError:
        return
    raise AssertionError("tampered packet was accepted")


def main() -> int:
    samples = [
        (f'<TextMessage xmlns="{NS}"><textMessage>Dispatch crew to feeder 7 at 06:30.</textMessage>'
         '<originator>Control Center West</originator></TextMessage>',
         {_path("TextMessage", "textMessage"): Mode.M5,
          _path("TextMessage", "originator"): Mode.M1}),
        (f'<DERControl xmlns="{NS}"><mRID>00000000000000000000000000000001</mRID>'
         '<description>Limit inverter output for site Cedar.</description>'
         '<opModTargetW>4750</opModTargetW></DERControl>',
         {_path("DERControl", "description"): Mode.M3,
          _path("DERControl", "opModTargetW"): Mode.M4}),
        (f'<CustomerAccount xmlns="{NS}"><customerAccount>ACC-82931-LOCK</customerAccount>'
         '<customerName>Amara Li North District</customerName></CustomerAccount>',
         {_path("CustomerAccount", "customerAccount"): Mode.M4,
          _path("CustomerAccount", "customerName"): Mode.M1}),
    ]
    packets = []
    for index, (xml, labels) in enumerate(samples):
        packet = _encode(xml, labels, txn_id=f"mgcc:txn-{index}")
        packets.append(packet)
        decoded = _decode(packet)
        assert ET.canonicalize(decoded.xml) == ET.canonicalize(xml)
        assert decoded.modes == {path: labels.get(path, Mode.M0) for path, _ in
                                 iter_leaf_paths(ET.fromstring(xml))}
        for path, mode in labels.items():
            if mode is Mode.M0:
                continue
            name = path.split("/")[-1].split("[")[0]
            plaintext = ET.fromstring(xml).find(f"{{{NS}}}{name}").text.encode()
            assert plaintext not in packet.http_bytes()
            if mode is Mode.M5:
                for frame in packet.quantum_frames.values():
                    assert plaintext not in frame.to_bytes()
        sizes = packet.sizes()
        assert sizes["http_header_bytes"] + sizes["body_bytes"] == len(packet.http_bytes())
        assert sizes["body_bytes"] == len(packet.envelope)
        assert sizes["descriptor_bytes"] == len(packet.descriptor_bytes)
        sealed_section = ET.fromstring(packet.envelope).find(f"{{{QN}}}sealed")
        assert sizes["sealed_bytes"] == sum(
            len(base64.b64decode(item.text)) for item in sealed_section)
        expected_bytes_by_mode = {mode: 0 for mode in Mode}
        for path, leaf in iter_leaf_paths(ET.fromstring(xml)):
            mode = labels.get(path, Mode.M0)
            expected_bytes_by_mode[mode] += len((leaf.text or "").encode("utf-8"))
        assert sizes["plaintext_bytes_by_mode"] == expected_bytes_by_mode
        assert sizes["quantum_states"] == sum(
            8 * len(payload) + packet.quantum_frames[segment_id].check_states
            for segment_id, payload in packet.quantum_payloads.items())
        head, body = packet.http_bytes().split(b"\r\n\r\n", 1)
        assert b"Content-Length: " + str(len(body)).encode() in head.split(b"\r\n")
        same = _encode(xml, labels, txn_id=f"mgcc:txn-{index}")
        assert same.http_bytes() == packet.http_bytes()
        assert {k: v.to_bytes() for k, v in same.quantum_frames.items()} == {
            k: v.to_bytes() for k, v in packet.quantum_frames.items()}

    first = packets[0]
    other_seed = _encode(samples[0][0], samples[0][1], seed=42)
    assert first.quantum_frames["s1"].prep_bases != other_seed.quantum_frames["s1"].prep_bases
    for frame in first.quantum_frames.values():
        assert QuantumFrame.from_bytes(frame.to_bytes()) == frame

    # A5: exercise each independent binding, including sealed item order.
    second = packets[1]
    sealed_tag = f"{{{QN}}}sealed"

    def swap(root):
        node = root.find(sealed_tag)
        node[:] = list(reversed(list(node)))

    def drop(root):
        node = root.find(sealed_tag)
        node.remove(node[0])

    def mode(root):
        node = root.find(f"{{{QN}}}descriptor")
        info = json.loads(base64.b64decode(node.text))
        info["segments"][0]["mode"] = "M4"
        node.text = base64.b64encode(json.dumps(info, sort_keys=True,
                                                separators=(",", ":")).encode()).decode()

    def flip(root):
        node = root.find(sealed_tag)[0]
        raw = bytearray(base64.b64decode(node.text))
        raw[20] ^= 1
        node.text = base64.b64encode(raw).decode()

    for change in (swap, drop, mode, flip):
        _reject(_alter_envelope(second, change), second.quantum_frames,
                second.quantum_payloads)
    same_mode_xml = (f'<TextMessage xmlns="{NS}"><textMessage>SecretAlpha</textMessage>'
                     '<originator>SecretBravo</originator></TextMessage>')
    same_mode = _encode(same_mode_xml, {
        _path("TextMessage", "textMessage"): Mode.M1,
        _path("TextMessage", "originator"): Mode.M1})

    def swap_contents(root):
        items = list(root.find(sealed_tag))
        items[0].text, items[1].text = items[1].text, items[0].text

    _reject(_alter_envelope(same_mode, swap_contents),
            same_mode.quantum_frames, same_mode.quantum_payloads)
    _reject(second.http_bytes().replace(b"/sep/resource", b"/sep/altered", 1),
            second.quantum_frames, second.quantum_payloads)
    _reject(first.http_bytes(), other_seed.quantum_frames, first.quantum_payloads)

    guard = ReplayGuard()
    _decode(first, guard)
    try:
        _decode(first, guard)
    except ReplayError:
        pass
    else:
        raise AssertionError("replay was accepted")
    higher = _encode(samples[0][0], samples[0][1], counter=2)
    _decode(higher, guard)

    try:
        _encode(samples[0][0], {"/TextMessage[1]/missing[1]": Mode.M1})
    except KeyError:
        pass
    else:
        raise AssertionError("unknown label was accepted")
    plain = _encode(samples[0][0], {})
    envelope = ET.fromstring(plain.envelope)
    assert not envelope.findall(f".//{{{QN}}}seg")
    assert len(envelope.find(sealed_tag)) == 0
    assert not plain.quantum_frames and not plain.quantum_payloads
    assert ET.canonicalize(_decode(plain).xml) == ET.canonicalize(samples[0][0])

    print("PACKET SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
