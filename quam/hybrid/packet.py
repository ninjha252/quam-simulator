"""HTTP and quantum-frame binding for BUILD_PLAN D1 and D3.

Cryptography is injected through Sealer. TestSealer is only a deterministic test stand-in.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import re
import threading
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Protocol, Tuple

from quam.hybrid.types import Mode, iter_leaf_paths, local_name


QNS = "urn:quam:hybrid:1"
IEEE_NS = "urn:ieee:std:2030.5:ns"
CONTENT_TYPE = "application/vnd.quam.hybrid+xml"
ET.register_namespace("q", QNS)
ET.register_namespace("", IEEE_NS)


def _q(name: str) -> str:
    return f"{{{QNS}}}{name}"


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _body_hash(root: ET.Element) -> str:
    # Normalize namespace prefixes before binding the modified XML body.
    canonical = ET.canonicalize(ET.tostring(root, encoding="unicode"),
                                rewrite_prefixes=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _b64decode(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeError, ValueError) as exc:
        raise IntegrityError("invalid base64 data") from exc


class IntegrityError(ValueError):
    """The HTTP envelope, descriptor, or quantum binding is invalid."""


class ReplayError(IntegrityError):
    """The authenticated counter was already accepted for this source."""


class Sealer(Protocol):
    def seal(self, mode: Mode, plaintext: bytes, aad: bytes) -> bytes:
        ...

    def open(self, mode: Mode, sealed: bytes, aad: bytes) -> bytes:
        ...


class TestSealer:
    """Deterministic HMAC and SHA-256 stream test stand-in, not paper crypto.

    The deterministic nonce supports reproducible codec tests. Do not use this
    construction for transport security or as an implementation of M1 through M4.
    """

    def __init__(self, key: bytes) -> None:
        self.key = key

    def _stream(self, nonce: bytes, length: int) -> bytes:
        blocks = []
        for index in range((length + 31) // 32):
            blocks.append(hashlib.sha256(self.key + nonce +
                                         index.to_bytes(4, "big")).digest())
        return b"".join(blocks)[:length]

    def seal(self, mode: Mode, plaintext: bytes, aad: bytes) -> bytes:
        nonce = hmac.new(self.key, b"nonce\0" + mode.value.encode() + aad +
                         plaintext, hashlib.sha256).digest()[:16]
        ciphertext = bytes(a ^ b for a, b in zip(plaintext,
                                                  self._stream(nonce, len(plaintext))))
        tag = hmac.new(self.key, b"tag\0" + mode.value.encode() + aad +
                       nonce + ciphertext, hashlib.sha256).digest()
        return nonce + ciphertext + tag

    def open(self, mode: Mode, sealed: bytes, aad: bytes) -> bytes:
        if len(sealed) < 48:
            raise ValueError("sealed segment is too short")
        nonce, ciphertext, tag = sealed[:16], sealed[16:-32], sealed[-32:]
        expected = hmac.new(self.key, b"tag\0" + mode.value.encode() + aad +
                            nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("sealed segment authentication failed")
        return bytes(a ^ b for a, b in zip(ciphertext,
                                            self._stream(nonce, len(ciphertext))))


@dataclass(frozen=True)
class QuantumFrame:
    """M5 qubit-state metadata; the decoded message travels separately (D1)."""

    segment_id: str
    payload_bits: int
    check_states: Optional[int] = None
    prep_bases: str = ""
    seed: int = 0

    def __post_init__(self) -> None:
        if (not re.fullmatch(r"s[1-9][0-9]*", self.segment_id) or
                type(self.payload_bits) is not int or self.payload_bits < 0 or
                self.payload_bits % 8 != 0 or
                type(self.seed) is not int or self.seed < 0):
            raise ValueError("invalid quantum frame")
        if self.check_states is None:
            object.__setattr__(self, "check_states", max(32, self.payload_bits // 4))
        if type(self.check_states) is not int or self.check_states < 0:
            raise ValueError("invalid quantum frame")
        if self.prep_bases == "":
            rng = random.Random(self.seed)
            object.__setattr__(self, "prep_bases", "".join(
                rng.choice("ZX") for _ in range(self.n_states)))
        if (not isinstance(self.prep_bases, str) or
                len(self.prep_bases) != self.n_states or
                set(self.prep_bases) - {"Z", "X"}):
            raise ValueError("invalid quantum frame")

    @property
    def n_states(self) -> int:
        return self.payload_bits + self.check_states

    def to_bytes(self) -> bytes:
        return _json_bytes({"segment_id": self.segment_id,
                            "payload_bits": self.payload_bits,
                            "check_states": self.check_states,
                            "prep_bases": self.prep_bases,
                            "seed": self.seed})

    @classmethod
    def from_bytes(cls, data: bytes) -> "QuantumFrame":
        try:
            value = json.loads(data)
            if set(value) != {"segment_id", "payload_bits", "check_states",
                              "prep_bases", "seed"}:
                raise ValueError("invalid frame fields")
            frame = cls(**value)
            if frame.to_bytes() != data:
                raise ValueError("noncanonical quantum frame")
            return frame
        except (TypeError, KeyError, ValueError) as exc:
            raise ValueError("invalid quantum frame bytes") from exc


@dataclass
class HybridPacket:
    method: str
    target: str
    host: str
    envelope: bytes
    descriptor_bytes: bytes
    sealed_bytes: int
    plaintext_bytes_by_mode: Dict[Mode, int]
    quantum_frames: Dict[str, QuantumFrame] = field(default_factory=dict)
    quantum_payloads: Dict[str, bytes] = field(default_factory=dict)

    def http_bytes(self) -> bytes:
        header = (f"{self.method} {self.target} HTTP/1.1\r\n"
                  f"Host: {self.host}\r\n"
                  f"Content-Type: {CONTENT_TYPE}\r\n"
                  f"Content-Length: {len(self.envelope)}\r\n\r\n")
        return header.encode("ascii") + self.envelope

    def sizes(self) -> dict:
        frame = self.http_bytes()
        return {"http_header_bytes": len(frame) - len(self.envelope),
                "body_bytes": len(self.envelope),
                "descriptor_bytes": len(self.descriptor_bytes),
                "sealed_bytes": self.sealed_bytes,
                "plaintext_bytes_by_mode": dict(self.plaintext_bytes_by_mode),
                "quantum_states": sum(frame.n_states for frame in
                                      self.quantum_frames.values())}


@dataclass
class DecodedPacket:
    xml: str
    modes: Dict[str, Mode]
    txn_id: str
    counter: int
    method: str
    target: str
    host: str


class ReplayGuard:
    """Highest accepted counter per (HTTP host, transaction source)."""

    def __init__(self) -> None:
        self._highest: Dict[Tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def accept(self, host: str, txn_id: str, counter: int) -> None:
        # A transaction ID may be 'source:unique-id'; otherwise it is its own source.
        source = txn_id.split(":", 1)[0]
        with self._lock:
            key = (host, source)
            if counter <= self._highest.get(key, -1):
                raise ReplayError("counter was already accepted")
            self._highest[key] = counter


def _validate_http_token(value: str, name: str) -> None:
    if not value or any(ch in value for ch in "\r\n\t ") or not value.isascii():
        raise ValueError(f"invalid {name}")


def _quantum_mac(mac_key: bytes, segment_id: str, payload: bytes) -> str:
    return hmac.new(mac_key, b"quantum-payload\0" + segment_id.encode() +
                    b"\0" + payload, hashlib.sha256).hexdigest()


def _slot_aad(descriptor_bytes: bytes, segment_id: str) -> bytes:
    # The descriptor binds the packet; the ID binds a sealed value to its slot.
    return descriptor_bytes + b"\0slot:" + segment_id.encode("ascii")


def encode(xml: str, labels: Dict[str, Mode], *, method: str, target: str,
           host: str, txn_id: str, counter: int, sealer: Sealer,
           mac_key: bytes, seed: int) -> HybridPacket:
    """Split selected whole XML leaves into authenticated segments (D1, D3)."""
    for name, value in (("method", method), ("target", target), ("host", host),
                        ("txn_id", txn_id)):
        _validate_http_token(value, name)
    if type(counter) is not int or counter < 0:
        raise ValueError("counter must be a nonnegative integer")
    root = ET.fromstring(xml)
    leaves = list(iter_leaf_paths(root))
    unknown = set(labels) - {path for path, _ in leaves}
    if unknown:
        raise KeyError(next(iter(sorted(unknown))))

    rng = random.Random(seed)
    segments: List[dict] = []
    frames: Dict[str, QuantumFrame] = {}
    payloads: Dict[str, bytes] = {}
    texts: Dict[str, bytes] = {}
    mode_sizes = {mode: 0 for mode in Mode}
    for path, leaf in leaves:
        mode = Mode(labels.get(path, Mode.M0))
        plaintext = (leaf.text or "").encode("utf-8")
        mode_sizes[mode] += len(plaintext)
        if mode is Mode.M0:
            continue
        segment_id = f"s{len(segments) + 1}"
        info = {"id": segment_id, "path": path, "mode": mode.value,
                "length": len(plaintext)}
        if mode is Mode.M5:
            frame_seed = rng.getrandbits(128)
            n_checks = max(32, len(plaintext) * 8 // 4)
            frame = QuantumFrame(segment_id, len(plaintext) * 8, n_checks,
                                 seed=frame_seed)
            frames[segment_id] = frame
            payloads[segment_id] = plaintext
            info["frame_sha256"] = hashlib.sha256(frame.to_bytes()).hexdigest()
            info["payload_mac"] = _quantum_mac(mac_key, segment_id, plaintext)
        else:
            texts[segment_id] = plaintext
        leaf.text = None
        ET.SubElement(leaf, _q("seg"), {"id": segment_id})
        segments.append(info)

    descriptor = {"txn_id": txn_id, "counter": counter, "method": method,
                  "target": target, "host": host, "body_sha256": _body_hash(root),
                  "segments": segments}
    descriptor_bytes = _json_bytes(descriptor)
    descriptor_mac = hmac.new(mac_key, descriptor_bytes, hashlib.sha256).hexdigest()

    envelope = ET.Element(_q("hybrid"))
    desc_node = ET.SubElement(envelope, _q("descriptor"), {"mac": descriptor_mac})
    desc_node.text = base64.b64encode(descriptor_bytes).decode("ascii")
    ET.SubElement(envelope, _q("body")).append(root)
    sealed_node = ET.SubElement(envelope, _q("sealed"))
    n_sealed = 0
    for info in segments:
        if info["mode"] == Mode.M5.value:
            continue
        sealed = sealer.seal(Mode(info["mode"]), texts[info["id"]],
                             _slot_aad(descriptor_bytes, info["id"]))
        n_sealed += len(sealed)
        item = ET.SubElement(sealed_node, _q("item"), {"id": info["id"]})
        item.text = base64.b64encode(sealed).decode("ascii")
    return HybridPacket(method, target, host, ET.tostring(envelope, encoding="utf-8"),
                        descriptor_bytes, n_sealed, mode_sizes, frames, payloads)


def _parse_http(http_bytes: bytes) -> Tuple[str, str, str, bytes]:
    try:
        head, body = http_bytes.split(b"\r\n\r\n", 1)
        lines = head.decode("ascii").split("\r\n")
        request = lines[0].split(" ")
        if len(request) != 3 or request[2] != "HTTP/1.1":
            raise ValueError("invalid request line")
        method, target = request[:2]
        _validate_http_token(method, "method")
        _validate_http_token(target, "target")
        headers = {}
        for line in lines[1:]:
            name, value = line.split(": ", 1)
            key = name.lower()
            if key in headers:
                raise ValueError("duplicate HTTP header")
            headers[key] = value
        if set(headers) != {"host", "content-type", "content-length"}:
            raise ValueError("unexpected HTTP headers")
        _validate_http_token(headers["host"], "host")
        if headers["content-type"] != CONTENT_TYPE:
            raise ValueError("unexpected content type")
        length = headers["content-length"]
        if not length.isdecimal() or int(length) != len(body):
            raise ValueError("Content-Length mismatch")
        return method, target, headers["host"], body
    except (UnicodeError, ValueError) as exc:
        raise IntegrityError("invalid HTTP frame") from exc


def _placeholders(root: ET.Element) -> List[Tuple[str, str, ET.Element]]:
    found: List[Tuple[str, str, ET.Element]] = []

    def walk(el: ET.Element, path: str) -> None:
        children = list(el)
        if len(children) == 1 and children[0].tag == _q("seg"):
            seg = children[0]
            if (el.text not in (None, "") or seg.text not in (None, "") or
                    seg.tail not in (None, "") or set(seg.attrib) != {"id"}):
                raise IntegrityError("invalid segment placeholder")
            found.append((seg.get("id", ""), path, el))
            return
        counts: Dict[str, int] = {}
        for child in children:
            if child.tag == _q("seg"):
                raise IntegrityError("misplaced segment placeholder")
            name = local_name(child.tag)
            counts[name] = counts.get(name, 0) + 1
            walk(child, f"{path}/{name}[{counts[name]}]")

    walk(root, f"/{local_name(root.tag)}[1]")
    return found


def decode(http_bytes: bytes, quantum_frames: Dict[str, QuantumFrame],
           quantum_payloads: Dict[str, bytes], *, sealer: Sealer,
           mac_key: bytes, replay: ReplayGuard) -> DecodedPacket:
    """Validate the complete logical transaction before accepting its counter."""
    method, target, host, body = _parse_http(http_bytes)
    try:
        envelope = ET.fromstring(body)
        if envelope.tag != _q("hybrid"):
            raise IntegrityError("wrong envelope root")
        parts = list(envelope)
        if [part.tag for part in parts] != [_q("descriptor"), _q("body"),
                                            _q("sealed")]:
            raise IntegrityError("wrong envelope structure")
        desc_node, body_node, sealed_node = parts
        if set(desc_node.attrib) != {"mac"} or len(desc_node) or len(body_node) != 1:
            raise IntegrityError("invalid descriptor or body")
        if set(body_node.attrib) or set(sealed_node.attrib):
            raise IntegrityError("invalid envelope section")
        descriptor_bytes = _b64decode(desc_node.text or "")
        actual_mac = desc_node.get("mac", "")
        expected_mac = hmac.new(mac_key, descriptor_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(actual_mac, expected_mac):
            raise IntegrityError("descriptor MAC mismatch")
        descriptor = json.loads(descriptor_bytes)
        if descriptor_bytes != _json_bytes(descriptor):
            raise IntegrityError("noncanonical descriptor")
        if set(descriptor) != {"txn_id", "counter", "method", "target", "host",
                               "body_sha256", "segments"}:
            raise IntegrityError("invalid descriptor fields")
        if (descriptor["method"] != method or descriptor["target"] != target or
                descriptor["host"] != host or
                type(descriptor["counter"]) is not int or descriptor["counter"] < 0 or
                not isinstance(descriptor["txn_id"], str) or
                not descriptor["txn_id"] or
                not isinstance(descriptor["segments"], list)):
            raise IntegrityError("descriptor does not match HTTP frame")
        original_root = body_node[0]
        if descriptor["body_sha256"] != _body_hash(original_root):
            raise IntegrityError("body hash mismatch")
        placeholders = _placeholders(original_root)
        segments = descriptor["segments"]
        if len(placeholders) != len(segments):
            raise IntegrityError("segment count mismatch")
        sealed_nodes = list(sealed_node)
        expected_sealed_ids = []
        expected_quantum_ids = []
        for index, (info, (segment_id, path, leaf)) in enumerate(
                zip(segments, placeholders), 1):
            if not isinstance(info, dict):
                raise IntegrityError("invalid segment descriptor")
            mode = Mode(info.get("mode"))
            expected_fields = {"id", "path", "mode", "length"}
            if mode is Mode.M5:
                expected_fields |= {"frame_sha256", "payload_mac"}
            if (set(info) != expected_fields or mode is Mode.M0 or
                    info["id"] != f"s{index}" or info["id"] != segment_id or
                    info["path"] != path or type(info["length"]) is not int or
                    info["length"] < 0):
                raise IntegrityError("segment descriptor mismatch")
            if mode is Mode.M5:
                expected_quantum_ids.append(segment_id)
                frame = quantum_frames.get(segment_id)
                payload = quantum_payloads.get(segment_id)
                if not isinstance(frame, QuantumFrame) or not isinstance(payload, bytes):
                    raise IntegrityError("missing quantum segment")
                if (frame.segment_id != segment_id or
                        hashlib.sha256(frame.to_bytes()).hexdigest() !=
                        info["frame_sha256"] or
                        len(payload) != info["length"] or
                        frame.payload_bits != len(payload) * 8 or
                        not hmac.compare_digest(_quantum_mac(mac_key, segment_id, payload),
                                                info["payload_mac"])):
                    raise IntegrityError("quantum segment mismatch")
                plaintext = payload
            else:
                expected_sealed_ids.append(segment_id)
                # Sealed content is opened below after order and count checks.
                continue
            leaf.remove(leaf[0])
            leaf.text = plaintext.decode("utf-8")
        if set(quantum_frames) != set(expected_quantum_ids) or set(quantum_payloads) != set(expected_quantum_ids):
            raise IntegrityError("unexpected quantum segments")
        if ([node.get("id") for node in sealed_nodes] != expected_sealed_ids or
                any(node.tag != _q("item") or set(node.attrib) != {"id"} or len(node)
                    for node in sealed_nodes)):
            raise IntegrityError("sealed segment count or order mismatch")
        sealed_by_id = {node.get("id"): node for node in sealed_nodes}
        for info, (_, _, leaf) in zip(segments, placeholders):
            if info["mode"] == Mode.M5.value:
                continue
            segment_id = info["id"]
            sealed = _b64decode(sealed_by_id[segment_id].text or "")
            try:
                plaintext = sealer.open(Mode(info["mode"]), sealed,
                                        _slot_aad(descriptor_bytes, segment_id))
            except ValueError as exc:
                raise IntegrityError("sealed segment authentication failed") from exc
            if len(plaintext) != info["length"]:
                raise IntegrityError("sealed segment length mismatch")
            leaf.remove(leaf[0])
            leaf.text = plaintext.decode("utf-8")
        modes = {path: Mode.M0 for path, _ in iter_leaf_paths(original_root)}
        for info in segments:
            modes[info["path"]] = Mode(info["mode"])
        xml = ET.tostring(original_root, encoding="unicode")
        replay.accept(host, descriptor["txn_id"], descriptor["counter"])
        return DecodedPacket(xml, modes, descriptor["txn_id"],
                             descriptor["counter"], method, target, host)
    except ReplayError:
        raise
    except IntegrityError:
        raise
    except (ET.ParseError, UnicodeError, ValueError, TypeError, KeyError,
            AttributeError, IndexError) as exc:
        raise IntegrityError("invalid hybrid envelope") from exc
