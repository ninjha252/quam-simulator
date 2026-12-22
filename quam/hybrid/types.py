"""Shared types for the hybrid HTTP + NER module."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from enum import Enum, IntEnum
from typing import Dict, FrozenSet, Iterator, Tuple


class Level(IntEnum):
    L0 = 0
    L1 = 1
    L2 = 2
    L3 = 3


class Mode(str, Enum):
    M0 = "M0"  # plaintext
    M1 = "M1"  # X25519 + AES-256-GCM
    M2 = "M2"  # X25519 + ML-KEM-768 (modelled) + AES-256-GCM
    M3 = "M3"  # QKD-keyed AES-256-GCM
    M4 = "M4"  # QKD one-time pad + Wegman-Carter tag
    M5 = "M5"  # QSDC, DL04-family (asymptotic calibrated model)


# BUILD_PLAN §3a: modes that satisfy each level under the hard regime (stronger is allowed).
REQUIRED: Dict[Level, FrozenSet[Mode]] = {
    Level.L0: frozenset(Mode),
    Level.L1: frozenset({Mode.M1, Mode.M2, Mode.M3, Mode.M4, Mode.M5}),
    Level.L2: frozenset({Mode.M2, Mode.M3, Mode.M4, Mode.M5}),
    Level.L3: frozenset({Mode.M4, Mode.M5}),
}


def local_name(tag: str) -> str:
    """Strip an ElementTree '{namespace}' prefix."""
    return tag.rsplit("}", 1)[-1]


def iter_leaf_paths(root: ET.Element) -> Iterator[Tuple[str, ET.Element]]:
    """Yield (path, element) for every element without child elements, in document order.

    Path format: '/' + steps joined by '/', each step 'localname[i]' with namespaces stripped
    and i the 1-based index among same-named siblings, e.g. '/TextMessage[1]/textMessage[1]'.
    """
    def walk(el: ET.Element, prefix: str) -> Iterator[Tuple[str, ET.Element]]:
        kids = list(el)
        if not kids:
            yield prefix, el
            return
        seen: Dict[str, int] = {}
        for kid in kids:
            name = local_name(kid.tag)
            seen[name] = seen.get(name, 0) + 1
            yield from walk(kid, f"{prefix}/{name}[{seen[name]}]")

    yield from walk(root, f"/{local_name(root.tag)}[1]")
