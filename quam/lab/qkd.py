"""Quantum key-supply micro-experiments — the QKD layer without a microgrid.

Questions like "how does the secret-key rate fall with distance?" or "which
protocol still yields key at 6% QBER?" are properties of the quantum layer alone.
Answering them through a full scenario means paying for a power solve to read a
number the quantum provider computed in microseconds.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

from quam.quantum.analytic import (
    FiniteKeyParameters, QKDLinkParameters, secret_fraction_bb84,
)
from quam.quantum.qkd_protocols import (
    QKDProtocol, protocol_abort_qber, protocol_key, protocol_secret_fraction,
    protocol_spec, protocol_table,
)

__all__ = [
    "secret_fraction", "abort_qber", "protocol_comparison", "qber_scan", "protocols",
]


def protocols() -> Dict[str, Dict[str, Any]]:
    """Every QKD protocol available, with its cited threshold, sifting and citation."""
    return protocol_table()


def _check_protocol(protocol: Any) -> None:
    """Raise ``ValueError`` for a name no protocol answers to.

    The quantum layer resolves an unrecognised name to BB84, so a typo would
    silently return BB84 numbers; the lab refuses it instead.
    """
    if protocol is None or isinstance(protocol, QKDProtocol):
        return
    name = str(protocol).strip().lower()
    valid = sorted(protocol_table())
    if name not in valid:
        raise ValueError(f"unknown QKD protocol {protocol!r}; valid protocols: {', '.join(valid)}")


def secret_fraction(protocol: Any = "bb84", qber: float = 0.03,
                    finite_key: Optional[FiniteKeyParameters] = None) -> float:
    """Secret-key fraction r(QBER) for a protocol (0 at and above its abort threshold)."""
    _check_protocol(protocol)
    return protocol_secret_fraction(protocol, float(qber), finite_key)


def abort_qber(protocol: Any = "bb84") -> float:
    """The protocol's cited one-way tolerable QBER (its link-abort threshold)."""
    _check_protocol(protocol)
    return protocol_abort_qber(protocol)


def qber_scan(protocol: Any = "bb84", qbers: Optional[Sequence[float]] = None,
              finite_key: Optional[FiniteKeyParameters] = None) -> List[Dict[str, float]]:
    """Secret fraction across a QBER sweep — one protocol's key-yield curve."""
    grid = list(qbers) if qbers is not None else [i / 200.0 for i in range(0, 29)]
    return [{"qber": float(q), "secret_fraction": secret_fraction(protocol, q, finite_key)}
            for q in grid]


def protocol_comparison(qber: float = 0.03,
                        protocols_: Optional[Iterable[Any]] = None,
                        finite_key: Optional[FiniteKeyParameters] = None
                        ) -> List[Dict[str, Any]]:
    """Side-by-side protocol table at one QBER, sorted by secret fraction.

    This is the shape behind the paper's protocol-comparison figure: each row is a
    protocol's cited error threshold and sifting yield next to the key fraction it
    actually delivers at the operating point.
    """
    names = list(protocols_) if protocols_ is not None else list(protocol_table())
    for name in names:
        _check_protocol(name)
    rows = []
    for name in names:
        spec = protocol_spec(name)
        rows.append({
            "protocol": protocol_key(name),
            "display": spec.display,
            "abort_qber": spec.abort_qber,
            "sifting_efficiency": round(spec.sifting_efficiency, 4),
            "pns_robust": spec.pns_robust,
            "secret_fraction": round(secret_fraction(name, qber, finite_key), 6),
            "citation": spec.citation,
        })
    rows.sort(key=lambda r: r["secret_fraction"], reverse=True)
    return rows
