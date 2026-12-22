"""Quantum-primitive ``Protocol`` subclasses.

QDS (quantum digital signatures) and QSS (quantum secret sharing, k-of-n
threshold), registered via the existing ``quam.proto.protocol`` decorator
registry so scenarios opt in by name exactly like the classical protocols in
``quam.proto.examples``. Each protocol module documents
its own design and scope.
"""
from __future__ import annotations

from .qds import (
    chain_link,
    charlie_for,
    QDSKeyPools,
    QDSVerifier,
    canonical_doc_bytes,
    QDSSignProtocol,
)

__all__ = [
    # qds
    "chain_link",
    "charlie_for",
    "QDSKeyPools",
    "QDSVerifier",
    "canonical_doc_bytes",
    "QDSSignProtocol",
]
