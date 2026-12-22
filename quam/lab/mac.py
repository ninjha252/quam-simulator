"""Information-theoretic MAC sandbox — the primitive behind QDS, QMA and SIS auth.

QuAM's command-integrity defenses all rest on one object: a Wegman-Carter
one-time universal-hash MAC keyed by real QKD bits, whose forgery probability is
``2^-n`` *unconditionally* rather than under a computational assumption. This
module exercises it in isolation, so the security claim can be checked without
running a grid.
"""
from __future__ import annotations

import random
from typing import Any, Dict, Optional

from quam.quantum.primitives.qds_math import irreducible_polynomial
from quam.quantum.primitives.qma_math import (
    QMA_N_BITS, qma_key_bits_required, serialize_measurement, wc_mac_tag, wc_mac_verify,
)

__all__ = ["MacChannel", "forgery_trial"]


class MacChannel:
    """A keyed two-party authenticated channel: ``tag`` here, ``verify`` there.

    Each message consumes fresh key material — that is what makes the guarantee
    information-theoretic and what makes key *supply* a real constraint on how
    often a microgrid can authenticate. :attr:`key_bits_used` is that cost.
    """

    def __init__(self, n_bits: int = QMA_N_BITS, seed: int = 0) -> None:
        self.n_bits = int(n_bits)
        self._rng = random.Random(seed)
        self._poly = irreducible_polynomial(self.n_bits, self._rng)
        self._key_x = bytes(self._rng.getrandbits(8) for _ in range(self.n_bits // 8))
        self.key_bits_used = 0

    def _otp(self) -> bytes:
        return bytes(self._rng.getrandbits(8) for _ in range(self.n_bits // 8))

    @property
    def key_bits_per_message(self) -> int:
        """QKD bits consumed per authenticated message."""
        return qma_key_bits_required(self.n_bits)

    def tag(self, message: Any, otp: Optional[bytes] = None) -> bytes:
        """Authenticate a message (bytes, or a numeric measurement vector)."""
        pad = otp if otp is not None else self._otp()
        self.key_bits_used += self.key_bits_per_message
        return wc_mac_tag(_as_bytes(message), self._key_x, self._poly, pad, self.n_bits)

    def verify(self, message: Any, tag: bytes, otp: bytes) -> bool:
        """Constant-time verification against the shared key."""
        return bool(wc_mac_verify(_as_bytes(message), tag, self._key_x, self._poly, otp,
                                  self.n_bits))


def _as_bytes(message: Any) -> bytes:
    if isinstance(message, bytes):
        return message
    if isinstance(message, str):
        return message.encode()
    return serialize_measurement(message)


def forgery_trial(n_bits: int = 32, trials: int = 2000, seed: int = 0) -> Dict[str, Any]:
    """Empirically attack the MAC: does a guessed tag ever verify?

    Returns the observed forgery count next to the ``2^-n`` bound. Use a small
    ``n_bits`` — at the production 128 bits the expected count is ~1e-36, so the
    experiment can only ever confirm zero.
    """
    rng = random.Random(seed)
    chan = MacChannel(n_bits=n_bits, seed=seed)
    forged = 0
    for i in range(trials):
        msg = f"open breaker {i}".encode()
        otp = bytes(rng.getrandbits(8) for _ in range(n_bits // 8))
        real = chan.tag(msg, otp)
        guess = bytes(rng.getrandbits(8) for _ in range(len(real)))
        if chan.verify(msg, guess, otp):
            forged += 1
    return {
        "n_bits": n_bits,
        "trials": trials,
        "forgeries": forged,
        "observed_rate": forged / max(1, trials),
        "bound_2_pow_minus_n": 2.0 ** (-n_bits),
        "key_bits_per_message": chan.key_bits_per_message,
    }
