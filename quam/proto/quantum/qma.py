"""QMA (QKD-Authenticated Measurement integrity) — the wiring layer.

Wires the pure 2-party Wegman–Carter ITS-MAC (``quam.quantum.primitives.qma_math``)
into QuAM's WLS state-estimator measurement path. It is the measurement-integrity
analogue of QDS (which authenticates commands) and the FDI analogue of what QSTT
did for T4: **authenticate the observable** so a false-data injection fails the MAC
and is rejected before the estimator is fooled — rather than out-detecting a
stealthy ``a ∈ range(H)`` injection with the χ² residual (which T1 shows is blind).

* **Signer/producer** = a telemetry sensor; **verifier** = the operator's estimator
  intake. A single 2-party sensor→operator link — no third party (this is data-origin
  authentication, not QDS's 3-party non-repudiable signature; ``qma_math`` reuses
  QDS's ``toeplitz_hash`` CORE, not the ``qds_sign`` wrapper).
* **Key material**: the reusable hash key ``(key_x, poly)`` is provisioned once from
  the scenario RNG (mirrors :meth:`QDSVerifier.setup_keys` — deterministic, so
  same-seed runs get identical key material). The per-message one-time pads come from
  a shared QKD reservoir (identical bytes at both ends, exactly as real QKD produces —
  the QDS ``_pairwise_key`` model). Consumption is tracked by a **reused**
  :class:`~quam.proto.quantum.qds.QDSKeyPools` (one :class:`QKDKeyPool`), refilled each
  tick from the published ``world.quantum.link_key_rate_bps`` — so under a
  ``KeyExhaustionAttack`` that raises QBER→ ``r=0`` the pool starves, no fresh pad is
  available, and QMA **fails closed** (cannot authenticate → rejects the intake).

**No ground-truth peeking:** :meth:`QMAAuthorizer.authenticate` /
:meth:`QMAAuthorizer.tag` read ONLY the payload's tag fields + this authorizer's own
key/pool state — never ``is_attack`` / ``attack_label`` (AST-checked, like every prior
primitive; ``qds.py`` precedent).

--------------------------------------------------------------------------------
HONEST SCOPE (disclosed as loudly as QSS/Q-BA/QSTT):

* **The ADMIT direction is unit-level only** — the QSS/Q-BA/QSTT/QDS boundary, a fifth
  time. No shipped scenario has a producer that MAC-signs legitimate telemetry: the
  solver computes ``z_true`` internally and unauthenticated (``solver.py``), and the
  real ``FDIThreatProvider`` writes a **raw untagged array** (``fdi.py``). So QMA's
  **REJECT direction against the real T1 attack is a genuine scenario closure**
  (``_selftest_qma.py`` Test 1); a **valid authenticated measurement being correctly
  admitted is exercised only at unit level** (:meth:`tag`→:meth:`authenticate`
  round-trip, ``_selftest_qma.py`` Test 2 + ``_selftest_qma_math.py``). A sensor
  federate that MACs its telemetry at origin is future integration work.
* The WC-MAC-over-WLS-measurements-vs-FDI security argument is **project-own** (see
  ``qma_math``'s module docstring): Alshowkan 2022 (Sci. Rep. 12:12731) is *field
  precedent* for QKD-keyed SCADA authentication, NOT the source of this FDI argument;
  the MAC *mechanism* is cited to Wegman–Carter 1981.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional
import random

from ...quantum.primitives.qma_math import (
    QMA_N_BITS,
    default_poly,
    qma_key_bits_required,
    serialize_measurement,
    wc_mac_tag,
    wc_mac_verify,
)
from .qds import QDSKeyPools


# The single sensor→operator authenticated-telemetry link. QMA is 2-party, so —
# unlike QDS's per-chain-link keys — there is exactly one link to key/account.
QMA_LINK: str = "sensor-operator"

# PROJECT-OWN modeling choice: how many one-time pads the shared reservoir holds.
# Sized generously (like QDSKeyPools.capacity_bits) so the binding constraint is the
# QKD *rate* (which starves under KeyExhaustionAttack), not this reservoir length.
_DEFAULT_RESERVOIR_MSGS: int = 4096


@dataclass
class QMAAuthorizer:
    """2-party Wegman–Carter ITS-MAC authorizer for WLS telemetry.

    Owns a reused :class:`QDSKeyPools` (rate accounting + fail-closed under
    starvation) plus the reusable hash key ``(key_x, poly)`` and a shared
    one-time-pad reservoir. :meth:`authenticate` is the operator-side verifier the
    :class:`QMAProvider` consults each tick; :meth:`tag` is the sensor-side MAC used
    to prove the admit direction at unit level (no shipped producer calls it — the
    disclosed limitation).
    """

    n_bits: int = QMA_N_BITS
    link: str = QMA_LINK
    reservoir_msgs: int = _DEFAULT_RESERVOIR_MSGS
    pools: QDSKeyPools = field(default_factory=QDSKeyPools)

    _key_x: Optional[bytes] = None
    _poly: Optional[int] = None
    _otp_reservoir: bytes = b""
    _sensor_counter: int = 0
    _rng: Optional[random.Random] = None

    stats: Dict[str, int] = field(default_factory=lambda: {
        "tags_issued": 0,
        "tags_denied_insufficient_key": 0,
        "tags_denied_malformed": 0,       # non-finite / out-of-range measurement
        "auth_attempts": 0,
        "auth_ok": 0,
        "auth_failed_untagged": 0,        # raw array / not a tagged dict (the FDI write)
        "auth_failed_malformed": 0,       # tagged dict missing fields / bad hex
        "auth_failed_insufficient_key": 0,
        "auth_failed_bad_tag": 0,
    })

    # -- provisioning ------------------------------------------------------- #
    def setup_keys(self, rng: random.Random) -> None:
        """Provision the reusable hash key + the shared OTP reservoir once.

        Deterministic given ``rng`` (two same-seed authorizers get bit-identical key
        material — the honest 2-endpoint QKD model: both ends hold identical bytes).
        Mirrors :meth:`QDSVerifier.setup_keys`.
        """
        self._rng = rng
        n_bytes = self.n_bits // 8
        self._poly = default_poly(rng, self.n_bits)
        self._key_x = bytes(rng.getrandbits(8) for _ in range(n_bytes))
        self._otp_reservoir = bytes(
            rng.getrandbits(8) for _ in range(self.reservoir_msgs * n_bytes)
        )
        self._sensor_counter = 0

    def refill(self, link_key_rate_bps: Dict[str, float], dt_s: float) -> None:
        """Advance the sensor→operator pool by one tick's worth of key material.

        The published ``link_key_rate_bps`` is keyed by the quantum providers' own
        chain links; QMA's single abstract sensor→operator link is fed from the
        best available per-link secret-key rate (a representative single-link rate —
        a PROJECT-OWN modeling choice, since QMA has no chain position). Absent any
        quantum provider / rates, this adds nothing (cold pool → fail-closed).
        """
        rate = max([float(v) for v in link_key_rate_bps.values()], default=0.0)
        self.pools.refill_from_rate(self.link, rate, dt_s)

    # -- one-time-pad reservoir -------------------------------------------- #
    def _otp_at(self, idx: int) -> Optional[bytes]:
        n_bytes = self.n_bits // 8
        start = int(idx) * n_bytes
        end = start + n_bytes
        if idx < 0 or end > len(self._otp_reservoir):
            return None
        return self._otp_reservoir[start:end]

    # -- sensor side (unit-level admit direction; no shipped producer) ------ #
    def tag(self, z) -> Optional[Dict[str, Any]]:
        """Produce an authenticated-telemetry payload for measurement vector ``z``.

        Draws a fresh one-time pad (consuming ``n_bits`` from the pool — fail-closed
        if starved) and returns the tagged intake
        ``{"a": [...], "qma_tag": hex, "otp_id": k, "n_bits": n}``. Returns ``None``
        if the pool is starved or the reservoir is exhausted.
        """
        if self._key_x is None or self._poly is None:
            return None
        # Canonicalize + serialize BEFORE drawing key, guarded exactly like
        # authenticate(): a malformed (non-finite / out-of-range / non-vector)
        # measurement is refused without wasting a fresh one-time pad and without
        # raising into a caller.
        try:
            a_payload = [float(v) for v in z]
            msg = serialize_measurement(a_payload)
        except (ValueError, TypeError, OverflowError):
            self.stats["tags_denied_malformed"] += 1
            return None
        need = qma_key_bits_required(self.n_bits)
        otp = self._otp_at(self._sensor_counter)
        if otp is None or not self.pools.consume(self.link, need):
            self.stats["tags_denied_insufficient_key"] += 1
            return None
        otp_id = self._sensor_counter
        self._sensor_counter += 1
        tag = wc_mac_tag(msg, self._key_x, self._poly, otp, self.n_bits)
        self.stats["tags_issued"] += 1
        return {
            "a": a_payload,
            "qma_tag": tag.hex(),
            "otp_id": otp_id,
            "n_bits": self.n_bits,
        }

    # -- operator side (the QMAProvider calls this every tick) -------------- #
    def authenticate(self, payload: Any):
        """Verify an authenticated-telemetry intake; return the bare vector or ``None``.

        Reads ONLY ``payload``'s tag fields + this authorizer's own key/pool state.
        A **raw untagged array** (what ``FDIThreatProvider`` writes) or a tagged
        dict with a bad/forged MAC returns ``None`` (reject). A valid tagged intake
        returns the authenticated measurement vector as a numpy array (admit). An
        untagged payload is rejected **without** drawing key (the real FDI attack
        never drains the pool); a tagged payload draws the operator's synchronized
        pad (``n_bits`` from the pool → fail-closed if starved).
        """
        import numpy as np

        self.stats["auth_attempts"] += 1
        if not isinstance(payload, dict):
            self.stats["auth_failed_untagged"] += 1
            return None
        a = payload.get("a")
        tag_hex = payload.get("qma_tag")
        otp_id = payload.get("otp_id")
        if a is None or tag_hex is None or otp_id is None:
            self.stats["auth_failed_malformed"] += 1
            return None
        if self._key_x is None or self._poly is None:
            self.stats["auth_failed_insufficient_key"] += 1
            return None

        need = qma_key_bits_required(self.n_bits)
        try:
            parsed_otp_id = int(otp_id)
        except (TypeError, ValueError, OverflowError):
            self.stats["auth_failed_malformed"] += 1
            return None
        otp = self._otp_at(parsed_otp_id)
        if otp is None or not self.pools.consume(self.link, need):
            self.stats["auth_failed_insufficient_key"] += 1
            return None

        try:
            tag = bytes.fromhex(str(tag_hex))
            msg = serialize_measurement(a)
        except (ValueError, TypeError, OverflowError):
            self.stats["auth_failed_malformed"] += 1
            return None

        if wc_mac_verify(msg, tag, self._key_x, self._poly, otp, self.n_bits):
            self.stats["auth_ok"] += 1
            return np.asarray(a, dtype=float)
        self.stats["auth_failed_bad_tag"] += 1
        return None

    def stats_snapshot(self) -> Dict[str, Any]:
        snap: Dict[str, Any] = dict(self.stats)
        snap["key_level_bits"] = float(self.pools.level_bits(self.link))
        return snap


__all__ = ["QMAAuthorizer", "QMA_LINK"]
