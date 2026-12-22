"""Threat federate: a Harvest-Now-Decrypt-Later (HNDL) adversary.

The cyber-depth counterpart to the physical-depth stages. It records a link's
key-establishment traffic NOW and "decrypts later" once the break that applies to
that key exchange has happened, retroactively defeating the confidentiality of
everything harvested. It gets NOTHING from the QKD-protected channel, whose key
never appears as harvestable ciphertext on any wire.

WHICH BREAK APPLIES
-------------------------------------------------
* **Classical key exchange (X25519/ECDHE, today's IEC 62351-3 TLS)** falls to a
  cryptographically-relevant quantum computer (CRQC) running Shor's algorithm, at
  ``crqc_epoch_s``.
* **ML-KEM does NOT fall to a CRQC** (FIPS 203: "believed to be secure, even against
  adversaries who possess a quantum computer"). It falls only in the OPT-IN what-if
  ``pqc_break_epoch_s``: a future cryptanalytic advance against Module-LWE (precedent:
  SIKE, broken classically in 2022). Absent that key, ML-KEM traffic stays secret.
* **QKD** falls to neither: there is no key-bearing ciphertext to harvest.

An earlier version let a CRQC recover every ML-KEM bit. That was wrong.

Additive sibling of the threat providers: opt-in, inert by default. Absent
``params["hndl"]`` this provider writes nothing, so every existing scenario is
byte-for-byte unchanged. Deterministic (no RNG; it reads counts and compares times).

**Mechanism:**

* **Harvest**: each tick, read the *observable* key-establishment ledger
  ``world.extra[PQC_ESTABLISHED]`` (cumulative harvestable key-bearing bytes +
  established-secret bits a passive wiretap records, plus the ``kex_scheme`` the link
  negotiated, which is visible in the handshake itself). A legitimately observable
  WIRE quantity, NOT ``is_attack``/``attack_label``.
* **Decrypt later**: once the break applying to ``kex_scheme`` has happened, every
  harvested secret bit becomes recoverable, including the ones recorded *before* the
  break (the retroactive part). Publishes ``world.extra[HNDL_STATS]``.

**Why QKD is untouched (structural, not asserted):** the harvester can only record
what is on a wire. The QKD channel distills its key from measured quantum states and
transmits **no key-bearing ciphertext**; the quantum provider publishes only a
*rate*, never a recorded ledger. So the harvester's QKD store is empty by construction
and ``qkd_secret_bits_recoverable == 0`` is a consequence of the model's structure.

**Scope (honest):** HNDL models a *confidentiality/espionage* loss (historical
telemetry/setpoints exposed), measured in recoverable secret bits, NOT an
availability/EENS loss. The live-forgery consequence of a CRQC (a recovered classical
signing or key-transport key used to forge commands) is modeled separately by the
Q-day attack (I3, ``quam.threats.qday``).
"""
from __future__ import annotations

import math
import random
from typing import Any, Dict, Optional

from quam.core import Provider, WorldState
from quam.core.loop_keys import PQC_ESTABLISHED, HNDL_STATS, QKD_CIPHERTEXT_LEDGER
from quam.crypto import pqc_math as pm


_QKD_IMMUNITY_REASON = (
    "no harvestable key material on the QKD channel: the distilled key never appears "
    "as ciphertext on any wire (information-theoretic, physics-bounded forward "
    "secrecy) — the quantum provider publishes only a key RATE, never a recorded "
    "ciphertext ledger, so no break recovers anything"
)

_BREAK_CAUSE = {
    "classical": "crqc_shor",                 # Shor on ECDLP / factoring
    "pqc": "pqc_cryptanalysis_whatif",        # opt-in: Module-LWE assumption fails
}


class HNDLThreatProvider(Provider):
    """Harvest-Now-Decrypt-Later adversary (opt-in, inert by default)."""

    name = "hndl_threat"

    def __init__(self) -> None:
        self.active = False
        self.crqc_epoch_s = 0.0
        # Opt-in what-if: when (if ever) ML-KEM's hardness assumption fails.
        self.pqc_break_epoch_s: Optional[float] = None
        # Cumulative observed (harvested) quantities.
        self._harvested_ciphertext_bytes = 0
        self._harvested_secret_bits = 0
        # Bits harvested STRICTLY before the CRQC epoch (frozen at the epoch).
        self._harvested_before_crqc_bits = 0
        # Bits harvested STRICTLY before the break that applies to this link's scheme
        # (frozen at that break) -- the retroactively-exposed portion.
        self._harvested_before_break_bits = 0
        self._sessions_harvested = 0
        self.stats: Dict[str, Any] = {"hndl_ticks": 0}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = p.get("hndl", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        # CRQC epoch: sim time at which a CRQC "exists". Default = mid-horizon so a run
        # shows BOTH the pre-CRQC (harvesting) and post-CRQC (exposed) regimes.
        horizon_s = float(getattr(scenario, "horizon_s", 0.0) or 0.0)
        default_epoch = horizon_s / 2.0 if horizon_s > 0 else 0.0
        self.crqc_epoch_s = float(cfg.get("crqc_epoch_s", default_epoch))
        pqc_break = cfg.get("pqc_break_epoch_s", None)
        self.pqc_break_epoch_s = None if pqc_break is None else float(pqc_break)

    # ------------------------------------------------------------------ #
    def _break_epoch_s(self, family: str) -> float:
        """When the break applying to ``family`` happens (``inf`` = never)."""
        if family == "classical":
            return self.crqc_epoch_s
        if family == "pqc" and self.pqc_break_epoch_s is not None:
            return self.pqc_break_epoch_s
        return math.inf

    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        t_s = float(world.clock.t_s)

        # Harvest the observable ledger (counts + the negotiated scheme, NEVER a secret).
        ledger = world.extra.get(PQC_ESTABLISHED) or {}
        kex = str(ledger.get("kex_scheme") or ledger.get("kem_paramset") or pm.DEFAULT_KEM)
        family = pm.kex_family(kex)
        self._harvested_ciphertext_bytes = int(ledger.get("total_harvestable_ciphertext_bytes", 0))
        self._harvested_secret_bits = int(ledger.get("total_established_secret_bits", 0))
        self._sessions_harvested = int(
            sum(int(v.get("sessions", 0)) for v in (ledger.get("links", {}) or {}).values())
        )

        crqc_active = t_s >= self.crqc_epoch_s
        pqc_broken = self.pqc_break_epoch_s is not None and t_s >= self.pqc_break_epoch_s
        break_epoch = self._break_epoch_s(family)
        if not crqc_active:
            self._harvested_before_crqc_bits = self._harvested_secret_bits
        if t_s < break_epoch:
            self._harvested_before_break_bits = self._harvested_secret_bits

        # Recoverable = the whole harvest once the applicable break has happened
        # (retroactive), else 0. Derived from the observable ledger + the cited break
        # model, NOT a constant.
        recoverable = pm.recoverable_bits(kex, self._harvested_secret_bits,
                                          crqc_active=crqc_active, pqc_broken=pqc_broken)
        # QKD: we attempt the identical harvest on a QKD ciphertext ledger, but NO
        # provider ever writes QKD_CIPHERTEXT_LEDGER (QKD transmits no key-bearing
        # ciphertext), so this harvest is empty by construction and the SAME break
        # model yields 0 even with every break active.
        qkd_ledger = world.extra.get(QKD_CIPHERTEXT_LEDGER) or {}
        harvested_qkd_bits = int(qkd_ledger.get("total_established_secret_bits", 0))
        qkd_recoverable = pm.recoverable_bits("qkd", harvested_qkd_bits,
                                              crqc_active=True, pqc_broken=True)

        self.stats["hndl_ticks"] = int(self.stats.get("hndl_ticks", 0)) + 1
        snapshot = {
            "kex_scheme": kex,
            "kex_family": family,
            "crqc_active": bool(crqc_active),
            "crqc_epoch_s": float(self.crqc_epoch_s),
            "pqc_break_active": bool(pqc_broken),
            "pqc_break_epoch_s": self.pqc_break_epoch_s,
            "break_cause": _BREAK_CAUSE.get(family) if recoverable > 0 else None,
            "harvested_ciphertext_bytes": self._harvested_ciphertext_bytes,
            "harvested_secret_bits": self._harvested_secret_bits,
            "harvested_before_crqc_bits": self._harvested_before_crqc_bits,
            "harvested_before_break_bits": self._harvested_before_break_bits,
            "n_sessions_harvested": self._sessions_harvested,
            "harvested_qkd_ciphertext_bits": int(harvested_qkd_bits),  # structurally 0
            "recoverable_secret_bits": int(recoverable),
            "classical_secret_bits_recoverable": int(recoverable) if family == "classical" else 0,
            "pqc_secret_bits_recoverable": int(recoverable) if family == "pqc" else 0,
            "qkd_secret_bits_recoverable": int(qkd_recoverable),
            "qkd_immunity_reason": _QKD_IMMUNITY_REASON,
            "hndl_ticks": int(self.stats["hndl_ticks"]),
        }
        world.extra[HNDL_STATS] = snapshot
        world.extra.setdefault("threat_stats", {})["hndl"] = {
            "kex_scheme": kex,
            "crqc_active": bool(crqc_active),
            "recoverable_secret_bits": int(recoverable),
            "qkd_secret_bits_recoverable": int(qkd_recoverable),
            "harvested_ciphertext_bytes": self._harvested_ciphertext_bytes,
        }


__all__ = ["HNDLThreatProvider"]
