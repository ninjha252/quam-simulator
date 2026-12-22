"""QCKA conference-keyed inter-MGCC multicast — the wiring layer.

The FIRST real MGCC↔MGCC message flow in this codebase, secured by ONE N-party
GHZ-derived conference key (the >2×-vs-pairwise-mesh advantage QCKA is motivated
by; Pickston npj QI 9, 82 (2023)). A proposer MGCC multicasts a coordinated
`restore_coord` command to its N−1 peers; each peer verifies a group-MAC keyed by
the shared conference key and, on success, RE-ESTABLISHES healthy coordinated
secondary control for itself — a genuine ADMIT-direction closure (the first in the
project), because this module builds the legitimate PRODUCER every prior
primitive lacked (`ConferenceMulticastAuthorizer.tag_command`).

This module holds the pure-ish key/AE layer (:class:`ConferenceMulticastAuthorizer`,
reusing `qcka_n_math`'s group-AE over the reused `qma_math` ITS-MAC + `qcka_math`
rate). The wiring `ConferenceMulticastProvider` lives in `quam.scenarios.runner`
(a single provider owning the key, playing producer AND gate across the one-tick
comms lag — the `priority_action_transport` pattern).

--------------------------------------------------------------------------------
HONEST SCOPE (the QMA/QSS discipline):
* The CPS-multicast-security application (a conference key securing a grid multicast
  against forged/replayed commands) is **PROJECT-OWN** — Murta/Pickston give the
  physics + rate, not this threat model (`qcka_n_math` docstring).
* **"restore_coord" grid effect is a disclosed modeling abstraction:** a
  delivered+authenticated coordination command is modeled as re-establishing healthy
  delivered `control_quality` for the target microgrid (overriding a QBER-degraded
  value), which the power provider already honors via `effective_control_quality`.
  It is not a full secondary-control resynchronization — it is the faithful,
  minimal grid consequence of "a coordinated command got through and was trusted."
* **Confidentiality** (the conference-key XOR keystream) is a disclosed abstraction
  (`qcka_n_math.conf_xor`); the admit/reject GATE is the group-MAC (authenticity).
* No ground-truth peeking: verification reads ONLY the payload + the authorizer's own
  key state, never `is_attack`/`attack_label`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional
import random

from ...quantum.primitives.qma_math import QMA_N_BITS, default_poly
from ...quantum.primitives.qcka_n_math import (
    conf_xor,
    group_mac_tag,
    group_mac_verify,
    serialize_command,
)
from .qcka import QCKAConferenceKey


# Bytes of shared conference-key material drawn per multicast command: the MAC
# one-time pad (n_bits/8) + a keystream long enough to cover a serialized command.
# PROJECT-OWN budget (flagged, like qma_key_bits_required): a conservative
# fixed block so proposer and every peer index the shared reservoir identically.
_MAC_OTP_BYTES = QMA_N_BITS // 8          # 16
_KEYSTREAM_BYTES = 240                    # covers any serialized restore_coord command
_BLOCK_BYTES = _MAC_OTP_BYTES + _KEYSTREAM_BYTES  # 256 bytes/command
_DEFAULT_RESERVOIR_COMMANDS = 8192


@dataclass
class ConferenceMulticastAuthorizer:
    """Shared N-party conference-key state for the inter-MGCC multicast.

    ONE object owns the conference key (proposer and peers share identical bytes,
    as a genuine GHZ conference key produces). ``tag_command`` is the proposer
    (producer) side; ``verify_command`` / ``decrypt_command`` is the peer (gate)
    side. Reuses `QCKAConferenceKey` (the real GHZ-fed pool) for key accounting +
    fail-closed under starvation, and `qcka_n_math`'s group-AE by import.
    """

    link: str = "conference"
    n_bits: int = QMA_N_BITS
    reservoir_commands: int = _DEFAULT_RESERVOIR_COMMANDS
    pool: QCKAConferenceKey = field(default=None)  # type: ignore[assignment]

    _key_x: Optional[bytes] = None
    _poly: Optional[int] = None
    _reservoir: bytes = b""
    _counter: int = 0
    _synth_completions: int = 0
    _rng: Optional[random.Random] = None

    stats: Dict[str, int] = field(default_factory=lambda: {
        "tags_issued": 0,
        "tags_denied_insufficient_key": 0,
        "verify_attempts": 0,
        "verify_ok": 0,
        "verify_failed_untagged": 0,       # not a conference multicast / no tag
        "verify_failed_malformed": 0,
        "verify_failed_insufficient_key": 0,
        "verify_failed_bad_tag": 0,
    })

    def __post_init__(self) -> None:
        if self.pool is None:
            self.pool = QCKAConferenceKey(link=self.link)

    # -- provisioning ------------------------------------------------------- #
    def setup_keys(self, rng: random.Random) -> None:
        """Provision the conference hash key + the shared OTP/keystream reservoir once.

        Deterministic given ``rng`` (proposer and peers, being the same object here,
        trivially share; a real deployment shares them via the GHZ measurement)."""
        self._rng = rng
        self._poly = default_poly(rng, self.n_bits)
        self._key_x = bytes(rng.getrandbits(8) for _ in range(self.n_bits // 8))
        self._reservoir = bytes(rng.getrandbits(8) for _ in range(self.reservoir_commands * _BLOCK_BYTES))
        self._counter = 0

    def refill(self, ghz_stats: Optional[Dict[str, Any]], analytic_rate_bits: float = 0.0) -> None:
        """Advance the conference-key pool: from the REAL measured GHZ output when the
        sequence backend supplies it (Step-3 substrate path — fail-closed under real
        QBER starvation), else fund it from a scenario-provided analytic rate.

        **PROJECT-OWN modeling choice (analytic path):** the real conference-key
        generation is the SeQUeNCe GHZ path; on the analytic backend the pool is a
        funded placeholder (synthesized at Q=0 → 1 bit/completion) so the consumer
        closure is exercised without the substrate — exactly as the analytic quantum
        backend synthesizes QBER for the pairwise pools. Fail-closed when both are 0.
        """
        if ghz_stats:
            self.pool.refill_from_ghz_stats(ghz_stats)
        elif analytic_rate_bits > 0.0:
            self._synth_completions += int(analytic_rate_bits)
            self.pool.refill_from_ghz_stats({
                "ghz_completions_total": self._synth_completions,
                "ghz_qz": 0.0, "ghz_qx": 0.0, "ghz_fidelity": None,
            })

    # -- reservoir block per command --------------------------------------- #
    def _block(self, idx: int) -> Optional[bytes]:
        start = int(idx) * _BLOCK_BYTES
        end = start + _BLOCK_BYTES
        if idx < 0 or end > len(self._reservoir):
            return None
        return self._reservoir[start:end]

    # -- proposer (producer) side ------------------------------------------ #
    def tag_command(self, command: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Conference-key-authenticate + encrypt a multicast command.

        Returns ``{"otp_id", "qcka_tag", "ciphertext"}`` (hex), or ``None`` if the
        conference-key pool is starved (fail-closed) or the reservoir is exhausted.
        """
        if self._key_x is None or self._poly is None:
            return None
        block = self._block(self._counter)
        if block is None:
            self.stats["tags_denied_insufficient_key"] += 1
            return None
        # Draw the MAC one-time pad (n_bits, the ITS cost) from the conference-key
        # pool — fail-closed under key starvation. The confidentiality keystream is a
        # disclosed abstraction (module docstring), not charged to the ITS pool.
        if not self.pool.consume(self.n_bits):
            self.stats["tags_denied_insufficient_key"] += 1
            return None
        otp_id = self._counter
        self._counter += 1
        mac_otp = block[:_MAC_OTP_BYTES]
        keystream = block[_MAC_OTP_BYTES:]
        pt = serialize_command(command)
        if len(pt) > len(keystream):
            self.stats["tags_denied_insufficient_key"] += 1
            return None
        tag = group_mac_tag(command, self._key_x, self._poly, mac_otp, self.n_bits)
        ciphertext = conf_xor(pt, keystream)
        self.stats["tags_issued"] += 1
        return {"otp_id": otp_id, "qcka_tag": tag.hex(), "ciphertext": ciphertext.hex()}

    # -- peer (gate) side --------------------------------------------------- #
    def verify_command(self, command: Dict[str, Any], tag_hex: Any, otp_id: Any) -> bool:
        """Verify a group-MAC over ``command`` using ONLY key state + payload.

        Never reads any ground-truth attack label. Returns True iff authentic.
        """
        self.stats["verify_attempts"] += 1
        if command is None or tag_hex is None or otp_id is None:
            self.stats["verify_failed_untagged"] += 1
            return False
        if self._key_x is None or self._poly is None:
            self.stats["verify_failed_insufficient_key"] += 1
            return False
        block = self._block(int(otp_id)) if _is_int(otp_id) else None
        if block is None:
            self.stats["verify_failed_insufficient_key"] += 1
            return False
        mac_otp = block[:_MAC_OTP_BYTES]
        try:
            tag = bytes.fromhex(str(tag_hex))
        except (ValueError, TypeError):
            self.stats["verify_failed_malformed"] += 1
            return False
        if group_mac_verify(command, tag, self._key_x, self._poly, mac_otp, self.n_bits):
            self.stats["verify_ok"] += 1
            return True
        self.stats["verify_failed_bad_tag"] += 1
        return False

    def decrypt_command(self, ciphertext_hex: Any, otp_id: Any) -> Optional[Dict[str, Any]]:
        """Recover the command dict from a conference-keyed ciphertext, or ``None``.

        Reads ONLY key state + the payload. A ciphertext produced without the shared
        conference key decrypts to garbage → JSON parse fails → ``None`` (rejected).
        """
        if self._key_x is None:
            return None
        block = self._block(int(otp_id)) if _is_int(otp_id) else None
        if block is None:
            return None
        keystream = block[_MAC_OTP_BYTES:]
        try:
            ct = bytes.fromhex(str(ciphertext_hex))
            pt = conf_xor(ct, keystream)
            import json

            cmd = json.loads(pt.decode("utf-8"))
            return cmd if isinstance(cmd, dict) else None
        except Exception:
            return None

    def stats_snapshot(self) -> Dict[str, Any]:
        snap: Dict[str, Any] = dict(self.stats)
        snap["key_level_bits"] = float(self.pool.level_bits)
        return snap


def _is_int(v: Any) -> bool:
    try:
        int(v)
        return True
    except (TypeError, ValueError):
        return False


__all__ = ["ConferenceMulticastAuthorizer"]
