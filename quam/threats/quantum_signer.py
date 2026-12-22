"""An attacker that holds REAL QDS key material (H2, 2026-09-22).

Two threat models need an adversary whose forged commands carry a VALID quantum tag:

* **The credentialed insider.** An insider operates a legitimate node, so it holds that
  node's legitimate QKD key material and can QDS-sign like any honest operator. QDS
  authenticates the KEY HOLDER; an insider IS a key holder. The legacy insider never
  signed, so QDS appeared to stop it -- an overclaim for quantum (measured: "QDS only"
  blocked the legacy insider solely for lack of a tag).
* **Detector blinding** (Lydersen et al., Nature Photonics 4, 686 (2010)). Bright light
  blinds the receiver's single-photon detectors so the attacker controls every detection
  and learns the key WITHOUT raising the QBER. Every QBER monitor stays green while
  QKD-derived tags on that link become forgeable. The quantum layer's analogue of key
  theft. Countermeasure: measurement-device-independent QKD (MDI-QKD), which removes the
  detector side channel from the receiver.

HOW
---
Real QKD delivers identical key bytes to both ends; the simulator models that by seeding
every QDS key store from the same stream, ``derive_rng(seed, "defense_qds")`` (see
``PolicyDefenseProvider.setup`` and ``LegitCommandTrafficProvider``). An adversary who
holds the key is built the same way. Its tags therefore verify for real: the defense
reads no ground truth and simply cannot tell, which is precisely what makes both attacks
dangerous.

Signing still spends key from the signer's own pools, refilled from the published
per-link key rate, so a starved channel also starves the insider's ability to sign.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional


class NodeQDSSigner:
    """Signs as a node holding real QDS key material."""

    def __init__(self, n_microgrids: int, seed: int, n_bits: int = 128,
                 links: Optional[list] = None) -> None:
        from quam.core.rng import derive_rng
        from quam.proto.quantum.qds import QDSVerifier
        # I2: the same keyed link set as the defender's verifier (None = chain).
        self._v = QDSVerifier(n_microgrids=int(n_microgrids), n_bits=int(n_bits), links=links)
        self._v.setup_keys(derive_rng(int(seed), "defense_qds"))
        self.stats = {"signed": 0, "sign_denied": 0}

    def refill(self, world: Any) -> None:
        rate = dict(getattr(world.quantum, "link_key_rate_bps", {}) or {})
        self._v.refill(rate, float(world.clock.step_s))

    def sign(self, msg: Any) -> bool:
        """Attach a VALID ``qds_sig`` to ``msg`` (the caller's own message)."""
        from quam.proto.quantum.qds import canonical_doc_bytes
        sig = self._v.sign(str(msg.src), str(msg.dst), canonical_doc_bytes(msg))
        if sig is None:
            self.stats["sign_denied"] += 1
            return False
        msg.payload = msg.payload or {}
        msg.payload["qds_sig"] = sig
        self.stats["signed"] += 1
        return True


def qds_armed(params: Mapping[str, Any]) -> bool:
    return str((params or {}).get("command_signing", "none")).lower() == "qds"


def mdi_qkd(params: Mapping[str, Any]) -> bool:
    """Is measurement-device-independent QKD deployed (defeats detector blinding)?"""
    return bool((params or {}).get("mdi_qkd", False))
