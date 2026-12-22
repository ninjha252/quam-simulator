"""PQC defense wiring — the ``PQCAuthorizer``.

The classical-defense analogue of ``quam.proto.quantum.qma.QMAAuthorizer``: it owns
the PQC-side state a scenario's ``PQCProvider`` (runner) drives, and it is the
CLASSICAL ALTERNATIVE to the QKD-keyed defenses (QDS command-signing / QMA
measurement-auth / the QKD key pool). Two responsibilities, both cost-charged from
the cited ``quam.crypto.pqc_math`` figures:

* **KEM key establishment** (the confidentiality primitive HNDL attacks). Each
  handshake period, for each inter-MGCC link, it models one ML-KEM handshake and
  appends to a per-link ledger: ``established_secret_bits`` (+256), a running sum of
  **harvestable ciphertext bytes** (the ``ct`` a passive wiretap records), and the
  cumulative handshake compute latency + wire bytes. The ledger is a *legitimately
  observable wire quantity* (bytes on the public channel), NOT ground truth — it is
  exactly what a harvest-now-decrypt-later adversary records.
* **Legacy modeled authentication** for cost-model unit checks.
  :meth:`sign_command`/:meth:`verify_command` retain their keyed-hash stand-in.
  Live command traffic uses :mod:`quam.crypto.mldsa` for ML-DSA-65 signatures.
  ``PQCProvider`` continues to own only the KEM ledger.

--------------------------------------------------------------------------------
HONEST SCOPE (disclosed as loudly as QMA/QSTT):

* This authorizer's unit-level authentication remains a keyed-hash stand-in.
  Live command signatures use ML-DSA-65 when its optional dependency is present.
  All reported compute times still come from the cited ``pqc_math`` cost model.
* **No ground-truth peeking.** Reads only its own key/ledger state + the doc bytes it
  is handed — never ``is_attack``/``attack_label`` (AST-checked).
* **The confidentiality LEDGER carries counts, never secret values** — no secret is
  ever placed on ``WorldState`` (the harvest-now-decrypt-later demonstration with
  genuine payload-recovery teeth lives at unit level in ``_selftest_pqc_math``).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import random

from quam.crypto import pqc_math as pm
from quam.quantum.primitives.qds_math import irreducible_polynomial, toeplitz_hash


# The modeled ML-DSA signature width (bits) for the keyed-hash unforgeability
# stand-in. Reuses the project's cited n=128 Toeplitz core (qds_math.QDS_N_BITS) —
# this is the STAND-IN's tag width, NOT the ML-DSA signature size (that cost is the
# cited 3309 B, charged separately). [PROJECT-OWN stand-in; qma_math precedent.]
_MODELED_SIG_N_BITS: int = 128


@dataclass
class PQCAuthorizer:
    """PQC-side state: the KEM confidentiality ledger + the modeled ML-DSA auth.

    Deterministic given the setup RNG (mirrors ``QMAAuthorizer.setup_keys``). The
    live ``PQCProvider`` calls :meth:`establish` each handshake period; the auth
    methods are unit-level (the disclosed QMA-style admit-direction boundary).
    """

    kem_paramset: str = pm.DEFAULT_KEM
    sig_paramset: str = pm.DEFAULT_SIG
    handshake_period_s: float = pm.PQC_HANDSHAKE_PERIOD_S
    # The key exchange the ledger records (I1). Empty = the ML-KEM ``kem_paramset``
    # (the migrated link). ``"X25519"`` = the PRE-MIGRATION classical baseline an
    # IEC 62351-3 TLS 1.3 link negotiates today -- the scheme a CRQC actually breaks.
    key_exchange: str = ""

    # Per-link cumulative KEM ledger (the harvestable, observable wire quantities).
    _ledger: Dict[str, Dict[str, float]] = field(default_factory=dict)
    _last_handshake_t_s: Dict[str, float] = field(default_factory=dict)

    # Modeled ML-DSA key (keyed-hash stand-in) — unit-level auth teeth only.
    _sig_key_x: Optional[bytes] = None
    _sig_poly: Optional[int] = None

    stats: Dict[str, Any] = field(default_factory=lambda: {
        "handshakes": 0,
        "sig_tags_issued": 0,
        "sig_verify_ok": 0,
        "sig_verify_failed": 0,
    })

    # -- provisioning ------------------------------------------------------- #
    def setup_keys(self, rng: random.Random) -> None:
        """Provision the modeled ML-DSA key once (deterministic given ``rng``)."""
        n_bytes = _MODELED_SIG_N_BITS // 8
        self._sig_poly = irreducible_polynomial(_MODELED_SIG_N_BITS, rng)
        self._sig_key_x = bytes(rng.getrandbits(8) for _ in range(n_bytes))

    # -- KEM key establishment (the live path — the confidentiality ledger) - #
    def _link(self, link: str) -> Dict[str, float]:
        led = self._ledger.get(link)
        if led is None:
            led = {
                "established_secret_bits": 0.0,
                "harvestable_ciphertext_bytes": 0.0,
                "handshake_wire_bytes": 0.0,
                "handshake_latency_s": 0.0,
                "sessions": 0.0,
            }
            self._ledger[link] = led
        return led

    def establish(self, link: str) -> None:
        """Model ONE ML-KEM handshake on ``link``: charge its cost, grow the ledger.

        Increments the link's established-secret bits (+``shared_secret_bits``),
        harvestable ciphertext bytes (+``ct``), handshake wire bytes (+``ek+ct``), and
        compute latency (+keygen+encaps+decaps) — all from the cited ``pqc_math``
        figures. Deterministic (no RNG on the live path; counts only, no secret value).
        """
        led = self._link(link)
        kex = self.kex_scheme
        led["established_secret_bits"] += pm.kex_secret_bits(kex)
        led["harvestable_ciphertext_bytes"] += pm.kex_harvestable_bytes(kex)
        led["handshake_wire_bytes"] += pm.kex_wire_bytes(kex)
        led["handshake_latency_s"] += pm.kex_handshake_latency_s(kex)
        led["sessions"] += 1.0
        self.stats["handshakes"] += 1

    def maybe_establish(self, link: str, t_s: float) -> bool:
        """Run a handshake on ``link`` if a ``handshake_period_s`` has elapsed.

        Returns True iff a handshake fired this call. First contact always fires.
        """
        last = self._last_handshake_t_s.get(link)
        if last is None or (float(t_s) - last) >= self.handshake_period_s - 1e-9:
            self.establish(link)
            self._last_handshake_t_s[link] = float(t_s)
            return True
        return False

    @property
    def kex_scheme(self) -> str:
        """The key-establishment scheme actually recorded (``key_exchange`` or the KEM)."""
        return self.key_exchange or self.kem_paramset

    def ledger_snapshot(self) -> Dict[str, Any]:
        """The observable PQC ledger published to ``world.extra[PQC_ESTABLISHED]``.

        Counts + costs only — NEVER a secret value (secrets never touch WorldState).
        """
        links = {
            link: {
                "established_secret_bits": int(v["established_secret_bits"]),
                "harvestable_ciphertext_bytes": int(v["harvestable_ciphertext_bytes"]),
                "handshake_wire_bytes": int(v["handshake_wire_bytes"]),
                "handshake_latency_s": float(v["handshake_latency_s"]),
                "sessions": int(v["sessions"]),
            }
            for link, v in self._ledger.items()
        }
        kex = self.kex_scheme
        return {
            "links": links,
            "kem_paramset": self.kem_paramset,
            "sig_paramset": self.sig_paramset,
            "kex_scheme": kex,
            "kex_family": pm.kex_family(kex),
            "shared_secret_bits": pm.kex_secret_bits(kex),
            "harvestable_ciphertext_bytes_per_handshake": pm.kex_harvestable_bytes(kex),
            "total_established_secret_bits":
                int(sum(v["established_secret_bits"] for v in self._ledger.values())),
            "total_harvestable_ciphertext_bytes":
                int(sum(v["harvestable_ciphertext_bytes"] for v in self._ledger.values())),
        }

    # -- modeled ML-DSA command auth (unit-level teeth; the auth-cost row) --- #
    def sign_command(self, doc: bytes) -> Optional[Dict[str, Any]]:
        """Modeled ML-DSA signature over ``doc`` (keyed-hash stand-in; charges ML-DSA cost).

        Returns a JSON-safe payload ``{"pqc_sig": hex, "sig_paramset", "sig_bytes",
        "sign_latency_s"}`` or ``None`` if unprovisioned. The signature TEETH come from
        ``toeplitz_hash`` (tamper → different tag → reject); the reported ``sig_bytes``
        / ``sign_latency_s`` are the CITED ML-DSA cost (§HONEST SCOPE).
        """
        if self._sig_key_x is None or self._sig_poly is None:
            return None
        tag = toeplitz_hash(bytes(doc), self._sig_key_x, self._sig_poly, _MODELED_SIG_N_BITS)
        self.stats["sig_tags_issued"] += 1
        return {
            "pqc_sig": tag.hex(),
            "sig_paramset": self.sig_paramset,
            "sig_bytes": pm.sig_message_overhead_bytes(self.sig_paramset),
            "sign_latency_s": pm.sig_op_latency_s("sign", self.sig_paramset),
        }

    def verify_command(self, payload: Any, doc: bytes) -> bool:
        """Verify a modeled ML-DSA signature over ``doc``. Reads only payload + own key.

        A tampered ``doc`` (or forged/absent tag) fails (the reject direction's teeth);
        a valid one passes and charges the cited ML-DSA ``verify`` latency. Never reads
        ``is_attack``/``attack_label``.
        """
        if self._sig_key_x is None or self._sig_poly is None:
            self.stats["sig_verify_failed"] += 1
            return False
        if not isinstance(payload, dict):
            self.stats["sig_verify_failed"] += 1
            return False
        tag_hex = payload.get("pqc_sig")
        if not isinstance(tag_hex, str):
            self.stats["sig_verify_failed"] += 1
            return False
        try:
            tag = bytes.fromhex(tag_hex)
        except ValueError:
            self.stats["sig_verify_failed"] += 1
            return False
        expected = toeplitz_hash(bytes(doc), self._sig_key_x, self._sig_poly, _MODELED_SIG_N_BITS)
        ok = (tag == expected)
        self.stats["sig_verify_ok" if ok else "sig_verify_failed"] += 1
        return ok


def chain_links(n_microgrids: int) -> List[str]:
    """The inter-MGCC chain links ``mg{i}-mg{i+1}`` a PQC session covers (== the QKD set).

    Matches ``quam.proto.quantum.qds.chain_link`` naming so the PQC ledger keys line
    up with ``world.quantum.link_key_rate_bps`` for the apples-to-apples comparison.
    """
    return [f"mg{i}-mg{i + 1}" for i in range(max(0, int(n_microgrids) - 1))]


__all__ = ["PQCAuthorizer", "chain_links"]
