"""Deterministic command signatures with an explicitly labelled fallback backend."""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Dict, Optional, Tuple

from quam.core.rng import derive_rng
from quam.crypto.pqc_math import sig_message_overhead_bytes

CONTEXT = b"quam-cmd-v1"
FRESHNESS_MS = 60_000


def _library():
    try:
        from dilithium_py.ml_dsa import ML_DSA_65
    except ImportError:
        return None
    return ML_DSA_65


def backend() -> str:
    return "ml_dsa_65" if _library() is not None else "keyed_standin"


def issuer_keys(seed: int, issuer: str, selected_backend: Optional[str] = None) -> Tuple[bytes, bytes]:
    """Derive a separate issuer seed from the scenario's named RNG stream."""
    rng = derive_rng(int(seed), "pqc_command:" + str(issuer))
    key_seed = bytes(rng.getrandbits(8) for _ in range(32))
    kind = selected_backend or backend()
    if kind == "ml_dsa_65":
        ml_dsa = _library()
        if ml_dsa is None:
            raise RuntimeError("ML-DSA backend became unavailable")
        return ml_dsa.key_derive(key_seed)
    if kind == "keyed_standin":
        # This symmetric fallback is deliberately identified in every armed result.
        key = hashlib.sha256(b"quam-standin-v1" + key_seed).digest()
        return key, key
    raise ValueError("unknown PQC signature backend")


def canonical_command(msg: Any) -> bytes:
    """Bind the QDS command fields, claimed issuer, counter, and send time."""
    payload = msg.payload or {}
    fields = [str(msg.src), str(msg.dst),
              str(msg.msg_type.value if hasattr(msg.msg_type, "value") else msg.msg_type),
              str(payload.get("action", "")),
              str(payload.get("shed_frac_target", payload.get("forced_shed_frac", ""))),
              str(payload.get("duration_s", payload.get("harm_duration_s", ""))),
              str(payload.get("pqc_issuer", "")),
              payload.get("pqc_nonce"), int(msg.created_ms)]
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class CommandSigner:
    """One issuer's private key. Signatures are deterministic for reproducibility."""

    def __init__(self, issuer: str, private_key: bytes, selected_backend: str):
        self.issuer = str(issuer)
        self.private_key = private_key
        self.backend = selected_backend
        self.counter = 0

    def sign(self, msg: Any) -> int:
        self.counter += 1
        msg.payload["pqc_issuer"] = self.issuer
        msg.payload["pqc_nonce"] = self.counter
        document = canonical_command(msg)
        if self.backend == "ml_dsa_65":
            ml_dsa = _library()
            if ml_dsa is None:
                raise RuntimeError("ML-DSA backend became unavailable")
            signature = ml_dsa.sign(self.private_key, document, ctx=CONTEXT, deterministic=True)
        else:
            signature = hmac.digest(self.private_key, CONTEXT + document, "sha256")
        msg.payload["pqc_signature"] = signature.hex()
        return len(signature)


class CommandVerifier:
    """Per-run public key ring, verification cache, and replay state."""

    def __init__(self, key_ring: Dict[str, bytes], selected_backend: str):
        self.key_ring = dict(key_ring)
        self.backend = selected_backend
        self._cache: Dict[Tuple[bytes, bytes, bytes], bool] = {}
        self._seen: set = set()
        self.verified_ok = 0
        self.verify_fail = 0
        self.replay_blocked = 0

    def check(self, msg: Any, now_ms: int) -> Optional[str]:
        """Return a block reason, or None for a fresh valid signature."""
        payload = msg.payload or {}
        issuer = payload.get("pqc_issuer")
        if not isinstance(issuer, str) or not issuer:
            self.verify_fail += 1
            return "pqc_signature_invalid"
        pk = self.key_ring.get(issuer)
        if pk is None:
            self.verify_fail += 1
            return "pqc_issuer_unknown"
        signature_hex = payload.get("pqc_signature")
        nonce = payload.get("pqc_nonce")
        if not isinstance(signature_hex, str) or not isinstance(nonce, int) or isinstance(nonce, bool):
            self.verify_fail += 1
            return "pqc_signature_invalid"
        try:
            signature = bytes.fromhex(signature_hex)
        except ValueError:
            self.verify_fail += 1
            return "pqc_signature_invalid"
        if len(signature) != (sig_message_overhead_bytes() if self.backend == "ml_dsa_65" else 32):
            self.verify_fail += 1
            return "pqc_signature_invalid"
        document = canonical_command(msg)
        key = (pk, document, signature)
        valid = self._cache.get(key)
        if valid is None:
            try:
                if self.backend == "ml_dsa_65":
                    ml_dsa = _library()
                    valid = bool(ml_dsa and ml_dsa.verify(pk, document, signature, ctx=CONTEXT))
                else:
                    valid = hmac.compare_digest(signature, hmac.digest(pk, CONTEXT + document, "sha256"))
            except Exception:
                valid = False
            self._cache[key] = valid
        if not valid or issuer != str(msg.src):
            self.verify_fail += 1
            return "pqc_signature_invalid"
        if abs(int(now_ms) - int(msg.created_ms)) > FRESHNESS_MS or key in self._seen:
            self.replay_blocked += 1
            return "pqc_replay"
        self._seen.add(key)
        self.verified_ok += 1
        return None
