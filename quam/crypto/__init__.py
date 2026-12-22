"""Classical post-quantum cryptography (PQC) modeling.

The classical-crypto counterpart to ``quam.quantum.primitives``. Deliberately a
SEPARATE package from ``quam/quantum``: PQC (ML-KEM / ML-DSA, FIPS 203/204) is
*classical* software crypto — the package boundary signals that structurally, so
nobody mistakes the PQC cost model for a quantum primitive.

This package builds the "why QKD instead of just PQC?" comparison: a PQC classical-
defense baseline with a realistic (cited) cost model, plus a Harvest-Now-Decrypt-
Later (HNDL) adversary that retro-breaks PQC's *computational* confidentiality but
NOT QKD's *information-theoretic* forward secrecy.

"""
