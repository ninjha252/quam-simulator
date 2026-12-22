"""``NoisyQuantumChannel`` -- a stock ``QuantumChannel`` plus a physical noise model.

**SeQUeNCe is never modified.** The entire installation strategy is to
SUBCLASS the stock ``QuantumChannel`` and override ``transmit()`` only. Because
the subclass *is* a ``QuantumChannel``, ``set_ends`` / ``assign_qchannel`` /
``Timeline.init`` and the worker's ``_patch_rng_ownership`` /
``_assert_rng_ownership_patched`` all apply to it unchanged.

Two paths through ``transmit()``:

  * **No noise model and no eavesdropper** (the default, M0) -> delegate to
    ``super().transmit(...)`` verbatim. Zero extra RNG draws, so the published
    trace is BYTE-IDENTICAL to the stock class.
  * **Active** (M1+) -> a faithful reproduction of the stock ``transmit`` body
    (send-bin management, fock passthrough, loss gate, null handling, the legacy
    ``polarization_fidelity`` gate) with two additive hooks inserted in the
    polarization branch, after the photon survives loss:
      - an eavesdropper hook (M3, ``eavesdropper=None`` here) and
      - the Kraus trajectory step (M1): exactly ONE draw from the sender node's
        seeded generator per surviving polarization photon, so the draw *count*
        depends only on the loss outcome, exactly as the stock path.

This module imports SeQUeNCe, so it is importable only inside the worker venv.
The pure-numpy pieces (``kraus``, ``NoiseModel``) live in sibling modules that
import cleanly in either interpreter; import those, not this, from analytic code.
"""
from __future__ import annotations

import heapq as _hq
from typing import Any, List, Optional, Sequence

import numpy as np

from sequence.components.optical_channel import QuantumChannel
from sequence.kernel.event import Event
from sequence.kernel.process import Process

from . import kraus as _kraus
from .noise_model import NoiseModel


class NoisyQuantumChannel(QuantumChannel):
    """Stock ``QuantumChannel`` + an optional physical Kraus noise model.

    Args mirror ``QuantumChannel`` exactly, plus two keyword-only extras:

      * ``noise_model`` -- a :class:`NoiseModel` or ``None``. ``None`` (the
        default) makes ``transmit`` delegate to the stock method byte-for-byte.
      * ``eavesdropper`` -- an in-flight interceptor object exposing
        ``intercept(qubit, generator)`` (M3 hook; ``None`` here).
    """

    def __init__(self, *args: Any,
                 noise_model: Optional[NoiseModel] = None,
                 eavesdropper: Any = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.noise_model = noise_model
        self.eavesdropper = eavesdropper
        # Diagnostics only -- never consulted by the physics or the wire schema.
        self.n_transmitted = 0
        self.n_noise_applied = 0

    # -- helpers -------------------------------------------------------------
    def _noise_active(self) -> bool:
        return self.noise_model is not None and self.noise_model.is_active()

    def _distance_km(self) -> float:
        return float(self.distance) / 1000.0

    def _apply_kraus(self, qubit: Any, kraus: Sequence[np.ndarray], u: float) -> None:
        """Sample one Kraus operator (Born-weighted) with the single draw ``u``
        and write the normalised post-state back onto the photon's ket, in place.
        """
        psi = np.asarray(qubit.quantum_state.state, dtype=complex).reshape(2)
        probs: List[float] = []
        outs: List[np.ndarray] = []
        for k in kraus:
            v = k @ psi
            probs.append(float(np.real(np.vdot(v, v))))
            outs.append(v)
        total = sum(probs)
        acc = 0.0
        chosen = outs[-1]
        for p, v in zip(probs, outs):
            acc += p / total
            if u < acc:
                chosen = v
                break
        chosen = chosen / np.linalg.norm(chosen)
        qubit.quantum_state.state = (complex(chosen[0]), complex(chosen[1]))

    # -- the one overridden method -------------------------------------------
    def transmit(self, qubit: Any, source: Any) -> None:
        active = self._noise_active()
        if not active and self.eavesdropper is None:
            # M0: nothing to do -> stock behaviour, byte for byte.
            return super().transmit(qubit, source)

        assert self.delay >= 0 and self.loss <= 1, \
            f"QuantumChannel init() function has not been run for {self.name}"
        assert source == self.sender
        self.n_transmitted += 1

        # Stock send-bin management (remove the lowest time bin).
        if len(self.send_bins) > 0:
            time = -1
            while time < self.timeline.now():
                time_bin = _hq.heappop(self.send_bins)
                time = self.timebin_to_time(time_bin, self.frequency)
            assert time == self.timeline.now(), \
                f"qc {self.name} transmit method called at invalid time"

        # Fock-encoded photons carry no polarization ket to perturb: pass through
        # exactly as stock (the substrate applies loss on the Fock manager).
        if qubit.encoding_type["name"] == "fock":
            key = qubit.quantum_state
            self.timeline.quantum_manager.add_loss(key, self.loss)
            future_time = self.timeline.now() + self.delay
            self.timeline.schedule(Event(
                future_time,
                Process(self.receiver, "receive_qubit", [source.name, qubit])))
            return

        gen = self.get_generator()   # sender node's seeded stream (post-patch)

        # DRAW 1 -- loss gate, identical to the stock line and the same stream.
        if (gen.random() > self.loss) or qubit.is_null:
            if self._receiver_on_other_tl():
                self.timeline.quantum_manager.move_manage_to_server(qubit.quantum_state)
            if qubit.is_null:
                qubit.add_loss(self.loss)

            if qubit.encoding_type["name"] == "polarization":
                # Legacy stock mechanism, kept as an INDEPENDENT gate
                # so scenarios that set polarization_fidelity keep working. Drawn
                # unconditionally for every surviving polarization photon, exactly
                # as stock.
                if gen.random() > self.polarization_fidelity:
                    qubit.random_noise(gen)

                # Eve hook (M3): she acts on the in-flight photon BEFORE the fibre
                # noise downstream of her tap. Draw budget is Eve's own contract.
                if self.eavesdropper is not None:
                    self.eavesdropper.intercept(qubit, gen)

                # DRAW 2 (M1) -- Kraus trajectory. Unconditional for every
                # surviving polarization photon, so the draw COUNT never depends
                # on a physics outcome (rule R3).
                if active:
                    kr = self.noise_model.kraus_for(self._distance_km())
                    if kr is not None:
                        self._apply_kraus(qubit, kr, gen.random())
                        self.n_noise_applied += 1

            future_time = self.timeline.now() + self.delay
            self.timeline.schedule(Event(
                future_time,
                Process(self.receiver, "receive_qubit", [source.name, qubit])))
        else:
            # Photon lost on the fibre -- exit, exactly as stock.
            pass


__all__ = ["NoisyQuantumChannel", "NoiseModel"]
