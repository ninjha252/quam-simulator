"""Quantum-CHANNEL attacks on the QKD substrate (PNS + Trojan-horse).

These attack the quantum layer the quantum DEFENSES depend on — the opposite of MadIoT /
Aurora (physical attacks the quantum comms layer does not address). They degrade QKD key
establishment, so the key-hungry quantum command-integrity defenses (QDS / QMA, which draw
real QKD bits per message) STARVE and fail-closed — unless the modeled countermeasure is on.

* **PNS — Photon Number Splitting** (Brassard, Lütkenhaus, Mor, Sanders, PRL 85:1330, 2000).
  A weak-coherent BB84 source emits some multi-photon pulses (mean photon number μ); Eve
  splits off and stores a photon from each, learning those key bits WITHOUT introducing
  errors. Non-decoy BB84 must therefore discount the multi-photon contribution, which
  severely caps the secure key rate — especially at distance, where multi-photon pulses
  survive channel loss better. **Signature: the secure key RATE collapses while QBER stays
  normal** (the link looks healthy). **Countermeasure: decoy states** (Lo, Ma, Chen, PRL
  94:230504, 2005; Wang, PRL 94:230503, 2005) let Alice/Bob estimate the true single-photon
  yield and recover near-full rate. This module replaces the old flat 15% key-rate
  cap with a PHYSICAL secure-fraction model (:mod:`quam.quantum.pns`, GLLP + decoy +
  SARG04) that depends on the source's photon statistics (μ), the channel transmittance
  (distance/loss), the protocol (SARG04/COW are PNS-robust; BB84 is not), and whether decoy
  is on — so BB84's secure key collapses with distance while SARG04 retains more, and
  ``decoy_state=True`` restores it by switching the single-photon yield from a pessimistic
  lower bound to the measured value (a REAL countermeasure, not a boolean multiplier).
* **Trojan-horse attack** (Gisin, Fasel, Kraus, Zbinden, Ribordy, PRA 73:022320, 2006;
  Jain et al. 2014). Eve injects bright light into Alice's/Bob's apparatus and reads the
  back-reflections to learn basis/setting choices — an information leak that also disturbs
  the channel. **Signature: raised QBER / reduced secret fraction.** **Countermeasure: an
  optical isolator + attenuator + watchdog** on the entry port — modeled as an ``isolator``
  toggle.

**What this provider does (opt-in, ``params["quantum_channel_attack"]``):** it runs AFTER
the quantum provider (which publishes ``world.quantum.link_qber`` + ``link_key_rate_bps``)
and BEFORE the key-consuming defenses, and applies the attack signature to those published
values on each targeted link. Absent the param it is inert (byte-identical). **No
ground-truth peeking:** it authors its own physical channel perturbation; never reads
``is_attack``/``attack_label`` (AST-checked).

--------------------------------------------------------------------------------
Cited vs project-own: the ATTACKS + COUNTERMEASURES are cited above. The PNS severity is
now a PHYSICAL model (:mod:`quam.quantum.pns`, GLLP/decoy/SARG04, cited there), grounded in
the source's photon statistics + distance + protocol rather than a flat constant; only the
phase-error ≈ QBER approximation and the "SARG04 two-photon pulses are secure" simplification
remain project-own (flagged in that module). ``trojan_qber_leak`` — the QBER increase from
the Trojan info leak — is still a PROJECT-OWN modeled severity, flagged like
``kak_math.QBER_eff`` / the MadIoT/Aurora magnitudes.
"""
from __future__ import annotations

import random
from typing import Any, Dict

from quam.core import Provider, WorldState
from quam.core.loop_keys import QUANTUM_CHANNEL_STATS
from quam.quantum.analytic import (
    QKDLinkParameters,
    clamp,
    fidelity_from_qber,
    resolve_noise_model,
)
from quam.quantum.pns import channel_transmittance, pns_key_fraction


# Per-link geometry defaults, reused from the analytic backend so this provider and
# the quantum providers share one source of truth (no re-derivation).
_DEFAULT_DISTANCE_KM: float = 10.0
_FIBER_LOSS_DB_PER_KM: float = QKDLinkParameters().fiber_loss_db_per_km
_DEFAULT_MEAN_PHOTON_NUM: float = QKDLinkParameters().mean_photon_number
# e_det fallback (used only if a link is missing from world.quantum.link_qber): a
# small healthy QBER, matching the analytic cold-start convention.
_DEFAULT_E_DET: float = 0.02
# QBER increase from a Trojan-horse info leak (no isolator). Kept below the ~0.11 BB84 abort
# so it degrades the secret fraction without trivially aborting the link.
_TROJAN_QBER_LEAK: float = 0.04


class QuantumChannelAttackProvider(Provider):
    """PNS / Trojan-horse attack on the QKD channel (opt-in, inert by default)."""

    name = "quantum_channel_threat"

    def __init__(self) -> None:
        self.active = False
        self.attack = "pns"
        self.decoy_state = False        # PNS countermeasure (a REAL one now, E1)
        self.isolator = False           # Trojan countermeasure
        # M4: the PNS severity is a PHYSICAL model by default. This override is an
        # explicit, NON-physical escape hatch (pin a flat fraction); None -> physical.
        self.pns_key_fraction_override = None
        self.protocol = "bb84"          # PNS-robustness is protocol-dependent (M4)
        self.mean_photon_num = _DEFAULT_MEAN_PHOTON_NUM
        self.distances: Dict[str, float] = {}
        self.trojan_qber_leak = _TROJAN_QBER_LEAK
        self.start_s = 0.0
        self.end_s = 1e18
        self._noise_model = None
        self._hw = None                 # QKD hardware preset (realism knob)
        self.stats: Dict[str, Any] = {"qc_ticks": 0}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = p.get("quantum_channel_attack", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.attack = str(cfg.get("attack", "pns")).lower()
        self.decoy_state = bool(cfg.get("decoy_state", False))
        self.isolator = bool(cfg.get("isolator", False))
        # M4: default PNS severity is physical; a scenario may still pin a flat
        # fraction via ``pns_key_fraction`` (a non-physical escape hatch).
        _ov = cfg.get("pns_key_fraction", None)
        self.pns_key_fraction_override = None if _ov is None else float(_ov)
        self.protocol = str(cfg.get("protocol", "bb84")).lower()
        self.mean_photon_num = float(
            cfg.get("mean_photon_num", p.get("mean_photon_num", _DEFAULT_MEAN_PHOTON_NUM)))
        self.distances = self._resolve_distances(p.get("quantum_link_distance_km"))
        from quam.quantum.analytic import resolve_hardware
        self._hw = resolve_hardware(p.get("quantum_hardware"), p)
        self.trojan_qber_leak = float(cfg.get("trojan_qber_leak", _TROJAN_QBER_LEAK))
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self._noise_model = resolve_noise_model(p.get("quantum_noise_model"))
        self.stats.update({"attack": self.attack, "decoy_state": self.decoy_state,
                           "isolator": self.isolator, "protocol": self.protocol})

    @staticmethod
    def _resolve_distances(value) -> Dict[str, float]:
        """Per-link fibre distances from a scenario param (dict or scalar).

        Mirrors ``AnalyticQuantumLinkProvider._resolve_distances``: a dict is used
        as-is; a scalar becomes a default applied to every link (returned under the
        ``""`` key and consulted as a fallback); absent -> empty (every link uses
        ``_DEFAULT_DISTANCE_KM``).
        """
        if isinstance(value, dict):
            return {str(k): float(v) for k, v in value.items()}
        if isinstance(value, (int, float)):
            return {"": float(value)}
        return {}

    def _distance_km(self, link: str) -> float:
        return float(self.distances.get(link, self.distances.get("", _DEFAULT_DISTANCE_KM)))

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["qc_ticks"] = int(self.stats.get("qc_ticks", 0)) + 1
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra[QUANTUM_CHANNEL_STATS] = dict(self.stats)
            return

        link_qber = getattr(world.quantum, "link_qber", None) or {}
        link_rate = getattr(world.quantum, "link_key_rate_bps", None)
        link_fid = getattr(world.quantum, "link_fidelity", None)

        if self.attack == "pns":
            # Eve harvests multi-photon key -> the secure RATE is capped, QBER
            # unchanged (the link looks healthy). The surviving secure fraction is
            # PHYSICAL (M4): it depends on the source photon statistics (mu), the
            # per-link transmittance (distance/loss), the protocol (SARG04/COW keep
            # the two-photon yield; BB84 does not), and whether decoy is on. Decoy
            # is a REAL countermeasure (E1): it switches the single-photon yield
            # from a pessimistic lower bound to the measured value, restoring rate.
            factors: Dict[str, float] = {}
            if isinstance(link_rate, dict):
                for link in list(link_rate.keys()):
                    if self.pns_key_fraction_override is not None:
                        factor = clamp(self.pns_key_fraction_override, 0.0, 1.0)
                    else:
                        hw = self._hw
                        eta = channel_transmittance(
                            self._distance_km(link), _FIBER_LOSS_DB_PER_KM)
                        e_det = float(link_qber.get(link, _DEFAULT_E_DET))
                        if hw is not None and (hw.dark_count_yield or hw.detector_efficiency is not None):
                            # Realistic hardware: detector efficiency scales the gain, Y0 is the
                            # opt-in dark-count term.
                            if hw.fiber_loss_db_per_km is not None:
                                eta = channel_transmittance(self._distance_km(link), hw.fiber_loss_db_per_km)
                            if hw.detector_efficiency is not None:
                                eta *= hw.detector_efficiency
                            # The published link QBER is the EFFECTIVE one,
                            # (e0 Y0 + e_det eta) / (Y0 + eta). Invert it so Y0 is counted once
                            # (pns_key_fraction adds the dark-count term itself); attacker-added
                            # QBER stays in e_det.
                            y0 = float(hw.dark_count_yield or 0.0)
                            if y0 > 0.0 and eta > 0.0:
                                e_det = clamp((e_det * (y0 + eta) - 0.5 * y0) / eta, 0.0, 0.5)
                            factor = pns_key_fraction(
                                self.protocol, self.mean_photon_num, eta, e_det,
                                decoy=self.decoy_state, y0=hw.dark_count_yield)
                        else:
                            factor = pns_key_fraction(
                                self.protocol, self.mean_photon_num, eta, e_det,
                                decoy=self.decoy_state)
                    link_rate[link] = float(link_rate[link]) * factor
                    factors[link] = round(factor, 4)
            self.stats["pns_rate_factors"] = factors
            self.stats["pns_protocol"] = self.protocol
            self.stats["pns_mean_photon_num"] = round(self.mean_photon_num, 4)

        elif self.attack == "trojan":
            # Bright-light info leak -> raised QBER (secret fraction / rate fall). An
            # isolator blocks the injected light -> no leak.
            leak = 0.0 if self.isolator else max(0.0, self.trojan_qber_leak)
            for link in list(link_qber.keys()):
                q = min(0.5, float(link_qber[link]) + leak)
                link_qber[link] = q
                if isinstance(link_fid, dict) and link in link_fid:
                    link_fid[link] = fidelity_from_qber(q, self._noise_model)
                # A higher QBER also erodes the published secret-key rate (the defenses
                # refill from it): scale by the fractional secret-fraction loss.
                if isinstance(link_rate, dict) and link in link_rate and leak > 0.0:
                    from quam.quantum.analytic import secret_fraction_bb84
                    base_r = secret_fraction_bb84(max(0.0, q - leak))
                    new_r = secret_fraction_bb84(q)
                    if base_r > 0:
                        link_rate[link] = float(link_rate[link]) * (new_r / base_r)
            self.stats["trojan_qber_leak"] = round(leak, 4)

        world.extra[QUANTUM_CHANNEL_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["quantum_channel"] = dict(self.stats)


__all__ = ["QuantumChannelAttackProvider"]
