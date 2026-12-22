"""Frequency-transient micro-experiments — the swing model without the co-simulation.

Drives :class:`~quam.power.dynamics.TransientDynamics` directly, so a generation
loss or demand surge can be studied as a frequency trajectory (nadir, ROCOF,
staged UFLS, IEEE 1547 ride-through and UF2 collapse) in milliseconds.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from quam.power.dynamics import TransientDynamics, TransientDynamicsConfig

__all__ = ["frequency_response"]


def frequency_response(
    *,
    gen_kw: float = 500.0,
    load_kw: float = 500.0,
    smr_kw: float = 0.0,
    solar_kw: float = 0.0,
    wind_kw: float = 0.0,
    gen_loss_kw: float = 0.0,
    load_surge_kw: float = 0.0,
    at_s: float = 5.0,
    horizon_s: float = 60.0,
    dt_s: float = 0.5,
    islanded: bool = True,
    config: Optional[TransientDynamicsConfig] = None,
) -> Dict[str, Any]:
    """Apply a step disturbance and return the frequency trajectory plus final stats.

    ``gen_loss_kw`` models a breaker/generation trip (Aurora, Industroyer);
    ``load_surge_kw`` models a demand surge (MadIoT). Both take effect at ``at_s``.
    The mix matters: ``solar_kw``/``wind_kw`` are grid-following and contribute
    essentially no inertia, so the same disturbance falls faster in a PV-heavy mix
    than behind an SMR.

    Returns ``{"t_s": [...], "freq_hz": [...], "stats": {...}}`` where ``stats`` is
    the model's own snapshot (nadir, 0.5 s ROCOF, UFLS stage, collapse flag).
    """
    if not dt_s > 0:
        raise ValueError("dt_s must be positive")
    dyn = TransientDynamics(config or TransientDynamicsConfig())
    times: List[float] = []
    freqs: List[float] = []
    t = 0.0
    while t < horizon_s:
        disturbed = t >= at_s
        dyn.step(
            t_s=t, dt_s=dt_s,
            gen_kw=gen_kw - (gen_loss_kw if disturbed else 0.0),
            load_kw=load_kw + (load_surge_kw if disturbed else 0.0),
            smr_kw=smr_kw, solar_kw=solar_kw, wind_kw=wind_kw,
            is_islanded=islanded,
        )
        times.append(round(t, 4))
        freqs.append(float(dyn.frequency_hz))
        t += dt_s
    final = dyn.get_stats()
    # ``freq_nadir_hz`` is the model's own tracked minimum (it sees the sub-steps
    # between our samples, so it is <= min(freqs)); expose both under plain names.
    final["nadir_hz"] = final.get("freq_nadir_hz")
    final["rocof_hz_s"] = float(final.get("freq_max_rocof_hz_s", 0.0))
    return {"t_s": times, "freq_hz": freqs, "stats": final}
