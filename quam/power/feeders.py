"""Distribution-feeder builders for :mod:`quam.power.solver`.

Honest naming
-------------
pandapower does **not** ship the OpenDSS *IEEE 13/34/123 radial distribution*
test feeders by name, so this module exposes the feeders it actually builds
under **their real names**, all of which are genuine **distribution-class**
networks (bus voltages <= ~35 kV — not transmission):

    cigre_mv       CIGRE MV benchmark        15 buses   20 kV     [small]
    case33bw       IEEE 33-bus dist. feeder  33 buses   12.66 kV  [medium]
    mv_oberrhein   Oberrhein MV grid        179 buses   20 kV     [large]

The ``ieee13 | ieee34 | ieee123`` strings from ``ScenarioConfig.feeder`` are
kept as **backward-compatible size-tier aliases** that resolve to the
distribution feeders above (small/medium/large) — but nothing here or in the
solver claims these are "the IEEE feeders". The previous large-tier choice
(``case118``) was an IEEE-118 *transmission* system (138-345 kV) and has been
**replaced** by ``mv_oberrhein`` (20 kV distribution).

Electrical coupling
-------------------
So that a microgrid's dispatch (and a defense-accepted forced shed) *measurably*
moves the power solve, each feeder carries:

  * ``strip_stock`` — deactivate the feeder's stock loads/sgens so the
    microgrids **are** the feeder's load/DER (used where it keeps the solve
    well-conditioned: cigre_mv, case33bw). Left off for mv_oberrhein, whose
    meshed dual-infeed topology needs its native loads to stay conditioned.
  * ``injection_scale`` — a per-feeder gain applied by the solver to the MW
    written into pandapower (NOT to the reported ``served_kw``/``shed_kw`` — the
    boundary numbers stay equal to the analytic backend). Calibrated so a forced
    50 % shed on a microgrid moves its host bus by **>= 0.01 pu** while all bus
    voltages stay within 0.9-1.1 pu across the load range.

Everything is defensive: if a mapped ``pandapower.networks`` builder is missing,
the next candidate is tried, and finally a small hand-built radial feeder. A
**lazy** ``import pandapower`` inside each function lets this module import even
when pandapower is absent (the solver only calls in after confirming the import).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple


@dataclass
class FeederInfo:
    """Metadata about a built feeder, used to place + scale microgrids."""

    name: str                       # honest feeder name actually built
    builder: str                    # pandapower builder used / "synthetic"
    pcc_bus: int                    # slack / point-of-common-coupling bus
    load_buses: List[int] = field(default_factory=list)  # candidate MG host buses
    n_buses: int = 0
    # electrical-coupling controls (see module docstring)
    strip_stock: bool = False       # were stock loads/sgens deactivated?
    injection_scale: float = 1.0    # MW gain applied to MG injections in the solve
    pf_init: str = "auto"           # runpp init strategy for this feeder


# Aliases: accept both honest names and legacy size-tier (ieee*) selectors.
# value = (canonical_name, [builder candidates], strip_stock, injection_scale, pf_init).
# First importable builder wins; a synthetic radial feeder is the final fallback.
_FEEDER_SPECS: Dict[str, Tuple[str, List[str], bool, float, str]] = {
    # honest names
    "cigre_mv":     ("cigre_mv",     ["create_cigre_network_mv"],             True,  10.0, "auto"),
    "case33bw":     ("case33bw",     ["case33bw"],                            True,  25.0, "auto"),
    "mv_oberrhein": ("mv_oberrhein", ["mv_oberrhein"],                        False, 40.0, "auto"),
    # backward-compatible size-tier aliases (small / medium / large)
    "ieee13":       ("cigre_mv",     ["create_cigre_network_mv"],             True,  10.0, "auto"),
    "ieee34":       ("case33bw",     ["case33bw", "create_cigre_network_mv"], True,  25.0, "auto"),
    "ieee123":      ("mv_oberrhein", ["mv_oberrhein", "case33bw"],            False, 40.0, "auto"),
    "small":        ("cigre_mv",     ["create_cigre_network_mv"],             True,  10.0, "auto"),
    "medium":       ("case33bw",     ["case33bw"],                            True,  25.0, "auto"),
    "large":        ("mv_oberrhein", ["mv_oberrhein"],                        False, 40.0, "auto"),
}

_DEFAULT_SPEC = ("cigre_mv", ["create_cigre_network_mv"], True, 10.0, "auto")


def _load_buses_from_net(net) -> List[int]:
    """Distinct load-carrying buses in first-appearance order.

    Uses **all** load rows (including any we later deactivate via ``strip_stock``)
    so microgrid host buses are stable regardless of stock-load state. Falls back
    to every non-slack bus if the feeder declares no loads.
    """
    seen: List[int] = []
    load_df = getattr(net, "load", None)
    if load_df is not None and len(load_df) > 0:
        for b in load_df.bus.tolist():
            b = int(b)
            if b not in seen:
                seen.append(b)
    if not seen:
        ext = set(int(b) for b in net.ext_grid.bus.tolist()) if len(net.ext_grid) else set()
        seen = [int(b) for b in net.bus.index.tolist() if int(b) not in ext]
    return seen


def _pcc_bus_from_net(net) -> int:
    """Point of common coupling = the (first) external-grid / slack bus."""
    if len(getattr(net, "ext_grid", [])) > 0:
        return int(net.ext_grid.bus.iloc[0])
    return int(net.bus.index[0])


def build_synthetic_feeder(n_buses: int = 6):
    """A minimal solvable radial LV feeder (last-resort fallback).

    A slack ext_grid at bus 0 feeds a radial chain of ``n_buses`` buses via
    simple R-L lines, each downstream bus carrying a small load + sgen. Returns a
    pandapower ``net`` (ext_grid at bus 0, loads/sgens on buses 1..n-1).
    """
    import pandapower as pp

    n_buses = max(3, int(n_buses))
    net = pp.create_empty_network(name="quam_synthetic_radial", sn_mva=1.0)
    buses = [pp.create_bus(net, vn_kv=20.0, name=f"bus{i}") for i in range(n_buses)]
    pp.create_ext_grid(net, bus=buses[0], vm_pu=1.0, name="PCC")
    for i in range(1, n_buses):
        pp.create_line_from_parameters(
            net, from_bus=buses[i - 1], to_bus=buses[i],
            length_km=0.5, r_ohm_per_km=0.4, x_ohm_per_km=0.3,
            c_nf_per_km=0.0, max_i_ka=1.0, name=f"line{i - 1}-{i}",
        )
        pp.create_load(net, bus=buses[i], p_mw=0.05, q_mvar=0.01, name=f"load{i}")
        pp.create_sgen(net, bus=buses[i], p_mw=0.0, q_mvar=0.0, name=f"sgen{i}")
    return net


def _build_named(pp, nw, builder_name: str):
    """Build one pandapower network by builder name (DER off for CIGRE MV)."""
    fn: Optional[Callable] = getattr(nw, builder_name, None)
    if fn is None:
        return None
    if builder_name == "create_cigre_network_mv":
        # No stock DER: the microgrids are the feeder's DER.
        return fn(with_der=False)
    return fn()


def build_feeder(feeder_name: str) -> Tuple[object, FeederInfo]:
    """Build a distribution feeder for a logical/honest feeder name.

    Resolves the name (honest or size-tier alias) to a spec, tries its builder
    candidates in order, and — if ``strip_stock`` — deactivates the feeder's
    stock loads/sgens so the microgrids become the feeder's load/DER. Degrades to
    the next candidate on any failure and finally to :func:`build_synthetic_feeder`.
    Returns ``(net, FeederInfo)``.

    Raises :class:`ImportError` only if pandapower itself is not importable — the
    caller (``SolverPowerProvider.setup``) treats that as "use analytic fallback".
    """
    import pandapower as pp  # noqa: F401  (raises ImportError -> caller falls back)
    import pandapower.networks as nw

    key = (feeder_name or "cigre_mv").strip().lower()
    canonical, candidates, strip_stock, injection_scale, pf_init = _FEEDER_SPECS.get(
        key, _DEFAULT_SPEC
    )

    for builder_name in candidates:
        try:
            net = _build_named(pp, nw, builder_name)
            if net is None:
                continue
            load_buses = _load_buses_from_net(net)  # capture BEFORE any strip
            if not load_buses:
                continue
            if strip_stock:
                # Deactivate stock loads/sgens: microgrids replace them as the
                # feeder's load + DER, so their dispatch dominates the solve.
                if len(getattr(net, "load", [])) > 0:
                    net.load["in_service"] = False
                if len(getattr(net, "sgen", [])) > 0:
                    net.sgen["in_service"] = False
            info = FeederInfo(
                name=canonical,
                builder=builder_name,
                pcc_bus=_pcc_bus_from_net(net),
                load_buses=load_buses,
                n_buses=int(len(net.bus)),
                strip_stock=strip_stock,
                injection_scale=float(injection_scale),
                pf_init=pf_init,
            )
            return net, info
        except Exception:
            continue  # try the next candidate builder

    # Last resort: synthetic radial feeder (never strips; modest scale).
    net = build_synthetic_feeder(n_buses=6)
    info = FeederInfo(
        name="synthetic",
        builder="synthetic",
        pcc_bus=_pcc_bus_from_net(net),
        load_buses=_load_buses_from_net(net),
        n_buses=int(len(net.bus)),
        strip_stock=False,
        injection_scale=10.0,
        pf_init="auto",
    )
    return net, info


# ---------------------------------------------------------------------------
# custom / imported feeders from a DeploymentSpec FeederSpec
# ---------------------------------------------------------------------------

def build_custom_feeder(feeder: Dict) -> Tuple[object, FeederInfo]:
    """Build a pandapower net from an inline custom ``FeederSpec`` dict
    (buses + lines + pcc), reusing the SAME create_* primitives as
    :func:`build_synthetic_feeder`. Returns ``(net, FeederInfo)``.

    ``feeder`` is the serialized ``FeederSpec``:
    ``{buses:[{name,vn_kv}], lines:[{name,from_bus,to_bus,length_km,r,x,c_nf,
    max_i_ka}], pcc, sn_mva, injection_scale}``. Each non-PCC bus gets a
    stub load + sgen so a microgrid's dispatch has somewhere to attach (the
    solver overwrites these per tick via ``_set_load_mw``/``_set_sgen_mw``).
    """
    import pandapower as pp

    buses = feeder.get("buses", []) or []
    lines = feeder.get("lines", []) or []
    pcc_name = feeder.get("pcc")
    if not buses or pcc_name is None:
        raise ValueError("build_custom_feeder: need at least one bus and a `pcc`")

    net = pp.create_empty_network(name="quam_custom", sn_mva=float(feeder.get("sn_mva", 1.0)))
    name_to_idx: Dict[str, int] = {}
    for b in buses:
        idx = pp.create_bus(net, vn_kv=float(b.get("vn_kv", 20.0)), name=str(b["name"]))
        name_to_idx[str(b["name"])] = idx

    if pcc_name not in name_to_idx:
        raise ValueError(f"build_custom_feeder: pcc {pcc_name!r} is not a declared bus")
    pp.create_ext_grid(net, bus=name_to_idx[str(pcc_name)], vm_pu=1.0, name="PCC")

    for ln in lines:
        pp.create_line_from_parameters(
            net,
            from_bus=name_to_idx[str(ln["from_bus"])],
            to_bus=name_to_idx[str(ln["to_bus"])],
            length_km=float(ln.get("length_km", 0.5)),
            r_ohm_per_km=float(ln.get("r", 0.4)),
            x_ohm_per_km=float(ln.get("x", 0.3)),
            c_nf_per_km=float(ln.get("c_nf", 0.0)),
            max_i_ka=float(ln.get("max_i_ka", 1.0)),
            name=str(ln.get("name", "line")),
        )

    # Stub load+sgen on each non-PCC bus (overwritten per tick by the solver).
    pcc_idx = name_to_idx[str(pcc_name)]
    for name, idx in name_to_idx.items():
        if idx == pcc_idx:
            continue
        pp.create_load(net, bus=idx, p_mw=0.05, q_mvar=0.01, name=f"load_{name}")
        pp.create_sgen(net, bus=idx, p_mw=0.0, q_mvar=0.0, name=f"sgen_{name}")

    info = FeederInfo(
        name="custom",
        builder="custom",
        pcc_bus=pcc_idx,
        load_buses=_load_buses_from_net(net),
        n_buses=int(len(net.bus)),
        strip_stock=False,
        injection_scale=float(feeder.get("injection_scale") or 10.0),
        pf_init="auto",
    )
    return net, info


def build_imported_feeder(import_ref: Dict, injection_scale: Optional[float] = None) -> Tuple[object, FeederInfo]:
    """Build a pandapower net from an external file (``{format, path}``), using
    pandapower's own importers (``from_json``/``from_excel``/``from_mpc``/
    ``from_ppc`` — all present in the pinned pandapower 3.1.2). Returns
    ``(net, FeederInfo)`` with the PCC/load buses derived from the imported net.
    """
    import pandapower as pp

    fmt = str((import_ref or {}).get("format", "")).lower()
    path = (import_ref or {}).get("path")
    if not path:
        raise ValueError("build_imported_feeder: import_ref.path is required")

    if fmt == "json":
        net = pp.from_json(path)
    elif fmt == "excel":
        net = pp.from_excel(path)
    elif fmt in ("mpc", "matpower"):
        from pandapower.converter import from_mpc
        net = from_mpc(path)
    elif fmt in ("ppc", "pypower"):
        from pandapower.converter import from_ppc
        net = from_ppc(path)
    else:
        raise ValueError(f"build_imported_feeder: unsupported format {fmt!r} (json|excel|mpc|ppc)")

    info = FeederInfo(
        name=f"imported_{fmt}",
        builder=f"import_{fmt}",
        pcc_bus=_pcc_bus_from_net(net),
        load_buses=_load_buses_from_net(net),
        n_buses=int(len(net.bus)),
        strip_stock=False,
        injection_scale=float(injection_scale if injection_scale is not None else 1.0),
        pf_init="auto",
    )
    return net, info


def build_deployment_feeder(feeder: Dict) -> Tuple[object, FeederInfo]:
    """Dispatch a serialized deployment ``FeederSpec`` to the right builder:
    inline custom (`buses`/`lines`) → :func:`build_custom_feeder`; `import_ref`
    → :func:`build_imported_feeder`; else the `catalog` name → :func:`build_feeder`.
    """
    if feeder.get("import_ref"):
        return build_imported_feeder(feeder["import_ref"], injection_scale=feeder.get("injection_scale"))
    if feeder.get("buses") or feeder.get("lines"):
        return build_custom_feeder(feeder)
    return build_feeder(str(feeder.get("catalog") or "cigre_mv"))
