"""Which links carry QKD, and what QDS can protect on them (I2).

WHY THIS MODULE EXISTS
----------------------
The communication network already builds three real inter-MGCC layouts, chosen by the
coordination mode (``quam.net.builder._peer_edges``): a STAR for ``centralized`` (hub =
mg0's MGCC), a RING for ``decentralized``, a MESH (ring + chords) for ``consensus``.
The QKD layer ignored them. The quantum provider and every QDS key store keyed only the
chain ``mg{i}-mg{i+1}``, so on a ring the closing link carried commands but no key, and on
a star the hub's links to mg2, mg3 ... carried no key at all.

This module lets the QKD link set follow the real architecture (opt-in; the chain stays
the default, byte-identical), and adds a QKD-only WITNESS node: a notary that shares QKD
keys with microgrids and can act as QDS's third party, but issues no commands.

THE PROTECTION RULE
-------------------
The project's QDS is three-party OTUH-QDS (``quam.quantum.primitives.qds_math``, cited
to NSR 2023 nwac228 / arXiv 2301.01132): Alice signs for Bob, and the signature needs
QKD keys Alice-Bob AND Alice-Charlie, with Charlie != Bob.

A command flow ``a -> t`` is QDS-SIGNABLE when the link ``a-t`` is keyed and ``a`` has
another keyed link to some ``c != t``. (With TRUSTED RELAYS, the variant real QKD
networks use, ``a`` and ``t`` need only be connected through keyed links, in a keyed
component of at least three nodes; every relay then learns the key.)

WHO MAY ISSUE COMMANDS decides which flows exist. Every SL profile arms IEC 62351-8
RBAC, whose allowed source is the command authority (``quam.defenses.provider``): mg0
under the default ``command_authority="cluster"``, the DERMS under ``"utility"`` (I5,
below). A forger must claim to be an allowed source. A target ``t`` is PROTECTED when, for every
allowed source ``a != t``, the flow ``a -> t`` is signable. Then QDS can be REQUIRED at
``t``: every forgery fails (the forger holds no QKD key) and no legitimate command is
blocked. If one allowed source cannot sign to ``t``, requiring QDS there blocks that
source's real commands, so ``t`` either gives up availability or falls back to classical
authentication, which a forger with the recovered classical key defeats.

This SUPERSEDES H4's rule, which counted ``t`` as protected when ``t`` itself could sign
(both chain links keyed). With the simulator's actual command authority (mg0) on a chain,
the true answer is starker: mg0 is an endpoint with one neighbour, so it has no Charlie
and can sign to NO ONE, and it has no direct QKD link to mg2, mg3 ... at all. QDS on a
chain protects nothing.

Pure: no WorldState, no I/O.
"""

from __future__ import annotations

from itertools import combinations
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

__all__ = [
    "WITNESS_ID", "ARCHITECTURES", "link_key", "link_ends", "chain_links", "peer_links",
    "architecture", "resolve_qkd_links", "neighbours", "charlie_for_links",
    "flow_signable", "targets", "protected_mgs", "protected_mgs_signer_rule", "frontier",
    "controller_of", "field_links", "relay_protected",
    "configured_keyed_links", "uses_quantum_keys",
    "DERMS_ID", "COMMAND_AUTHORITIES", "command_authority", "authorities",
    "command_flows", "flow_links", "unsignable_flows",
]

# The utility control centre's distribution-management node (``quam.net.builder``).
DERMS_ID = "derms"

# The QKD-only witness (notary) node. It holds QKD keys and can be QDS's Charlie, but it
# is not a microgrid and issues no commands, so its links add no inbound attack path.
WITNESS_ID = "qw"

# name -> (coordination the comms layer uses, witness attachment)
ARCHITECTURES: Dict[str, Tuple[str, str]] = {
    "chain": ("chain", "none"),            # the legacy radial line (QKD default)
    "star": ("centralized", "none"),       # hub-and-spoke, hub = mg0 (SCADA shape)
    # I5: the DERMS star -- the utility control centre linked to every microgrid
    # controller. The command graph when the DERMS holds command authority.
    "utility": ("utility", "none"),
    # P1.4: the utility deployment for PURE QUANTUM C, which has no source ACL, so every
    # microgrid controller may command every other AND the DERMS commands them all: the
    # DERMS star plus a link between every pair of controllers, N(N+1)/2 links.
    "utility_mesh": ("utility_mesh", "none"),
    "ring": ("decentralized", "none"),
    "mesh": ("consensus", "none"),         # ring + chords
    # "+witness": a QKD-only notary that MAY be keyed to any microgrid. Its links are
    # CANDIDATES; the frontier search keeps only those that help.
    "chain+witness": ("chain", "all"),
    "ring+witness": ("decentralized", "all"),
    "star+witness": ("centralized", "all"),
}


def _order(node: str) -> Tuple[int, int, str]:
    s = str(node)
    if s.startswith("mg") and s[2:].isdigit():
        return (0, int(s[2:]), s)
    return (1, 0, s)


def link_key(a: str, b: str) -> str:
    """Canonical key for the link between ``a`` and ``b`` (either order).

    Microgrids by index first, other nodes after, by name. For two microgrids this is
    exactly ``quam.proto.quantum.qds.chain_link``'s ``mg{lo}-mg{hi}``.
    """
    lo, hi = sorted((str(a), str(b)), key=_order)
    return f"{lo}-{hi}"


def link_ends(link: str) -> Tuple[str, str]:
    a, b = str(link).split("-", 1)
    return a, b


def chain_links(n: int) -> List[str]:
    return [link_key(f"mg{i}", f"mg{i + 1}") for i in range(max(0, int(n) - 1))]


def peer_links(n: int, coordination: str) -> List[str]:
    """The inter-MGCC links the comms layer actually builds for ``coordination``.

    Delegates to ``quam.net.builder._peer_edges`` over microgrid ids, so the QKD layer
    and the comms layer can never drift apart. ``"chain"`` is the legacy line.
    """
    if str(coordination).lower() == "chain":
        return chain_links(n)
    if str(coordination).lower() == "utility":
        return [link_key(DERMS_ID, f"mg{i}") for i in range(int(n))]
    if str(coordination).lower() == "utility_mesh":
        return peer_links(n, "utility") + [link_key(f"mg{i}", f"mg{j}")
                                           for i in range(int(n)) for j in range(i + 1, int(n))]
    from quam.net.builder import _peer_edges
    mgs = [f"mg{i}" for i in range(int(n))]
    out: List[str] = []
    for a, b in _peer_edges(mgs, coordination):
        k = link_key(a, b)
        if k not in out:
            out.append(k)
    return out


def architecture(n: int, name: str) -> Dict[str, Any]:
    """Comms links (carry commands) and witness links (QKD only) of an architecture."""
    key = str(name).lower()
    if key not in ARCHITECTURES:
        raise ValueError(f"unknown architecture {name!r}; known {sorted(ARCHITECTURES)}")
    coordination, attach = ARCHITECTURES[key]
    comms = peer_links(n, coordination)
    if attach == "all":
        wit = [link_key(WITNESS_ID, f"mg{i}") for i in range(int(n))]
    else:
        wit = []
    return {"name": key, "n": int(n), "coordination": coordination,
            "comms_links": comms, "witness_links": wit,
            "all_links": comms + [w for w in wit if w not in comms]}


def resolve_qkd_links(params: Mapping[str, Any], n: int) -> Optional[List[str]]:
    """The QKD-keyed link set a scenario asks for, or ``None`` for the legacy chain.

    * ``params["qkd_links"]``: an explicit list (canonicalised), e.g. a selective
      deployment ``["mg0-mg1", "mg0-qw"]``.
    * ``params["qkd_topology"]``: an architecture name; every one of its links is keyed.
    * neither: ``None``, meaning the legacy chain everywhere (byte-identical).
    """
    explicit = params.get("qkd_links")
    if explicit:
        out: List[str] = []
        for lk in explicit:
            a, b = link_ends(str(lk))
            k = link_key(a, b)
            if k not in out:
                out.append(k)
        return out
    topo = params.get("qkd_topology")
    if topo:
        return list(architecture(n, str(topo))["all_links"])
    return None


def configured_keyed_links(params: Mapping[str, Any], n: int) -> List[str]:
    """Every QKD link a scenario configures: the explicit or architecture links, else the
    legacy chain the quantum provider keys by default (P1.3's cost unit).

    Read from CONFIGURATION, never from key rates: an installed link that is down, or whose
    key rate an attack has driven to zero, is still paid for.
    """
    keyed = resolve_qkd_links(params, n)
    return list(keyed) if keyed is not None else chain_links(max(2, int(n)))


def uses_quantum_keys(params: Mapping[str, Any]) -> bool:
    """Does any ARMED defense draw QKD key: QDS command signing, QMA, Q-BA, or
    QMA-authenticated SIS programming? A classical or PQC arm draws none.

    Each test is the provider's own configuration-level activation predicate
    (``QMAProvider`` / ``ByzantineAgreementProvider`` in ``quam.scenarios.runner``,
    ``SISProvider`` in ``quam.power.sis``, the defense provider's ``command_signing``), so
    an empty or disabled block is not charged. Backend-dependent disarming at run time (QMA
    needs the solver's estimator) is not read here: cost follows configuration.
    """
    def armed(v: Any) -> bool:             # QMA and Q-BA: truthy, and not enabled=False
        return bool(v) and (not isinstance(v, Mapping) or bool(v.get("enabled", True)))
    sis = params.get("sis")
    sis_qma = (sis is not None and isinstance(sis, Mapping)
               and bool(sis.get("enabled_provider", True)) and bool(sis.get("qma_auth", False)))
    return (str(params.get("command_signing", "none")).lower() == "qds"
            or armed(params.get("qma")) or armed(params.get("byzantine_agreement"))
            or sis_qma)


def neighbours(node: str, keyed: Iterable[str]) -> List[str]:
    out: Set[str] = set()
    for lk in keyed:
        a, b = link_ends(lk)
        if a == node:
            out.add(b)
        elif b == node:
            out.add(a)
    return sorted(out, key=_order)


def charlie_for_links(signer: str, bob: str, keyed: Iterable[str]) -> Optional[str]:
    """QDS's third party for ``signer -> bob`` over an arbitrary keyed link set.

    The signer's lowest-ordered keyed neighbour other than Bob. On the chain this equals
    ``qds.charlie_for`` (neighbours ``i-1`` then ``i+1``), which the self-test checks
    exhaustively. ``None`` when the signer has no second keyed neighbour.
    """
    for c in neighbours(str(signer), keyed):
        if c != str(bob):
            return c
    return None


def _component(node: str, keyed: Iterable[str]) -> Set[str]:
    keyed = list(keyed)
    seen, stack = {str(node)}, [str(node)]
    while stack:
        for nb in neighbours(stack.pop(), keyed):
            if nb not in seen:
                seen.add(nb)
                stack.append(nb)
    return seen


def flow_signable(a: str, t: str, keyed: Iterable[str], relay: bool = False) -> bool:
    """Can ``a`` QDS-sign a command for ``t`` over the keyed links?"""
    keyed = set(keyed)
    if relay:
        comp = _component(a, keyed)
        return str(t) in comp and len(comp) >= 3
    return link_key(a, t) in keyed and charlie_for_links(a, t, keyed) is not None


def targets(n: int, authorities: Sequence[str]) -> List[str]:
    """Microgrids that receive commands from at least one allowed source other than
    themselves (the others take no inter-MGCC commands, so nothing can be forged to them)."""
    auth = [str(a) for a in authorities]
    return [f"mg{i}" for i in range(int(n)) if any(a != f"mg{i}" for a in auth)]


def protected_mgs(n: int, keyed: Iterable[str], authorities: Sequence[str],
                  relay: bool = False) -> List[str]:
    """Targets for which EVERY allowed source can QDS-sign (see the module docstring)."""
    keyed = set(keyed)
    out = []
    for t in targets(n, authorities):
        if all(flow_signable(a, t, keyed, relay) for a in authorities if str(a) != t):
            out.append(t)
    return out


def protected_mgs_signer_rule(n: int, keyed: Iterable[str]) -> List[str]:
    """H4's (superseded) rule: ``t`` counts as protected when ``t`` has two keyed links.

    Kept only so the erratum can show the two rules side by side.
    """
    keyed = set(keyed)
    return [f"mg{i}" for i in range(int(n)) if len(neighbours(f"mg{i}", keyed)) >= 2]


def frontier(arch: Mapping[str, Any], harm: Mapping[str, float],
             authorities: Sequence[str], relay: bool = False) -> List[Dict[str, Any]]:
    """Best achievable security at every budget, by exhaustive search over link subsets.

    ``harm[t]`` is the measured harm a forged command does at ``t``. Security of a
    deployment = the harm at protected targets / the harm at all targets. Exhaustive, so
    the frontier is exact (every architecture here has at most 10 candidate links).
    """
    links = list(arch["all_links"])
    tg = targets(int(arch["n"]), authorities)
    total = sum(float(harm.get(t, 0.0)) for t in tg)
    rows: List[Dict[str, Any]] = []
    for k in range(len(links) + 1):
        best: Optional[Tuple[float, List[str], List[str]]] = None
        for subset in combinations(links, k):
            prot = protected_mgs(int(arch["n"]), subset, authorities, relay)
            sec = (sum(float(harm.get(t, 0.0)) for t in prot) / total) if total > 0 else 0.0
            cand = (round(sec, 9), sorted(subset), prot)
            if best is None or cand[0] > best[0]:
                best = cand
        rows.append({"cost_links": k, "security": best[0], "keyed": best[1],
                     "protected": best[2]})
    return rows


# ---------------------------------------------------------------------------
# Commands to a relay INSIDE a microgrid (I4, the G4 relay-row correction)
# ---------------------------------------------------------------------------
# The same recipient rule, one level down. A relay acts on commands from its
# microgrid's controller (``mgcc.mgX``, the QKD graph's node ``mgX``). QDS can only
# authenticate those commands at the relay if the controller->relay path is itself a
# keyed QKD link (``"mgX-ied.mgX.K"``) and the controller has a third party. The
# inter-controller links never touch the relay, so on every architecture above QDS
# does NOT protect a relay unless that "field" link is deployed and paid for.
#
# Field links terminate AT the relay: QKD to every IED is the idealised upper bound,
# not deployed practice. A deployment that terminates QKD at the substation gateway
# protects only against an attacker above the gateway.

def controller_of(relay: str) -> Optional[str]:
    """The QKD-graph node (``mgX``) whose controller commands ``relay`` (``ied.mgX.K``)."""
    import re
    m = re.search(r"mg\d+", str(relay))
    return m.group(0) if m else None


def field_links(relays: Iterable[str]) -> List[str]:
    """One keyed controller->relay link per relay (the cost of QDS reaching the field)."""
    out: List[str] = []
    for r in relays:
        c = controller_of(r)
        if c is not None:
            k = link_key(c, r)
            if k not in out:
                out.append(k)
    return out


def relay_protected(relay: str, keyed: Iterable[str]) -> bool:
    """Can the relay's controller QDS-sign a command FOR THE RELAY over the keyed links?"""
    c = controller_of(relay)
    return c is not None and flow_signable(c, str(relay), keyed)


# ---------------------------------------------------------------------------
# Who may issue commands (I5): the two command-authority modes
# ---------------------------------------------------------------------------
# ``cluster`` (default, today's model): one microgrid controller, mg0, commands the
#   others. Realistic for a SINGLE-OWNER cluster, e.g. a campus whose central plant
#   coordinates its building microgrids.
# ``utility``: the utility's DERMS commands every microgrid controller (the usual
#   hierarchy: ADMS/DERMS -> microgrid controller, IEEE 2030.7). Links between
#   microgrid controllers carry coordination data only: RBAC admits no controller as a
#   command source, so a peer command is refused.
COMMAND_AUTHORITIES: Tuple[str, ...] = ("cluster", "utility")


def command_authority(params: Mapping[str, Any]) -> str:
    mode = str(params.get("command_authority", "cluster") or "cluster").lower()
    if mode not in COMMAND_AUTHORITIES:
        raise ValueError(f"unknown command_authority {mode!r}; use one of {COMMAND_AUTHORITIES}")
    return mode


def authorities(mode: str) -> List[str]:
    """The RBAC allowed command sources for a command-authority mode."""
    return [DERMS_ID] if str(mode).lower() == "utility" else ["mg0"]



# ---------------------------------------------------------------------------
# Which command flows a deployment must authenticate (P1.4)
# ---------------------------------------------------------------------------
# The link count follows from the flows, not the other way round. With a source ACL (the
# SL profiles' RBAC, or ``authority_acl`` alone) only the command authority issues
# commands. Without one (pure quantum C) every microgrid controller may also command every
# other, so every ordered controller pair is a flow; under ``utility`` the DERMS flows come
# on top. At N = 4 that is 16 directed flows over 10 links, not the 6-link peer mesh the
# I5 report first charged (which carried no DERMS flow at all).

def command_flows(n: int, mode: str, source_acl: bool = True) -> List[Tuple[str, str]]:
    """Directed command flows ``(source, target)`` to microgrid controllers."""
    mgs = [f"mg{i}" for i in range(int(n))]
    flows = [(a, t) for a in authorities(mode) for t in mgs if a != t]
    if not source_acl:
        flows += [(a, t) for a in mgs for t in mgs if a != t and (a, t) not in flows]
    return flows


def flow_links(flows: Iterable[Tuple[str, str]]) -> List[str]:
    """The direct link each flow needs (QDS signs over a keyed link to the recipient)."""
    out: List[str] = []
    for a, t in flows:
        k = link_key(a, t)
        if k not in out:
            out.append(k)
    return out


def unsignable_flows(flows: Iterable[Tuple[str, str]], keyed: Iterable[str]) -> List[Tuple[str, str]]:
    """Flows the keyed links cannot QDS-sign: no direct link, or no third party."""
    keyed = list(keyed)
    return [(a, t) for a, t in flows if not flow_signable(a, t, keyed)]
