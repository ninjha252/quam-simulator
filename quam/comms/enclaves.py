"""G7 -- the Sandia microgrid enclave architecture, as the classical baseline.

PROVENANCE (layered)
---------------------------------------
* **Generic baseline:** Sandia National Laboratories, *Microgrid Cyber Security
  Reference Architecture*, SAND2013-5472 (Veitch, Henry, Richardson, Hart, July
  2013). Publicly released DOE/OSTI document. Its design approach, verbatim in
  substance: segment the microgrid control-system network into **enclaves**,
  group enclaves into **functional domains**, and describe actor communication
  using **data exchange attributes**.

  Its reference implementation used exactly three enclaves:

      Operator : HMI client              + Snort IDS
      Server   : HMI server / EMS        + Snort IDS
      Manager  : all intelligent power controllers (IPCs) + Snort IDS

  built on a VLAN-capable switch providing the three segments plus a **fourth
  router backbone network**, with a router per enclave and Snort configured with
  **Modbus signatures** in the manager enclave. The report notes the breakdown of
  system functions would warrant more enclaves, and that three were chosen to
  limit reference-implementation complexity.

* **Corroboration that a real deployment follows the pattern:** Sandia,
  *Networked Microgrid Cybersecurity Architecture Design Guide -- A New Jersey
  TRANSITGRID Use Case*, SAND2022-15760 (November 2022). Its logical architecture
  is built on the **Purdue Model**, with an **Enterprise/ICS DMZ** separating the
  ICS network from the enterprise network, a **Control Zone**, and Zero Trust
  components across control and data planes.

Both are freely available DOE documents, unlike the paywalled IEC standards, so
these citations are exact rather than structural.

WHY THIS MODULE EXISTS
----------------------
QuAM's comms graph was **flat**: every actor reachable from every other. SAND2013-5472
names that as the core problem -- without adequate segmentation an adversary with
initial access can reach anything regardless of entry point.

It was also a hole in this project's own control set. IEC 62443-3-3's seven
Foundational Requirements include **FR 5 -- Restricted data flow**, which IS
zones-and-conduits segmentation. ``quam/defenses/controls.py`` had controls for
FR1/FR2/FR3/FR6/FR7 and NOTHING for FR5. The ladder was built from the FR list and
the gap went unnoticed until the deployment literature made it obvious.

THE MAPPING, AND WHERE IT IS A CHOICE
-------------------------------------
QuAM's device-id space (``quam/net/builder.py``) is richer than Sandia's testbed:
it has explicit field devices (PMU / IED / DER controller / PDC) that the 2013
reference implementation did not. The mapping below keeps Sandia's three names
exactly and adds a fourth, ``FIELD``, for that tier -- flagged as a QuAM
extension, not a Sandia enclave. The Purdue model in SAND2022-15760 supports
separating field devices from controllers, which is why the extension is
defensible, but it IS an extension and is labelled as one.
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Iterable, List, Optional, Tuple

__all__ = ["Enclave", "ENCLAVES", "SANDIA_ENCLAVES", "CONDUITS",
           "enclave_of", "is_permitted", "denied_pairs", "describe"]


class Enclave:
    OPERATOR = "operator"
    SERVER = "server"
    MANAGER = "manager"
    FIELD = "field"          # QuAM extension (see module docstring)


#: The three enclaves SAND2013-5472's reference implementation actually built.
SANDIA_ENCLAVES: Tuple[str, ...] = (Enclave.OPERATOR, Enclave.SERVER, Enclave.MANAGER)

#: All enclaves this model uses (Sandia's three + the FIELD extension).
ENCLAVES: Tuple[str, ...] = SANDIA_ENCLAVES + (Enclave.FIELD,)

#: Device-id prefix -> enclave. Mirrors ``quam/net/builder.py``'s NodeType space.
_PREFIX_MAP: Tuple[Tuple[str, str], ...] = (
    ("derms", Enclave.SERVER),        # EMS / dispatch == Sandia's "HMI server/EMS"
    ("mgcc.", Enclave.MANAGER),       # intelligent power controllers (IPCs)
    ("pdc.", Enclave.FIELD),          # WAMS concentrator
    ("pmu.", Enclave.FIELD),
    ("ied.", Enclave.FIELD),
    ("der_ctrl.", Enclave.FIELD),
    ("hmi", Enclave.OPERATOR),        # operator workstation, when one is modelled
    ("ops", Enclave.OPERATOR),
)


def enclave_of(device_id: str) -> Optional[str]:
    """Which enclave an actor belongs to, or None if unclassified.

    Returns None rather than guessing: an unclassified actor must not be
    silently admitted to a permissive default, and the self-test asserts that
    every device the builder produces classifies.
    """
    d = str(device_id).strip().lower()
    for prefix, enc in _PREFIX_MAP:
        if d == prefix or d.startswith(prefix):
            return enc
    # bare "mg{i}" is the threat/whole-microgrid addressing alias for its MGCC
    if d.startswith("mg") and "." not in d:
        return Enclave.MANAGER
    return None


#: Permitted inter-enclave flows (the "conduits"). Undirected pairs.
#:
#: The shape follows SAND2013-5472's own functional-domain grouping -- the HMI
#: client in the Operator enclave talks to the HMI server/EMS in the Server
#: enclave, and the EMS talks to the IPCs -- extended down to FIELD.
#:
#: THE CONTAINMENT PROPERTY: Operator has NO direct conduit to Manager or Field,
#: and Server has none to Field. An adversary landing at the operator/enterprise
#: edge cannot reach a protection relay directly; it must traverse Server ->
#: Manager -> Field, and every hop is a policy enforcement point. That is exactly
#: the lateral movement a flat network permits.
CONDUITS: FrozenSet[FrozenSet[str]] = frozenset({
    frozenset({Enclave.OPERATOR, Enclave.SERVER}),
    frozenset({Enclave.SERVER, Enclave.MANAGER}),
    frozenset({Enclave.MANAGER, Enclave.FIELD}),
    frozenset({Enclave.MANAGER}),   # peer MGCC coordination (intra-enclave)
    frozenset({Enclave.FIELD}),     # GOOSE / sampled values between field devices
    frozenset({Enclave.SERVER}),
    frozenset({Enclave.OPERATOR}),
})


def is_permitted(src: str, dst: str) -> bool:
    """May ``src`` talk to ``dst`` under the enclave policy?

    An unclassified endpoint is DENIED (fail closed) rather than admitted -- the
    opposite choice would make a typo in a device id silently bypass segmentation.
    """
    a, b = enclave_of(src), enclave_of(dst)
    if a is None or b is None:
        return False
    return frozenset({a, b}) in CONDUITS


def denied_pairs() -> List[Tuple[str, str]]:
    """Every enclave pair the policy denies -- the containment this buys."""
    out: List[Tuple[str, str]] = []
    for i, a in enumerate(ENCLAVES):
        for b in ENCLAVES[i:]:
            if frozenset({a, b}) not in CONDUITS:
                out.append((a, b))
    return out


def describe() -> Dict[str, object]:
    """Audit view: membership, conduits and what is denied."""
    return {
        "enclaves": list(ENCLAVES),
        "sandia_enclaves": list(SANDIA_ENCLAVES),
        "quam_extension": [e for e in ENCLAVES if e not in SANDIA_ENCLAVES],
        "conduits": sorted(tuple(sorted(c)) for c in CONDUITS),
        "denied": denied_pairs(),
        "provenance": "SAND2013-5472 (reference architecture); "
                      "SAND2022-15760 TRANSITGRID (real-deployment corroboration)",
    }
